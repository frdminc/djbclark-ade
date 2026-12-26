from __future__ import annotations

import argparse
import base64
import binascii
import errno
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
from collections import Counter
from pathlib import Path

# Inputs are bounded before JSON decoding, and node IDs are not emitted.
MAX_INPUT = 8 * 1024 * 1024
MAX_COLLECTED = 30_000
MAX_SELECTED = 512
MAX_NODE_ID = 512
MAX_SHOWN_MISSES = 32
MAX_PATH_LEN = 4096
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 64
MAX_FLOAT_CHARS = 64
MAX_DIAGNOSTIC_LEN = 1024 * 1024
SCHEMA = 1
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"sha256-[0-9a-f]{64}")
STATUSES = {"passed", "failed", "error", "skipped"}
EXCLUSIONS = {"outside-mapping", "outside-family"}
IDENTITY = {
    "event", "tested_sha", "pr_head_sha", "pr_base_sha", "push_before_sha",
    "pr_number", "run_id", "run_attempt", "selector_version",
}


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = _join("[", "RED", "ACTED", "]")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_JSON_DELIM_RE = re.compile(r'\\.|"|[\[\]{}]', re.DOTALL)

# Disjoint ECMA-48 branches: OSC/DCS/SOS/PM/APC (7-bit & 8-bit C1), CSI
# (7-bit & 8-bit C1), ISO-2022 / nF designations, and 2-byte ESC sequences.
_ANSI_RE = re.compile(
    r"(?:\x1b[\]P_^X]|[\x90\x98\x9d\x9e\x9f])(?:[^\x07\x1b\x9c\r\n]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*(?:[@-~]|$)"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[0-~]"
)
# C0 (except TAB/LF/CR), DEL, C1, Unicode Cf (bidi overrides/isolates, zero-width, etc.), and surrogates.
_CONTROL_CF_RE = re.compile(
    "["
    "\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    "\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e"
    "\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb"
    "\ud800-\udfff"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f"
    "]+"
)
_PATH_BAD_CHAR_RE = re.compile(
    "["
    "\x00-\x1f\x7f-\x9f"
    "\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2\u180e"
    "\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb"
    "\ud800-\udfff"
    "\U000110bd\U000110cd\U00013430-\U0001343f\U0001bca0-\U0001bca3"
    "\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f"
    "]"
)
_LINE_NORM_RE = re.compile(r"\r\n|\r|\u2028|\u2029")

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}", "BE", "GIN", r" (",
        r"[A-Z0-9 _-]{0,40}(?:",
        "PRI", "VATE", "|", "SEC", "RET", "|", "OPEN", "SSH",
        ")[A-Z0-9 _-]{0,40}",
        r")-{5}",
    )
)
_PPK_BEGIN_RE = re.compile(
    _join("PuT", "TY-", "User-", "Key-", "File-", r"[23]?:"),
    re.IGNORECASE,
)
_PPK_HEADER_RE = re.compile(
    _join(
        r"(?:Encryption|Comment|Public-Lines|Key-Derivation|Argon2-Memory|"
        r"Argon2-Passes|Argon2-Parallelism|Argon2-Salt|Private-Lines|"
        r"Private-MAC|Private-Hash):"
    ),
    re.IGNORECASE,
)
_PPK_END_RE = re.compile(_join(r"(?:Private", "-MAC|", "Private", "-Hash):[ \t]*[0-9a-fA-F]+"), re.IGNORECASE)
_PEM_META_RE = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|Hash):", re.IGNORECASE)
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_BLOCK_START_RE = re.compile(
    "(?:" + _PEM_BEGIN_RE.pattern + "|" + _PPK_BEGIN_RE.pattern + ")",
    re.IGNORECASE,
)
_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/_-]{58,}={0,2}")
_ESC_NL_RE = re.compile(r"\\\\r\\\\n|\\\\n|\\\\r|\\r\\n|\\n|\\r|\n")

_RED_TOK = _join(r"\[+", "RED", "ACTED", r"\]+")
_SLASH_SEP = r"(?:/|%2[fF]|%252[fF])"
_WEBHOOK_RE = re.compile(
    "(?:"
    + _join(
        r"((?i:(?:(?:ptb|canary)\.)?", "dis", "cord", r"(?:app)?\.com",
        _SLASH_SEP, "api", _SLASH_SEP, r"(?:v\d+", _SLASH_SEP, r")?",
        "web", "hooks", _SLASH_SEP, "))",
        r"\d+", _SLASH_SEP, r"[A-Za-z0-9._-]+",
    )
    + "|"
    + _join(
        r"((?i:hooks", r"\.sla", r"ck(?:-gov)?\.com",
        _SLASH_SEP, "ser", "vices", _SLASH_SEP, "))",
        r"[A-Za-z0-9_-]+", _SLASH_SEP, r"[A-Za-z0-9_-]+", _SLASH_SEP, r"[A-Za-z0-9_-]{8,}",
    )
    + ")"
)

_SCHEME_MARKERS = (
    _join(":", "/", "/"),
    _join("%3a", "%2f", "%2f"),
    _join("%253a", "%252f", "%252f"),
    _join(":", "%2f", "%2f"),
)
_COLON_MARKERS = (":", "%3a", "%253a")
_SLASH_MARKERS = ("/", "%2f", "%252f")
_USERINFO_STOP_CHARS = frozenset(" \t\r\n\"'<>(){};,?#")
_HOST_STOP_CHARS = frozenset(" \t\r\n\"'/?#,;)]}><")
_BENIGN_BARE_PREFIXES = (
    _join("mail", "to:"),
    _join("mail", "to%3a"),
    _join("mail", "to%253a"),
    "from:",
    "reply-to:",
    "cc:",
    "bcc:",
)
_KNOWN_SCHEMES = frozenset({
    "http", "https", "ftp", "ftps", "ssh", "sftp", "git", "postgres", "postgresql",
    "mysql", "mariadb", "redis", "rediss", "mongodb", "amqp", "amqps", "ws", "wss",
    "ldap", "ldaps", "smtp", "smtps", "imap", "imaps", "pop3", "pop3s", "sql",
    "jdbc", "file", "svn", "hg", "docker", "grpc", "grpcs", "socks", "socks4",
    "socks5", "telnet", "nfs", "smb",
})

_PROSE_WORDS = frozenset({
    "a", "absent", "accepted", "access", "all", "allowed", "an", "and", "any",
    "api", "appears", "are", "argument", "args", "as", "at", "audience", "auth",
    "authenticated", "authentication", _join("author", "ization"), "authorized", "available",
    "bad", "base64", "basic", "be", "bearer", "because", "been", "before", "blank",
    "bucket", "budget", "but", "by", "cache", "can", "check", "checked", "ci",
    "claim", "claims", "cli", "client", "code", "config", "configured", "could",
    "count", "credential", "credentials", "csrf", "data", "denied", "did", "digest",
    "dir", "disabled", "do", "does", "during", "each", "else", "empty", "enabled",
    "encoding", "endpoint", "env", "error", "every", "exchange", "expected",
    "expired", "expiry", "fail", "failed", "false", "field", "file", "flag", "flow",
    "for", "forbidden", "format", "found", "from", "git", "good", "grant", "had",
    "has", "hash", "have", "header", "headers", "here", "hex", "hmac", "http",
    "https", "id", "if", "in", "info", "input", "into", "invalid", "is", "issuer",
    "its", "json", "jwt", "key", "kind", "length", "lifetime", "limit", "looks",
    "mac", "malformed", "may", "means", "meta", "mismatch", "missing", "mode",
    "must", "my", "name", "needed", "needs", "new", "nil", "no", "nonce", "none",
    "not", "null", "oauth", "of", "oidc", "ok", "old", "on", "only", "or", "org",
    "our", "output", "param", "parameter", "parse", "parsed", "parser", "pass",
    "passed", "path", "please", "policy", "pr", "prefix", "present", "provided",
    "raw", "received", "ref", "refresh", "refreshed", "rejected", "require",
    "required", "requires", "reset", "retry", "revoke", "revoked", "role", "rotate",
    "rotated", "rotation", "rule", "salt", "saml", "scheme", "scope", "sdk", "see",
    "seems", "send", "sent", "session", "set", "setting", "should", "signature",
    "since", "size", "some", "ssh", "ssl", "state", "status", "store", "stream",
    "string", "subject", "sum", "support", "supported", "team", "test", "text",
    "than", "that", "the", "their", "then", "there", "these", "this", "those",
    "tls", "to", "token", "tokens", "too", "trimmed", "true", "truncated", "ttl",
    "type", "unauthenticated", "unauthorized", "unavailable", "unknown", "unless",
    "unset", "unsupported", "until", "uri", "url", "use", "user", "uses", "using",
    "utf8", "valid", "validation", "value", "var", "verified", "verify", "very",
    "want", "wants", "was", "were", "when", "where", "which", "while", "will",
    "with", "without", "would", "xml", "xsrf", "yaml", "yes", "your",
})
_TAIL_STOPWORDS = frozenset({
    "and", _join("api-", "key"), _join("api", "key"), "are", "auth", "authentication",
    _join("author", "ization"), "basic", "be", "bearer", "denied", "digest", "empty",
    "error", "expired", "fail", "failed", "for", "header", "in", "invalid", "is",
    "missing", "must", "none", "not", "null", "of", "ok", "or", "present", "provided",
    "rejected", "required", "set", "the", "to", "token", "unset", "was", "were",
    _join("x-api", "-key"),
})

_DIGEST_KEY = r"(?:response|username|nonce|cnonce|opaque|realm|qop|algorithm|nc|uri|userhash)"
_DIGEST_VAL = (
    r"(?:\\\"[^\\\"\r\n]*(?:(?:\\\\|\\(?![\\\"\r\n]))[^\\\"\r\n]*)*\\\""
    r"|\"[^\"\\\r\n]*(?:\\.[^\"\\\r\n]*)*(?:\"|$)"
    r"|'[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*(?:'|$)"
    r"|(?:" + _RED_TOK + r"[ \t]+)*(?:" + _RED_TOK + r"|[^\s,;)\"']+))"
)
_DIGEST_RE = re.compile(
    r"(?i)\b(Di" + r"gest)([ \t]+)"
    r"(?:"
    r"((?:" + _RED_TOK + r"[ \t]+)+)?"
    r"("
    + _DIGEST_KEY + r"[ \t]*=[ \t]*" + _DIGEST_VAL
    + r"(?:[ \t]*,?[ \t]*" + _DIGEST_KEY + r"[ \t]*=[ \t]*" + _DIGEST_VAL + r")*"
    r")"
    r"|"
    r"((?:" + _RED_TOK + r"[ \t]+)+)"
    r"(" + _RED_TOK + r"|[^\s,;)\"']+)"
    r")",
)

_AUTH_SCHEME_RE = re.compile(
    _join(
        r"(?i)^(?:Bea", "rer|Ba", "sic|To", "ken|Di", "gest|OAuth|Negotiate|AWS4-HMAC-SHA256|Api",
        r"Key)[ \t]+", _RED_TOK, r"$",
    )
)
_AUTH_HDR_RE = re.compile(
    _join(
        r"(?i)\b((?:Proxy-)?", "Author", "ization)([ \t]*[:=][ \t]*)",
        r"((?:Bea", "rer|Ba", "sic|To", "ken|Di", "gest|OAuth|Negotiate|AWS4-HMAC-SHA256|Api", "Key)[ \t]+)?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|[^\r\n\"',;}]+)",
    )
)
_COOKIE_HDR_RE = re.compile(
    _join(
        r"(?i)\b((?:Set-)?", "Coo", "kie)([ \t]*[:=][ \t]*)",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|[^\r\n\"'}]+)",
    )
)
_SMUG_SEP = r"(?:@(?:/|%2[fF]|%252[fF])|:(?:/|%2[fF]|%252[fF])|/|(?:%2[fF]|%252[fF])|\\)+"
_SMUG_SEP_NO_SINGLE_SLASH = r"(?:/{2,}|(?:@(?:/|%2[fF]|%252[fF])|:(?:/|%2[fF]|%252[fF])|(?:%2[fF]|%252[fF])|\\)+)"
_SMUG_RED_PREFIX = (
    r"(?:(?:" + _SMUG_SEP + r"[ \t]*)?(?:" + _RED_TOK + r"(?:[ \t]+(?:" + _SMUG_SEP + r"[ \t]*)?|@(?=" + _RED_TOK + r")))+"
    r"|(?:" + _SMUG_SEP_NO_SINGLE_SLASH + r"[ \t]+))"
)
_KV_SMUG_PREFIX = (
    r"(?:(?:" + _SMUG_SEP + r"[ \t]*)?(?:" + _RED_TOK + r"(?:[ \t]+(?:" + _SMUG_SEP + r"[ \t]*)?|@(?=" + _RED_TOK + r")))+"
    r"|(?:" + _SMUG_SEP + r"[ \t]+))"
)
_SMUG_VAL_RED = r"(?:" + _SMUG_SEP + r"[ \t]*)?" + _RED_TOK

_NAMED_TOKEN_HDR_RE = re.compile(
    _join(
        r"(?i)\b(X-(?:Auth|Access|Refresh|Gitlab|CSRF|XSRF)-", "Tok", "en",
        r"|X-", "Sec", "ret(?:-", "Key)?",
        r"|(?:Private|Job|Deploy)-", "Tok", "en",
        r"|X-Amz-", "Sec", "urity-", "Tok", "en",
        r"|X-Goog-", "Api-", "Key",
        r"|X-Ovh-(?:Application(?:-", "Sec", "ret|-Key)?|App-(?:Key|", "Sec", "ret)|Consumer(?:-Key)?|", "Sig", "nature|", "Sec", "ret)",
        r")([ \t]*[:=][ \t]*|[ \t]+)",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|[^\s,;\"')\]}>]+)",
    )
)
_API_KEY_HDR_RE = re.compile(
    _join(
        r"(?i)\b(X-", "Api", "[-_]", "Key", "|", "Api", "[-_]", "Key", "|", "Api", "Key", ")",
        r"([ \t]*[:=][ \t]*|[ \t]+)",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|[^\s,;\"')\]}>]+)",
    )
)

_CLI_FLAG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(",
        "--", "bea", "rer(?:-", "tok", "en)?",
        "|--", "oauth2-", "bea", "rer",
        "|--(?:auth|access|refresh|id)-", "tok", "en",
        "|--", "tok", "en",
        "|--", "api", "[-_]?", "key",
        "|--", "client-", "sec", "ret",
        "|--", "sec", "ret(?:-", "key)?",
        "|--", "pass", "(?:word|wd|phrase)",
        "|--", "private-", "key",
        r")(?![A-Za-z0-9_-])([=]|[ \t]+)",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|[^\s,;\"')\]}>]+)",
    ),
    re.IGNORECASE,
)
_CLI_USER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(",
        "--(?:proxy-)?", "us", "er",
        "|-[uU]",
        r")([=]|[ \t]+|(?=[A-Za-z0-9._:/\[%-]))",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|[^\s,;\"')\]}>]+)",
    )
)
_CLI_CURL_HINT_RE = re.compile(r"(?:^|[;&|]\s*|\s)(?:curl|wget)\s", re.IGNORECASE)

_SCHEME_TOK_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(Bea", "rer|Ba", "sic|To", "ken)([ \t]+)",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|[^\s,;\"')\]}>]+)",
    )
)

_SECRET_KEY_NO_US_ALT = _join(
    "(?:",
    "pass", "word|", "pass", "wd|pwd|", "pass", "phrase|",
    "sec", "ret|", "tok", "en|", "bea", "rer|",
    "cred", "ential(?:s)?|", "sig", "nature|sig|jwt|",
    "(?:api|x-api|private|secret|access|app(?:lication)?)-key|",
    "api", "key|",
    "(?:access|refresh|id|auth|session|bea", "rer)-", "tok", "en|",
    "client-", "sec", "ret|",
    "(?:auth|access|oauth)-code|",
    "(?:proxy-)?", "author", "ization|",
    "set-cookie|cookie|",
    "session-?id|",
    "x-amz-(?:sig", "nature|", "sec", "urity-", "tok", "en|", "cred", "ential)|",
    "x-ovh-(?:application|consumer|", "sig", "(?:nature)?)",
    ")",
)
_SECRET_KEY_ALT = _join(
    "(?:",
    "pass", "word|", "pass", "wd|pwd|", "pass", "phrase|",
    "sec", "ret|", "tok", "en|", "bea", "rer|",
    "cred", "ential(?:s)?|", "sig", "nature|sig|jwt|",
    "(?:api|x[-_]api|private|secret|access|app(?:lication)?)[-_]key|",
    "api", "key|",
    "(?:access|refresh|id|auth|session|bea", "rer)[-_]", "tok", "en|",
    "client[-_]", "sec", "ret|",
    "(?:auth|access|oauth)[-_]code|",
    "(?:proxy[-_])?", "author", "ization|",
    "set[-_]cookie|cookie|",
    "session[-_]?id|",
    "x-amz-(?:sig", "nature|", "sec", "urity-", "tok", "en|", "cred", "ential)|",
    "x[-_]ovh[-_](?:application|consumer|", "sig", "(?:nature)?)|ovh[-_]consumer|",
    r"[A-Za-z][A-Za-z0-9_]*_(?:",
    "tok", "en|", "sec", "ret|", "pass", "word|", "pass", "wd|", "pwd|",
    "pass", "phrase|", "api", "_key|", "api", "key|", "private", "_key|",
    "client_", "sec", "ret|", "sec", "ret_key|", "access_", "key|",
    "app(?:lication)?_key|", "sig", "(?:nature)?|",
    "auth_", "tok", "en|", "access_", "tok", "en|", "refresh_", "tok", "en|",
    "id_", "tok", "en|", "session_", "tok", "en|", "bea", "rer_", "tok", "en|",
    "cred", "ential(?:s)?)",
    ")",
)

_JSON_ESC_KV_RE = re.compile(
    r"(\\{1,2}\")(" + _SECRET_KEY_ALT + r")(\1[ \t]*:[ \t]*\1)"
    r"([^\\\"\r\n]*(?:(?:\\\\|\\(?![\\\"\r\n]))[^\\\"\r\n]*)*)(\1)",
    re.IGNORECASE,
)
_JSON_ESC_KV_NO_US_RE = re.compile(
    r"(\\{1,2}\")(" + _SECRET_KEY_NO_US_ALT + r")(\1[ \t]*:[ \t]*\1)"
    r"([^\\\"\r\n]*(?:(?:\\\\|\\(?![\\\"\r\n]))[^\\\"\r\n]*)*)(\1)",
    re.IGNORECASE,
)
_JSON_KV_RE = re.compile(
    r"([\"'])(" + _SECRET_KEY_ALT + r")(\1[ \t]*:[ \t]*\1)"
    r"([^\"'\\\r\n]*(?:\\.[^\"'\\\r\n]*)*)(\1)",
    re.IGNORECASE,
)
_JSON_KV_NO_US_RE = re.compile(
    r"([\"'])(" + _SECRET_KEY_NO_US_ALT + r")(\1[ \t]*:[ \t]*\1)"
    r"([^\"'\\\r\n]*(?:\\.[^\"'\\\r\n]*)*)(\1)",
    re.IGNORECASE,
)
_YAML_LINE_KV_RE = re.compile(
    r"(?im)^([ \t]*(?:-[ \t]+)?)(" + _SECRET_KEY_ALT + r")([ \t]*:[ \t]+)"
    r"([^\r\n]+)"
)
_KV_TAIL_RED = r"((?:[ \t]+" + _RED_TOK + r"(?:(?:@|/+|:)[^\s&;\"',)\]}>#?]+|[ \t]+(?!(?:[A-Za-z0-9_-]+[:=]|https?://|-))[^\s&;\"',)\]}>#?]+)?)*)"
_KV_NO_US_RAW_RE = re.compile(
    r"(?i)\b("
    + _SECRET_KEY_NO_US_ALT
    + r"|(?<=[?&;#])key"
    + r")([ \t]*(?:=|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:(?:@|/+|:)(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
    + r"|[A-Za-z0-9-]+=" + _RED_TOK
    + r"|[^\s&;\"',)\]}>#?]+)"
    + _KV_TAIL_RED,
)
_KV_RAW_RE = re.compile(
    r"(?i)\b("
    + _SECRET_KEY_ALT
    + r"|(?<=[?&;#])key"
    + r")([ \t]*(?:=|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:(?:@|/+|:)(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
    + r"|[A-Za-z0-9_-]+=" + _RED_TOK
    + r"|[^\s&;\"',)\]}>#?]+)"
    + _KV_TAIL_RED,
)
_QUERY_BOUND = r"(?:(?<![A-Za-z0-9_-])|(?<=%3[fF])|(?<=%253[fF])|(?<=%26)|(?<=%2526)|(?<=%3[bB])|(?<=%253[bB])|(?<=%23)|(?<=%2523))"
_KV_RE = re.compile(
    r"(?i)" + _QUERY_BOUND + r"("
    + _SECRET_KEY_ALT
    + r"|(?:(?<=[?&;#])|(?<=%3[fF])|(?<=%253[fF])|(?<=%26)|(?<=%2526)|(?<=%3[bB])|(?<=%253[bB])|(?<=%23)|(?<=%2523))key"
    + r")([ \t]*(?:=|%3[dD]|%253[dD]|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:(?:@|%40|%2540|(?:/|%2[fF]|%252[fF])+|:)(?:" + _RED_TOK + r"|(?:%(?!26|2526|3[fF]|253[fF]|23|2523)|[^\s&;\"',)\]}>#?%])+))*"
    + r"|[A-Za-z0-9_-]+=" + _RED_TOK
    + r"|(?:%(?!26|2526|3[fF]|253[fF]|23|2523)|[^\s&;\"',)\]}>#?%])+)"
    + r"((?:[ \t]+" + _RED_TOK + r"(?:(?:@|%40|%2540|(?:/|%2[fF]|%252[fF])+|:)(?:%(?!26|2526|3[fF]|253[fF]|23|2523)|[^\s&;\"',)\]}>#?%])+|[ \t]+(?!(?:[A-Za-z0-9_-]+(?:[:=]|%3[dD]|%253[dD])|https?://|-))(?:%(?!26|2526|3[fF]|253[fF]|23|2523)|[^\s&;\"',)\]}>#?%])+)?)*)",
)
_AT_SLASH_TOKEN_RE = re.compile(
    r"((?:@|%40|%2540)(?:/|%2[fF]|%252[fF])[ \t]*)"
    r"((?:" + _RED_TOK + r"[ \t]+)*)"
    r"(" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+)"
)
_SMUG_LEADING_RE = re.compile(
    _join(
        r"((?:@(?:/|%2[fF]|%252[fF])?|:(?:/|%2[fF]|%252[fF])|/+|(?:%2[fF]|%252[fF])+|\\+)[ \t]*)",
        r"((?:", _RED_TOK, r"[ \t]+)+)",
        r"(", _RED_TOK, r"|[^\s&;\"',)\]}>#?]+)",
    )
)
_SMUG_TRAILING_RE = re.compile(
    _join(
        r"(", _RED_TOK, r")",
        r"([ \t]+@(?:/|%2[fF]|%252[fF])?|[ \t]*@(?:/|%2[fF]|%252[fF])|[ \t]*:(?:/|%2[fF]|%252[fF])|[ \t]+/+[ \t]*|[ \t]*(?:%2[fF]|%252[fF])+|[ \t]*//+|/(?!$))[ \t]*",
        r"((?:", _RED_TOK, r"[ \t]+)*)",
        r"(", _RED_TOK, r"|[^\s&;\"',)\]}>#?]+)",
    )
)

_PROVIDER_PREFIX_RE = re.compile(
    "(?:"
    + _join(r"\b", "gh", r"[pousr]_", r"[A-Za-z0-9_]{20,}")
    + "|" + _join(r"\b", "git", "hub_pat_", r"[A-Za-z0-9_]{20,}")
    + "|" + _join(r"\b", "xo", r"x[bpars]-", r"[A-Za-z0-9-]{10,}")
    + "|" + _join(r"\b", "(?:AK", "|AS)", "IA", r"[0-9A-Z]{16}\b")
    + "|" + _join(r"\b", "sk", "-(?:ant-|proj-)?", r"[A-Za-z0-9_-]{20,}")
    + "|" + _join(r"\b", "AI", "za", r"[0-9A-Za-z_-]{30,}")
    + "|" + _join(r"\b", "eyJ", r"[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
    + ")"
)

_EXACT_REDACT_RE = re.compile(r"^\[+RED" + r"ACTED\]+$")
_KV_NEXT_RED_RE = re.compile(r"^[A-Za-z0-9_-]+=" + _RED_TOK + r"$")
_AUTH_SCHEME_PREFIX_RE = re.compile(
    _join(
        r"(?i)^(?:Bea", "rer|Ba", "sic|To", "ken|Di", "gest|OAuth|Negotiate|AWS4-HMAC-SHA256|Api",
        r"Key)[ \t]+", _RED_TOK, r"(?:$|[\s,;\"')])",
    )
)
_YAML_KEEP_LITERALS = frozenset({"null", "none", "~", "true", "false", "[]", "{}"})
_JSON_KEEP_LITERALS = frozenset({"", "null", "none", "true", "false"})
_ASCII_CTRL_TRANS = {c: None for c in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F)}


def _collapse_redacted_brackets(text: str) -> str:
    if f"[{_REDACTED}]" not in text:
        return text
    n = len(text)
    out: list[str] = []
    floor = 0
    pos = 0
    while pos < n:
        hit = text.find(_REDACTED, pos)
        if hit == -1:
            out.append(text[floor:])
            break
        left = hit
        while left > floor and text[left - 1] == "[":
            left -= 1
        right = hit + len(_REDACTED)
        while right < n and text[right] == "]":
            right += 1
        extra = min(hit - left, right - (hit + len(_REDACTED)))
        if extra > 0:
            out.append(text[floor:hit - extra])
            out.append(_REDACTED)
            floor = hit + len(_REDACTED) + extra
            pos = floor
        else:
            out.append(text[floor:hit + len(_REDACTED)])
            floor = hit + len(_REDACTED)
            pos = floor
    return "".join(out)


def _find_line_end(text: str, pos: int, n: int) -> tuple[int, int]:
    """Return (content_end, next_line_start) stopping at real/JSON-escaped newlines or unescaped quote."""
    i = pos
    while i < n:
        ch = text[i]
        if ch == "\n":
            return i, i + 1
        if ch == '"':
            return i, i
        if ch == "\\":
            m = _ESC_NL_RE.match(text, i)
            if m:
                return i, m.end()
            if i + 1 < n and text[i + 1] == '"':
                return i, i
        i += 1
    return n, n


def _is_ppk_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if _PPK_HEADER_RE.match(stripped):
        return True
    return bool(_B64_LINE_RE.fullmatch(stripped))


def _redact_pem_and_ppk(text: str) -> str:
    n = len(text)
    if "-----" not in text and "putty" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _BLOCK_START_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        start = m.start()
        out.append(text[pos:start])
        token = m.group(0)
        if token.startswith("-----"):
            label = m.group(1)
            end_marker = _join("-----", "E", "ND ", label, "-----")
            line_end, nxt = _find_line_end(text, m.end(), n)
            cursor = nxt
            finished = False
            while cursor < n:
                if text.startswith("-----", cursor) and not text.startswith(end_marker, cursor):
                    break
                cur_end, cur_nxt = _find_line_end(text, cursor, n)
                end_idx = text.find(end_marker, cursor, cur_end)
                if end_idx != -1:
                    cursor = end_idx + len(end_marker)
                    finished = True
                    break
                seg = text[cursor:cur_end].strip()
                if not seg:
                    break
                if _PEM_META_RE.match(seg) or _B64_LINE_RE.fullmatch(seg):
                    cursor = cur_nxt
                    if cur_nxt == cur_end:
                        break
                    continue
                break
            out.append(_REDACTED)
            pos = cursor if finished else max(cursor, line_end)
        else:
            line_end, nxt = _find_line_end(text, m.end(), n)
            cursor = nxt
            while cursor < n:
                cur_end, cur_nxt = _find_line_end(text, cursor, n)
                line = text[cursor:cur_end]
                end_m = _PPK_END_RE.match(line.lstrip())
                if end_m:
                    cursor = cursor + (len(line) - len(line.lstrip())) + end_m.end()
                    break
                if not _is_ppk_line(line):
                    break
                cursor = cur_nxt
                if cur_nxt == cur_end:
                    break
            out.append(_REDACTED)
            pos = max(cursor, line_end)
    return "".join(out)


def _is_der_private_key(tok: str) -> bool:
    if not tok or tok[0] != "M":
        return False
    prefix = tok[:16].replace("-", "+").replace("_", "/")
    pad = (-len(prefix)) % 4
    try:
        raw = base64.b64decode(prefix + ("=" * pad), validate=False)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) >= 6 and raw[0] == 0x30:
        length_byte = raw[1]
        if length_byte < 0x80:
            offset = 2
        elif length_byte == 0x81:
            offset = 3
        elif length_byte == 0x82:
            offset = 4
        elif length_byte == 0x83:
            offset = 5
        else:
            offset = -1
        if offset > 0 and raw[offset:offset + 3] in (b"\x02\x01\x00", b"\x02\x01\x01"):
            return True
    return len(tok) >= 80 and tok.startswith(("MII", "MIG", "MC4C", "MHcC"))


def _redact_der_blobs(text: str) -> str:
    if "M" not in text:
        return text

    def repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        return _REDACTED if _is_der_private_key(tok) else tok

    return _B64_BLOB_RE.sub(repl, text)


def _redact_webhooks(text: str) -> str:
    lower = text.lower()
    if "cord" not in lower and "slack" not in lower:
        return text

    def repl(match: re.Match[str]) -> str:
        prefix = match.group(1) or match.group(2)
        return prefix + _REDACTED

    return _WEBHOOK_RE.sub(repl, text)


def _ends_with_marker(lower: str, end: int, markers: tuple[str, ...]) -> int:
    for marker in markers:
        mlen = len(marker)
        if end >= mlen and lower.startswith(marker, end - mlen):
            return mlen
    return 0


def _find_first_marker(lower: str, start: int, end: int, markers: tuple[str, ...]) -> tuple[int, int]:
    best = -1
    best_len = 0
    for marker in markers:
        idx = lower.find(marker, start, end)
        if idx != -1 and (best == -1 or idx < best):
            best = idx
            best_len = len(marker)
    return best, best_len


def _peek_rightmost_at(text: str, lower: str, start: int, n: int) -> tuple[int, int] | None:
    """Within one authority segment after `start`, return the rightmost valid `@`/`%40`/`%2540`."""
    i = start
    found: tuple[int, int] | None = None
    while i < n:
        ch = text[i]
        if ch in _HOST_STOP_CHARS:
            break
        if ch == "%":
            if (
                lower.startswith("%2f", i)
                or lower.startswith("%252f", i)
                or lower.startswith("%3f", i)
                or lower.startswith("%253f", i)
                or lower.startswith("%23", i)
                or lower.startswith("%2523", i)
                or lower.startswith("%20", i)
                or lower.startswith("%2520", i)
            ):
                break
            if lower.startswith("%2540", i):
                found = (i, 5)
                i += 5
                continue
            if lower.startswith("%40", i):
                found = (i, 3)
                i += 3
                continue
        elif ch == "@":
            found = (i, 1)
        i += 1
    return found


def _valid_host_after(text: str, lower: str, after: int, n: int) -> tuple[bool, bool]:
    if after >= n:
        return False, False
    if text[after] == "/" or lower.startswith("%2f", after) or lower.startswith("%252f", after):
        return True, True
    ch = text[after]
    if ch.isalnum() or ch in "._-[":
        return True, False
    return False, False


def _scan_redacted_prefix_left(text: str, ws_pos: int, floor: int) -> tuple[int, int]:
    """Walk left over whitespace + `[REDACTED]` runs; return (new_start, scheme_end_or_neg1)."""
    cur = ws_pos
    found_start = -1
    lower_cache = None
    while cur > floor:
        i = cur
        while i > floor and text[i - 1] in " \t":
            i -= 1
        if i == cur:
            break
        # Check whether a bracketed REDACTED marker ends at `i`.
        if i > floor and text[i - 1] == "]":
            j = i
            while j > floor and text[j - 1] == "]":
                j -= 1
            word = _REDACTED[1:-1]
            wlen = len(word)
            if j - floor >= wlen and text[j - wlen:j] == word:
                k = j - wlen
                while k > floor and text[k - 1] == "[":
                    k -= 1
                if k < j - wlen:
                    found_start = k
                    cur = k
                    continue
        if found_start != -1:
            if lower_cache is None:
                lower_cache = text[floor:i].lower()
            sl = _ends_with_marker(lower_cache, len(lower_cache), _SCHEME_MARKERS)
            if sl:
                return found_start, i
        break
    return found_start, -1


def _is_slashes_only(lower: str, start: int, end: int, has_pct_slash: bool) -> bool:
    i = start
    while i < end:
        if lower[i] == "/":
            i += 1
        elif has_pct_slash and lower.startswith("%2f", i) and i + 3 <= end:
            i += 3
        elif has_pct_slash and lower.startswith("%252f", i) and i + 5 <= end:
            i += 5
        else:
            return False
    return True


def _skip_leading_slashes(lower: str, start: int, end: int, has_pct_slash: bool) -> int:
    i = start
    while i < end:
        if lower[i] == "/":
            i += 1
        elif has_pct_slash and lower.startswith("%2f", i) and i + 3 <= end:
            i += 3
        elif has_pct_slash and lower.startswith("%252f", i) and i + 5 <= end:
            i += 5
        else:
            break
    return i


def _scan_userinfo_left(
    text: str,
    lower: str,
    start_pos: int,
    at_pos: int,
    scan_floor: int,
    stop_chars: frozenset[str],
    has_any_scheme: bool,
    has_pct_slash: bool,
) -> tuple[int, bool]:
    seg_start = start_pos
    has_scheme = False
    while seg_start > scan_floor:
        ch = text[seg_start - 1]
        if ch in stop_chars:
            break
        if has_any_scheme and ch == "/":
            marker_len = 0
            if seg_start >= 3 and text[seg_start - 3:seg_start] == "://":
                marker_len = 3
            elif has_pct_slash:
                marker_len = _ends_with_marker(lower, seg_start, _SCHEME_MARKERS)
            if marker_len:
                if _is_slashes_only(lower, seg_start, at_pos, has_pct_slash):
                    colon_pos = seg_start - marker_len
                    k = colon_pos
                    while k > scan_floor and (text[k - 1].isalnum() or text[k - 1] in "+-."):
                        k -= 1
                    scheme_name = lower[k:colon_pos]
                    if scheme_name and scheme_name not in _KNOWN_SCHEMES:
                        seg_start = k
                        continue
                has_scheme = True
                break
        elif has_any_scheme and has_pct_slash and ch in "fF" and seg_start >= 6:
            marker_len = _ends_with_marker(lower, seg_start, _SCHEME_MARKERS)
            if marker_len:
                if _is_slashes_only(lower, seg_start, at_pos, has_pct_slash):
                    colon_pos = seg_start - marker_len
                    k = colon_pos
                    while k > scan_floor and (text[k - 1].isalnum() or text[k - 1] in "+-."):
                        k -= 1
                    scheme_name = lower[k:colon_pos]
                    if scheme_name and scheme_name not in _KNOWN_SCHEMES:
                        seg_start = k
                        continue
                has_scheme = True
                break
        seg_start -= 1
    return seg_start, has_scheme


def _redact_userinfo(text: str) -> str:
    has_at = "@" in text
    has_pct = "%" in text
    if not has_at and not has_pct:
        return text
    n = len(text)
    lower = text.lower() if has_pct else text
    next_at = text.find("@") if has_at else -1
    next_40 = lower.find("%40") if has_pct else -1
    next_2540 = lower.find("%2540") if has_pct else -1
    if next_at == -1 and next_40 == -1 and next_2540 == -1:
        return text

    stop_chars = _USERINFO_STOP_CHARS
    has_red = _REDACTED[1:-1] in text
    has_pct_colon = has_pct and ("%3a" in lower or "%253a" in lower)
    has_pct_slash = has_pct and ("%2f" in lower or "%252f" in lower)
    has_any_colon = (":" in text) or has_pct_colon
    has_any_slash = ("/" in text) or has_pct_slash
    has_any_scheme = ("://" in text) or (has_pct_slash and ("%3a%2f%2f" in lower or "%253a%252f%252f" in lower or ":%2f%2f" in lower))
    if not has_any_colon and not has_any_scheme and not has_red and not has_any_slash:
        return text
    slash_colon_ends = (":/", ":%2f", ":%252f", "%3a/", "%3a%2f", "%253a%252f")
    out: list[str] = []
    emitted = 0
    scan_floor = 0
    while True:
        at_pos = -1
        sep_len = 0
        if next_at != -1:
            at_pos, sep_len = next_at, 1
        if next_40 != -1 and (at_pos == -1 or next_40 < at_pos):
            at_pos, sep_len = next_40, 3
        if next_2540 != -1 and (at_pos == -1 or next_2540 < at_pos):
            at_pos, sep_len = next_2540, 5
        if at_pos == -1:
            break

        after = at_pos + sep_len
        if after < n:
            aft_ch = text[after]
            if aft_ch == "/" or (has_pct_slash and (lower.startswith("%2f", after) or lower.startswith("%252f", after))):
                ok, is_slash = True, True
            elif aft_ch.isalnum() or aft_ch in "._-[":
                ok, is_slash = True, False
            else:
                ok, is_slash = False, False
        else:
            ok, is_slash = False, False

        if not ok and not has_any_colon and not has_any_scheme and not has_red:
            if after > scan_floor:
                scan_floor = after
        elif at_pos == scan_floor or (at_pos == scan_floor + 1 and text[scan_floor] == "/"):
            if after > scan_floor:
                scan_floor = after
        else:
            if ok and not is_slash:
                # Only peek ahead if another cached @/%40/%2540 exists before a space or slash.
                cand_next = -1
                if next_at != -1 and next_at == at_pos:
                    next_at = text.find("@", after)
                elif has_pct and next_40 != -1 and next_40 == at_pos:
                    next_40 = lower.find("%40", after)
                elif has_pct and next_2540 != -1 and next_2540 == at_pos:
                    next_2540 = lower.find("%2540", after)
                for idx in (next_at, next_40, next_2540):
                    if idx >= after and (cand_next == -1 or idx < cand_next):
                        cand_next = idx
                if cand_next != -1 and text[after] not in " /":
                    sp = text.find(" ", after, cand_next)
                    sl = text.find("/", after, cand_next)
                    if sp == -1 and sl == -1:
                        rightmost = _peek_rightmost_at(text, lower, after, n)
                        if rightmost is not None:
                            cand_pos, cand_len = rightmost
                            cand_ok, _ = _valid_host_after(text, lower, cand_pos + cand_len, n)
                            if cand_ok:
                                at_pos, sep_len = cand_pos, cand_len
                                after = at_pos + sep_len

            if at_pos > scan_floor and text[at_pos - 1] not in stop_chars:
                seg_start, has_scheme = _scan_userinfo_left(
                    text, lower, at_pos, at_pos, scan_floor, stop_chars, has_any_scheme, has_pct_slash,
                )
            else:
                seg_start, has_scheme = at_pos, False

            has_redacted_prefix = False
            if has_red and not has_scheme and seg_start > scan_floor and text[seg_start - 1] in " \t":
                pref_start, scheme_end = _scan_redacted_prefix_left(text, seg_start, scan_floor)
                if pref_start != -1:
                    seg_start = pref_start
                    has_redacted_prefix = True
                    if scheme_end != -1:
                        has_scheme = True
                    elif seg_start > scan_floor and text[seg_start - 1] not in stop_chars:
                        seg_start, has_scheme = _scan_userinfo_left(
                            text, lower, seg_start, at_pos, scan_floor, stop_chars, has_any_scheme, has_pct_slash,
                        )

            if not has_scheme and not has_redacted_prefix and seg_start > scan_floor and text[seg_start - 1] in " \t":
                ws_left = seg_start
                while ws_left > scan_floor and text[ws_left - 1] in " \t":
                    ws_left -= 1
                if has_any_scheme and ws_left > scan_floor and seg_start < at_pos and _ends_with_marker(lower, ws_left, _SCHEME_MARKERS):
                    has_scheme = True
                elif seg_start == at_pos and ws_left > scan_floor:
                    cand_start, cand_scheme = _scan_userinfo_left(
                        text, lower, ws_left, ws_left, scan_floor, stop_chars, has_any_scheme, has_pct_slash,
                    )
                    if not cand_scheme and cand_start > scan_floor and text[cand_start - 1] in " \t":
                        ws2 = cand_start
                        while ws2 > scan_floor and text[ws2 - 1] in " \t":
                            ws2 -= 1
                        if has_any_scheme and ws2 > scan_floor and _ends_with_marker(lower, ws2, _SCHEME_MARKERS):
                            cand_scheme = True
                    tok_low = lower[cand_start:ws_left]
                    if cand_scheme:
                        seg_start = cand_start
                        has_scheme = True
                    elif tok_low.endswith(slash_colon_ends) or (is_slash and (":" in tok_low or (has_pct_colon and ("%3a" in tok_low or "%253a" in tok_low)))):
                        seg_start = cand_start
                elif (
                    has_any_colon
                    and ws_left > scan_floor
                    and seg_start < at_pos
                    and _is_slashes_only(lower, seg_start, at_pos, has_pct_slash)
                ):
                    col_len = _ends_with_marker(lower, ws_left, _COLON_MARKERS)
                    if col_len:
                        seg_start, has_scheme = _scan_userinfo_left(
                            text, lower, ws_left - col_len, at_pos, scan_floor, stop_chars, has_any_scheme, has_pct_slash,
                        )

            if not has_scheme and seg_start < at_pos:
                eq_idx = text.find("=", seg_start, at_pos)
                if eq_idx != -1:
                    if has_pct_colon:
                        c_idx, _ = _find_first_marker(lower, seg_start, at_pos, _COLON_MARKERS)
                    elif has_any_colon:
                        c_idx = text.find(":", seg_start, at_pos)
                    else:
                        c_idx = -1
                    if c_idx == -1 or eq_idx < c_idx:
                        seg_start = eq_idx + 1

            should_redact = False
            if seg_start < at_pos:
                seg = text[seg_start:at_pos]
                if seg.strip() and seg != _REDACTED and (not has_red or not _EXACT_REDACT_RE.fullmatch(seg)):
                    if has_redacted_prefix:
                        # Leave bare '[REDACTED] @...' spacing intact for _redact_redacted_smuggling.
                        if not (text[at_pos - 1] in " \t" and _EXACT_REDACT_RE.fullmatch(seg.strip())):
                            should_redact = True
                    elif has_scheme:
                        check_start = _skip_leading_slashes(lower, seg_start, at_pos, has_pct_slash)
                        if has_pct_slash:
                            s_pos, _ = _find_first_marker(lower, check_start, at_pos, _SLASH_MARKERS)
                        else:
                            s_pos = text.find("/", check_start, at_pos)
                        if s_pos == -1:
                            should_redact = True
                        else:
                            if has_pct_colon:
                                c_pos, c_len = _find_first_marker(lower, check_start, at_pos, _COLON_MARKERS)
                            else:
                                c_pos, c_len = text.find(":", check_start, at_pos), 1
                            if c_pos != -1 and c_pos < s_pos:
                                before_colon = lower[check_start:c_pos] if has_pct else text[check_start:c_pos].lower()
                                after_colon = lower[c_pos + c_len:s_pos]
                                ends_slash = (text[at_pos - 1] == "/") or (
                                    has_pct_slash and bool(_ends_with_marker(lower, at_pos, _SLASH_MARKERS))
                                )
                                looks_host_port = (
                                    after_colon.isdigit()
                                    and ends_slash
                                    and ("." in before_colon or before_colon == "localhost")
                                )
                                should_redact = not looks_host_port
                            elif c_pos != -1 and is_slash:
                                should_redact = True
                            elif c_pos == -1 and not is_slash and has_pct_slash:
                                if _ends_with_marker(lower, at_pos, ("%2f", "%252f")) and "." not in lower[check_start:at_pos]:
                                    should_redact = True
                    elif has_any_colon and (
                        (c_pos := (_find_first_marker(lower, seg_start, at_pos, _COLON_MARKERS)[0] if has_pct_colon else text.find(":", seg_start, at_pos))) != -1
                    ):
                        if not seg.lower().startswith(_BENIGN_BARE_PREFIXES):
                            should_redact = True
                    elif is_slash and "/" not in seg:
                        seg_low = lower[seg_start:at_pos]
                        if (not has_pct_slash or ("%2f" not in seg_low and "%252f" not in seg_low)) and not seg_low.startswith(_BENIGN_BARE_PREFIXES):
                            should_redact = True

            if should_redact:
                out.append(text[emitted:seg_start])
                out.append(_REDACTED)
                emitted = at_pos
            if after > scan_floor:
                scan_floor = after

        if next_at != -1 and next_at < scan_floor:
            next_at = text.find("@", scan_floor)
        if next_40 != -1 and next_40 < scan_floor:
            next_40 = lower.find("%40", scan_floor)
        if next_2540 != -1 and next_2540 < scan_floor:
            next_2540 = lower.find("%2540", scan_floor)

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _strip_edge_punct(token: str) -> str:
    return token.strip(".,;:!?)}\"]'")


def _is_prose_word(token: str, *, strict_alpha: bool = False) -> bool:
    core = _strip_edge_punct(token)
    if not core:
        return True
    if _EXACT_REDACT_RE.fullmatch(core):
        return True
    if strict_alpha and core.isalpha() and core.islower():
        return True
    return core.lower() in _PROSE_WORDS


def _is_tail_safe_to_preserve(token: str) -> bool:
    core = _strip_edge_punct(token)
    if not core:
        return True
    if core.startswith("-") or core.lower().startswith(("http://", "https://")):
        return True
    return core.lower() in _TAIL_STOPWORDS


def _redact_quoted_keep_delims(raw: str) -> str:
    if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
        inner = raw[1:-1]
        if inner in _JSON_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(inner):
            return raw
        return raw[0] + _REDACTED + raw[0]
    if _EXACT_REDACT_RE.fullmatch(raw):
        return raw
    return _REDACTED


def _redact_auth_headers(text: str) -> str:
    lower = text.lower()
    auth_sub = _join("author", "ization")
    api_key_sub = _join("api-", "key")
    if (
        "digest" not in lower
        and auth_sub not in lower
        and "cookie" not in lower
        and "token" not in lower
        and "secret" not in lower
        and "key" not in lower
        and "ovh" not in lower
    ):
        return text

    def digest_repl(match: re.Match[str]) -> str:
        # Branch B (groups 5, 6): Digest [REDACTED] <tail>; preserve prose stopwords.
        if match.group(5) is not None:
            tail = match.group(6)
            if _EXACT_REDACT_RE.fullmatch(tail):
                return match.group(1) + match.group(2) + _REDACTED
            if _is_tail_safe_to_preserve(tail):
                return match.group(1) + match.group(2) + _REDACTED + " " + tail
        return match.group(1) + match.group(2) + _REDACTED

    def auth_repl(match: re.Match[str]) -> str:
        header, sep, scheme, val = match.groups()
        if scheme:
            stripped = val.strip()
            if _EXACT_REDACT_RE.fullmatch(stripped):
                return header + sep + scheme + _REDACTED
            if stripped.startswith(("\"", "'")) and len(stripped) >= 2 and stripped[-1] == stripped[0]:
                inner = stripped[1:-1]
                if not inner or _EXACT_REDACT_RE.fullmatch(inner):
                    return match.group(0)
                return header + sep + scheme + stripped[0] + _REDACTED + stripped[0]
            return header + sep + scheme + _REDACTED
        return header + sep + _redact_quoted_keep_delims(val)

    def cookie_repl(match: re.Match[str]) -> str:
        return match.group(1) + match.group(2) + _redact_quoted_keep_delims(match.group(3))

    def named_hdr_repl(match: re.Match[str]) -> str:
        header, sep, red_prefix, val = match.groups()
        has_delim = ":" in sep or "=" in sep
        if red_prefix:
            if _is_tail_safe_to_preserve(val):
                return header + sep + _REDACTED + " " + val
            return header + sep + _REDACTED
        if not has_delim and _is_prose_word(val):
            return match.group(0)
        return header + sep + _redact_quoted_keep_delims(val)

    def api_key_repl(match: re.Match[str]) -> str:
        header, sep, red_prefix, val = match.groups()
        has_delim = ":" in sep or "=" in sep
        if red_prefix:
            if _is_tail_safe_to_preserve(val):
                return header + sep + _REDACTED + " " + val
            return header + sep + _REDACTED
        if not has_delim and _is_prose_word(val):
            return match.group(0)
        return header + sep + _redact_quoted_keep_delims(val)

    if "digest" in lower:
        text = _DIGEST_RE.sub(digest_repl, text)
    if auth_sub in lower:
        text = _AUTH_HDR_RE.sub(auth_repl, text)
    if "cookie" in lower:
        text = _COOKIE_HDR_RE.sub(cookie_repl, text)
    if "token" in lower or "secret" in lower or api_key_sub in lower or "ovh" in lower:
        text = _NAMED_TOKEN_HDR_RE.sub(named_hdr_repl, text)
    if "key" in lower:
        text = _API_KEY_HDR_RE.sub(api_key_repl, text)
    return text


def _redact_cli_flags(text: str) -> str:
    has_dbl = "--" in text
    has_u = "-u" in text or "-U" in text or has_dbl
    if not has_dbl and not has_u:
        return text

    def flag_repl(match: re.Match[str]) -> str:
        flag, sep, red_prefix, val = match.groups()
        if red_prefix:
            if _is_tail_safe_to_preserve(val):
                return flag + sep + _REDACTED + " " + val
            return flag + sep + _REDACTED
        return flag + sep + _redact_quoted_keep_delims(val)

    def user_repl(match: re.Match[str]) -> str:
        flag, sep, red_prefix, val = match.groups()
        if red_prefix:
            if _is_tail_safe_to_preserve(val):
                return flag + sep + _REDACTED + " " + val
            return flag + sep + _REDACTED
        if _EXACT_REDACT_RE.fullmatch(val):
            return flag + sep + _REDACTED
        start = match.start()
        prefix_window = text[max(0, start - 64):start]
        is_curl_wget = bool(_CLI_CURL_HINT_RE.search(prefix_window))
        has_colon = ":" in val
        if not has_colon and not is_curl_wget:
            return match.group(0)
        if not has_colon and val.startswith("-"):
            return match.group(0)
        return flag + sep + _redact_quoted_keep_delims(val)

    if has_dbl:
        text = _CLI_FLAG_RE.sub(flag_repl, text)
    if has_u:
        text = _CLI_USER_RE.sub(user_repl, text)
    return text


def _redact_scheme_tokens(text: str) -> str:
    lower = text.lower()
    if "bearer" not in lower and "basic" not in lower and "token" not in lower:
        return text

    def repl(match: re.Match[str]) -> str:
        scheme, sep, red_prefix, val = match.groups()
        if red_prefix:
            if _is_tail_safe_to_preserve(val):
                return scheme + sep + _REDACTED + " " + val
            return scheme + sep + _REDACTED
        if _EXACT_REDACT_RE.fullmatch(val):
            return scheme + sep + _REDACTED
        if val in ("/", "-"):
            return match.group(0)
        if scheme.lower() == "token":
            core = _strip_edge_punct(val)
            if _is_prose_word(core, strict_alpha=True):
                return match.group(0)
        elif _is_prose_word(val):
            return match.group(0)
        return scheme + sep + _redact_quoted_keep_delims(val)

    return _SCHEME_TOK_RE.sub(repl, text)


_KV_FAST_KEYWORDS = (
    "tok", "sec", "pass", "pwd", "key", "auth", "cookie",
    "cred", "sig", "jwt", "bear", "session", "code", "ovh",
)


def _redact_kv(text: str) -> str:
    has_eq = "=" in text
    has_col = ":" in text
    has_pct = "%" in text
    if not has_eq and not has_col and not has_pct:
        return text
    low = text.lower()
    if not has_eq and not has_col and "%3d" not in low and "%253d" not in low:
        return text
    if not any(kw in low for kw in _KV_FAST_KEYWORDS):
        return text
    has_us = "_" in text
    auth_keys = (_join("author", "ization"), _join("proxy-", "author", "ization"))

    def esc_json_repl(match: re.Match[str]) -> str:
        q, key, mid, val, end_q = match.groups()
        if val.lower() in _JSON_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(val):
            return match.group(0)
        return q + key + mid + _REDACTED + end_q

    def json_repl(match: re.Match[str]) -> str:
        q, key, mid, val, end_q = match.groups()
        if val.lower() in _JSON_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(val):
            return match.group(0)
        return q + key + mid + _REDACTED + end_q

    def yaml_repl(match: re.Match[str]) -> str:
        indent, key, sep, val = match.groups()
        comment = ""
        body = val
        comment_idx = val.find(" #")
        if comment_idx != -1 and not val.startswith(("\"", "'")):
            body = val[:comment_idx].rstrip()
            comment = val[comment_idx:]
        stripped = body.strip()
        if not stripped or stripped.lower() in _YAML_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(stripped):
            return match.group(0)
        if key.lower() in auth_keys and _AUTH_SCHEME_RE.fullmatch(stripped):
            return match.group(0)
        if stripped.startswith(("\"", "'")) and len(stripped) >= 2 and stripped[-1] == stripped[0]:
            inner = stripped[1:-1]
            if not inner or _EXACT_REDACT_RE.fullmatch(inner):
                return match.group(0)
            return indent + key + sep + stripped[0] + _REDACTED + stripped[0] + comment
        return indent + key + sep + _REDACTED + comment

    def kv_repl(match: re.Match[str]) -> str:
        if not has_pct:
            start = match.start()
            if start > 0 and text[start - 1] == "-":
                return match.group(0)
        key, sep, red_prefix, val, red_tail = match.groups()
        if red_prefix:
            if not red_tail and (_is_tail_safe_to_preserve(val) or _KV_NEXT_RED_RE.fullmatch(val)):
                return key + sep + _REDACTED + " " + val
            return key + sep + _REDACTED
        if red_tail:
            return key + sep + _REDACTED
        if val.lower() in _YAML_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(val):
            return match.group(0)
        if key.lower() in auth_keys and _AUTH_SCHEME_PREFIX_RE.match(text[match.start(4):match.start(4) + 64]):
            return match.group(0)
        return key + sep + _redact_quoted_keep_delims(val)

    if '\\"' in text and has_col:
        text = (_JSON_ESC_KV_RE if has_us else _JSON_ESC_KV_NO_US_RE).sub(esc_json_repl, text)
    if has_col and ('"' in text or "'" in text):
        text = (_JSON_KV_RE if has_us else _JSON_KV_NO_US_RE).sub(json_repl, text)
    if has_col:
        text = _YAML_LINE_KV_RE.sub(yaml_repl, text)
    if has_pct:
        text = _KV_RE.sub(kv_repl, text)
    elif has_us:
        text = _KV_RAW_RE.sub(kv_repl, text)
    else:
        text = _KV_NO_US_RAW_RE.sub(kv_repl, text)
    return text


def _redact_bare_at_slash(text: str) -> str:
    has_pct = "%" in text
    if "@" not in text and not has_pct:
        return text
    if "/" not in text and not has_pct:
        return text
    if has_pct:
        low = text.lower()
        if "@" not in text and "%40" not in low and "%2540" not in low:
            return text
        if "/" not in text and "%2f" not in low and "%252f" not in low:
            return text

    def repl(match: re.Match[str]) -> str:
        sep, red_prefix, val = match.groups()
        if not red_prefix and _EXACT_REDACT_RE.fullmatch(val):
            return match.group(0)
        if not red_prefix and sep.endswith((" ", "\t")) and _is_tail_safe_to_preserve(val):
            return match.group(0)
        if red_prefix and _is_tail_safe_to_preserve(val):
            return sep + _REDACTED + " " + val
        return sep + _REDACTED

    return _AT_SLASH_TOKEN_RE.sub(repl, text)


def _redact_redacted_smuggling(text: str) -> str:
    if _REDACTED[1:-1] not in text:
        return text
    if "@" not in text and "/" not in text and "\\" not in text and ":" not in text and "%" not in text:
        return text

    def trail_repl(match: re.Match[str]) -> str:
        _red1, _sep, red_mid, val = match.groups()
        if not red_mid and _is_tail_safe_to_preserve(val):
            return match.group(0)
        return _REDACTED

    def lead_repl(match: re.Match[str]) -> str:
        sep, _red_mid, val = match.groups()
        if _is_tail_safe_to_preserve(val):
            return sep + _REDACTED + " " + val
        return sep + _REDACTED

    text = _SMUG_TRAILING_RE.sub(trail_repl, text)
    if ("] " in text or "]\t" in text) and _REDACTED[1:-1] in text:
        text = _SMUG_LEADING_RE.sub(lead_repl, text)
    return text


def sanitize_diagnostic(text: object) -> str:
    """Strip ANSI/C1/ISO-2022/bidi/controls and redact secrets in O(N) time."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    if len(text) > MAX_DIAGNOSTIC_LEN:
        text = text[:MAX_DIAGNOSTIC_LEN]
    is_ascii = text.isascii()
    if "\x1b" in text or not is_ascii:
        text = _ANSI_RE.sub("", text)
        is_ascii = text.isascii()
    if "\r" in text or not is_ascii:
        text = _LINE_NORM_RE.sub("\n", text)
    if is_ascii:
        text = text.translate(_ASCII_CTRL_TRANS)
    else:
        text = _CONTROL_CF_RE.sub("", text)
    if not text:
        return ""
    text = _redact_pem_and_ppk(text)
    text = _redact_der_blobs(text)
    text = _redact_webhooks(text)
    text = _redact_userinfo(text)
    text = _redact_bare_at_slash(text)
    text = _redact_auth_headers(text)
    text = _redact_cli_flags(text)
    text = _redact_scheme_tokens(text)
    text = _redact_kv(text)
    text = _redact_redacted_smuggling(text)
    if "_" in text or "-" in text or "." in text or "AK" in text or "AS" in text or "AI" in text:
        text = _PROVIDER_PREFIX_RE.sub(_REDACTED, text)
    text = _collapse_redacted_brackets(text)
    return text


class EvidenceError(ValueError):
    """A safe, fixed reason code for unusable shadow evidence."""


def require(ok, reason):
    if not ok:
        raise EvidenceError(reason)


def shape(record, keys):
    require(isinstance(record, dict) and set(record) == keys, "malformed-record")


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def sha(value):
    return isinstance(value, str) and bool(SHA.fullmatch(value)) and int(value, 16) != 0


def digest(node):
    return hashlib.sha256(node.encode("utf-8")).hexdigest()


def valid_node(node):
    if not isinstance(node, str):
        return False
    # No need to expose parameters here; reject controls for unambiguous IDs.
    try:
        return 0 < len(node.encode("utf-8")) <= MAX_NODE_ID and node.isprintable()
    except UnicodeEncodeError:
        return False


def validate_path(path):
    """Validate an input or output filesystem path without resolving symlinks."""
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise EvidenceError("invalid-input-path") from exc
    require(isinstance(raw, str), "invalid-input-path")
    require(0 < len(raw) <= MAX_PATH_LEN, "invalid-input-path")
    require(not _PATH_BAD_CHAR_RE.search(raw), "invalid-input-path")
    try:
        require(len(raw.encode("utf-8")) <= MAX_PATH_LEN, "invalid-input-path")
    except UnicodeEncodeError as exc:
        raise EvidenceError("invalid-input-path") from exc
    require(raw != "." and not raw.startswith("-"), "invalid-input-path")
    require(".." not in raw.replace("\\", "/").split("/"), "invalid-input-path")
    return Path(raw)


def validate_identity(identity):
    shape(identity, IDENTITY)
    event = identity["event"]
    require(event in ("pull_request", "push"), "unsupported-event")
    require(sha(identity["tested_sha"]), "invalid-tested-sha")
    require(integer(identity["run_id"], 1, 2**63 - 1), "invalid-run")
    require(integer(identity["run_attempt"], 1, 2**31 - 1), "invalid-attempt")
    v = identity["selector_version"]
    require(isinstance(v, str) and bool(VERSION.fullmatch(v)), "invalid-selector-version")
    if event == "pull_request":
        require(sha(identity["pr_head_sha"]) and sha(identity["pr_base_sha"]), "missing-comparison-base")
        require(integer(identity["pr_number"], 1, 2**31 - 1), "invalid-pr-number")
        require(identity["push_before_sha"] is None, "mixed-event-provenance")
    else:
        require(sha(identity["push_before_sha"]), "missing-comparison-base")
        require(all(identity[key] is None for key in ("pr_head_sha", "pr_base_sha", "pr_number")),
                "mixed-event-provenance")


def validate_top(record, keys):
    shape(record, keys | {"schema", "identity"})
    require(integer(record["schema"], SCHEMA, SCHEMA), "unknown-schema")
    validate_identity(record["identity"])


def compare(prediction, outcome):
    """Return an observation; unusable inputs never imply a successful match."""
    try:
        prediction_keys = {"plan", "selected", "exclusions"}
        selected_hashed = isinstance(prediction, dict) and "node_encoding" in prediction
        if selected_hashed:
            prediction_keys.add("node_encoding")
        validate_top(prediction, prediction_keys)
        outcome_keys = {"session_complete", "pytest_exit", "collected", "results"}
        hashed = isinstance(outcome, dict) and "node_encoding" in outcome
        if hashed:
            outcome_keys.add("node_encoding")
        validate_top(outcome, outcome_keys)
        require(not hashed or outcome["node_encoding"] == "sha256", "invalid-node-encoding")
        require(not selected_hashed or (hashed and prediction["node_encoding"] == "sha256"),
                "incompatible-selection-encoding")
        identity = prediction["identity"]
        require(identity == outcome["identity"], "provenance-mismatch")
        plan = prediction["plan"]
        require(plan in ("select", "full"), "invalid-plan")
        require(plan == "select", "full-plan")
        selected = prediction["selected"]
        require(isinstance(selected, list) and 0 < len(selected) <= MAX_SELECTED, "invalid-selection")
        require(all(valid_node(node) for node in selected), "invalid-node-id")
        if selected_hashed:
            require(all(bool(DIGEST.fullmatch(node)) for node in selected), "invalid-node-digest")
        selected_set = {digest(node) if hashed and not selected_hashed else node for node in selected}
        require(len(selected_set) == len(selected), "duplicate-selection")
        exclusions = prediction["exclusions"]
        require(isinstance(exclusions, dict) and set(exclusions) <= EXCLUSIONS, "invalid-exclusions")
        require(all(integer(count, 1, MAX_COLLECTED) for count in exclusions.values()), "invalid-exclusions")
        require(outcome["session_complete"] is True, "incomplete-session")
        require(integer(outcome["pytest_exit"], 0, 1), "ineligible-pytest-exit")
        collected = outcome["collected"]
        results = outcome["results"]
        require(integer(collected, 1, MAX_COLLECTED) and isinstance(results, list)
                and len(results) == collected, "incomplete-results")
        observed = {}
        for result in results:
            require(isinstance(result, list) and len(result) == 2, "malformed-outcome")
            node, status = result
            require(valid_node(node), "invalid-node-id")
            if hashed:
                require(bool(DIGEST.fullmatch(node)), "invalid-node-digest")
            require(isinstance(status, str) and status in STATUSES, "invalid-outcome")
            require(node not in observed, "duplicate-outcome")
            observed[node] = status
        require(selected_set <= observed.keys(), "selection-not-collected")
        require(sum(exclusions.values()) == collected - len(selected), "inconsistent-exclusions")
        require(collected > len(selected), "no-omitted-tests")
        require(any(observed[node] != "skipped" for node in selected_set), "selection-all-skipped")
        failed = {node for node, status in observed.items() if status in {"failed", "error"}}
        require(outcome["pytest_exit"] == int(bool(failed)), "inconsistent-pytest-exit")
        missed = failed - selected_set
        return {
            "schema": SCHEMA,
            "status": "miss" if missed else "match",
            "identity": identity.copy(),
            "counts": {
                "collected": collected, "selected": len(selected), "failed": len(failed),
                "failed_selected": len(failed & selected_set), "missed": len(missed),
            },
            "exclusions": dict(exclusions),
            "selected_sha256": sorted(node if selected_hashed else digest(node) for node in selected),
            "missed_sha256_sample": sorted(node if hashed else digest(node) for node in missed)[:MAX_SHOWN_MISSES],
        }
    except EvidenceError as exc:
        return {"schema": SCHEMA, "status": "unknown", "reason": str(exc)}


def summarize(observations):
    """Only completed PR observations count, once per submitted PR head.

    The caller must supply outputs of compare(), not JSON from an untrusted job.
    Do not turn this into an enforcement decision or a PR-side trust boundary.
    """
    heads = {}
    attempts = {}
    for observation in observations:
        if observation["status"] not in {"match", "miss"}:
            continue
        identity = observation["identity"]
        if identity["event"] != "pull_request":
            continue
        attempt = identity["run_id"], identity["run_attempt"]
        previous = attempts.setdefault(attempt, observation)
        # One run attempt cannot legitimately report two different observations
        # for this single job. Do not hide conflicting completed evidence.
        require(previous == observation, "conflicting-attempt")
        head = identity["pr_head_sha"]
        prior = heads.get(head)
        heads[head] = "miss" if observation["status"] == "miss" or prior == "miss" else "match"
    counts = Counter(heads.values())
    prs = {o["identity"]["pr_number"] for o in attempts.values()}
    return {"eligible_heads": len(heads), "distinct_prs": len(prs),
            "matched_heads": counts["match"], "heads_with_misses": counts["miss"]}


def _check_no_surrogates(value):
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            require(not _SURROGATE_RE.search(item), "invalid-json-encoding")
        elif isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str):
                    require(not _SURROGATE_RE.search(key), "invalid-json-encoding")
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


def _check_json_depth(text):
    in_string = False
    stack: list[str] = []
    for match in _JSON_DELIM_RE.finditer(text):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
            continue
        if tok == '"':
            in_string = True
        elif tok in "{[":
            expected = "}" if tok == "{" else "]"
            stack.append(expected)
            require(len(stack) <= MAX_JSON_DEPTH, "json-too-deep")
        elif tok in "}]":
            require(bool(stack) and stack.pop() == tok, "unreadable-input")
        else:
            raise EvidenceError("unreadable-input")
    require(not in_string and not stack, "unreadable-input")


def _parse_json_int(raw):
    digits = raw[1:] if raw.startswith("-") else raw
    require(len(digits) <= MAX_INT_DIGITS, "invalid-json-number")
    return int(raw)


def _parse_json_float(raw):
    require(len(raw) <= MAX_FLOAT_CHARS, "invalid-json-number")
    value = float(raw)
    require(math.isfinite(value), "invalid-json-number")
    return value


def _reject_json_constant(_value):
    raise EvidenceError("invalid-json-number")


def no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        require(not _SURROGATE_RE.search(key), "invalid-json-encoding")
        require(key not in result, "duplicate-json-key")
        result[key] = value
    return result


def parse_json_bytes(data):
    """Decode bounded UTF-8 JSON with depth, duplicate-key, number, and surrogate guards."""
    require(isinstance(data, (bytes, bytearray)), "unreadable-input")
    require(len(data) <= MAX_INPUT, "oversized-input")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise EvidenceError("invalid-json-encoding") from exc
    require(not text.startswith("\ufeff"), "invalid-json-encoding")
    _check_json_depth(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=no_duplicate_keys,
            parse_int=_parse_json_int,
            parse_float=_parse_json_float,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as exc:
        raise EvidenceError("json-too-deep") from exc
    _check_no_surrogates(parsed)
    return parsed


def _read_bounded_fd(fd):
    buf = bytearray()
    while len(buf) <= MAX_INPUT:
        to_read = min(65536, (MAX_INPUT + 1) - len(buf))
        try:
            chunk = os.read(fd, to_read)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if not chunk:
            break
        buf.extend(chunk)
    require(len(buf) <= MAX_INPUT, "oversized-input")
    return bytes(buf)


def read_input(path):
    target = validate_path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(target, flags)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode), "unreadable-input")
        require(st.st_nlink == 1, "unreadable-input")
        require(st.st_size <= MAX_INPUT, "oversized-input")
        data = _read_bounded_fd(fd)
        st_after = os.fstat(fd)
        require(stat.S_ISREG(st_after.st_mode) and st_after.st_nlink == 1, "unreadable-input")
    finally:
        os.close(fd)
    return parse_json_bytes(data)


def atomic_write_json(path, payload):
    """Atomically write bounded JSON to a regular, non-hardlinked file with mode 0o600."""
    target = validate_path(path)
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    require(len(data) <= MAX_INPUT, "oversized-input")
    parent = target.parent
    try:
        existing = os.lstat(target)
    except FileNotFoundError:
        existing = None
    if existing is not None:
        require(stat.S_ISREG(existing.st_mode) and existing.st_nlink == 1, "invalid-output-path")
    parent_st = os.lstat(parent)
    require(stat.S_ISDIR(parent_st.st_mode), "invalid-output-path")
    fd, tmp_name = tempfile.mkstemp(prefix=".evidence-", dir=parent)
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        tmp_st = os.fstat(fd)
        require(stat.S_ISREG(tmp_st.st_mode) and tmp_st.st_nlink == 1, "invalid-output-path")
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        try:
            existing_now = os.lstat(target)
        except FileNotFoundError:
            existing_now = None
        if existing_now is not None:
            require(stat.S_ISREG(existing_now.st_mode) and existing_now.st_nlink == 1, "invalid-output-path")
        os.replace(tmp_name, target)
        replaced = True
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(parent, dir_flags)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if fd != -1:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        safe = _LINE_NORM_RE.sub(" ", sanitize_diagnostic(message)).replace("\t", " ")
        sys.stderr.write(f"error: {safe}\n")
        raise SystemExit(2)


def main():
    parser = _SafeArgumentParser(
        description="Compare two report-only CI shadow records.",
        allow_abbrev=False,
    )
    parser.add_argument("prediction", type=str)
    parser.add_argument("outcome", type=str)
    args = parser.parse_args()
    try:
        result = compare(read_input(args.prediction), read_input(args.outcome))
    except EvidenceError as exc:
        result = {"schema": SCHEMA, "status": "unknown", "reason": str(exc)}
    except (OSError, UnicodeError, ValueError, RecursionError):
        # Do not leak filenames, raw node IDs, or exception context.
        result = {"schema": SCHEMA, "status": "unknown", "reason": "unreadable-input"}
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
