"""Default-off Linux pytest shadow harness. Never chooses or skips tests."""
from __future__ import annotations

import base64
import binascii
import errno
import importlib.util
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ARGS = ["tests/", "-q"]
DIR = re.compile(r"ade-shadow-[a-z0-9_]{8}")
SHA40_RE = re.compile(r"[0-9a-f]{40}")
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
ALLOWED_MODULES = frozenset({
    "ade_pytest_shadow_collect.py",
    "pytest-shadow-evidence.py",
    "pytest-shadow-predict.py",
})

MAX_HOME_LEN = 4096
MAX_PATH_LEN = 4096
MAX_ENV_LEN = 4096
MAX_STAGE_NAME_LEN = 64
MAX_INPUT = 8 * 1024 * 1024
MAX_OUTPUT = 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_INT_DIGITS = 64
MAX_FLOAT_CHARS = 64
MAX_DIAGNOSTIC_LEN = 1024 * 1024
GIT_TIMEOUT_SECONDS = 2.0
GIT_MAX_OUTPUT = 4096
_READ_CHUNK = 65536


def _join(*parts: str) -> str:
    return "".join(parts)


_RED_WORD = _join("RED", "ACTED")
_REDACTED = _join("[", _RED_WORD, "]")
_RED_TOK = _join(r"(?<!\[)\[+", _RED_WORD, r"\]+")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ENV_INT_RE = re.compile(r"[0-9]+")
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
_ASCII_CTRL_TRANS = {c: None for c in (*range(0x00, 0x09), 0x0B, 0x0C, *range(0x0E, 0x20), 0x7F)}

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
_PPK_END_RE = re.compile(
    _join(r"(?:Private", "-MAC|", "Private", "-Hash):[ \t]*[0-9a-fA-F]+"),
    re.IGNORECASE,
)
_PPK_HDRLESS_START_RE = re.compile(
    _join(r"(?:Public", "-Lines|", "Private", "-Lines|", "Private", "-MAC|", "Private", "-Hash):"),
    re.IGNORECASE,
)
_PPK_COUNT_RE = re.compile(
    _join(r"(?:Public", "|Private)", r"-Lines:[ \t]*(\d+)"),
    re.IGNORECASE,
)
_PPK_BACK_B64_RE = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_PREV_NL_MARKERS = (r"\\r\\n", r"\r\n", r"\\n", r"\\r", r"\n", r"\r", "\n")
_PEM_META_RE = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|Hash):", re.IGNORECASE)
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_BLOCK_START_RE = re.compile(
    "(?:" + _PEM_BEGIN_RE.pattern + "|" + _PPK_BEGIN_RE.pattern + "|" + _PPK_HDRLESS_START_RE.pattern + ")",
    re.IGNORECASE,
)
# Exclude '=' from both lookbehind and body so key=MIIE... matches cleanly.
_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{58,}={0,2}")
_ESC_NL_RE = re.compile(r"\\\\r\\\\n|\\\\n|\\\\r|\\r\\n|\\n|\\r|\n")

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
        r"[A-Za-z0-9_-]+", _SLASH_SEP, r"[A-Za-z0-9_-]+", _SLASH_SEP, r"[A-Za-z0-9_-]+",
    )
    + "|"
    + _join(
        r"((?i:", _SLASH_SEP, "api", _SLASH_SEP, r"(?:v\d+", _SLASH_SEP, r")?",
        "web", "hooks", _SLASH_SEP, "))",
        r"\d+", _SLASH_SEP, r"[A-Za-z0-9._-]+",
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
_UI_STOP_RE = re.compile(r"[ \t\r\n\"'<>(){};,?#]")
_UI_STOP_CHARS = frozenset(" \t\r\n\"'<>(){};,?#")
_HOST_STOP_CHARS = frozenset(" \t\r\n\"'/?#,;)]}><")
_BENIGN_BARE_PREFIXES = (
    _join("mail", "to:"),
    _join("mail", "to%3a"),
    _join("mail", "to%253a"),
    "email:",
    "email%3a",
    "email%253a",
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

_HDR_BOUND = r"(?:(?<![A-Za-z0-9_-])|(?<=\\[rn]))"
_DIGEST_KEY = r"(?:response|username|nonce|cnonce|opaque|realm|qop|algorithm|nc|uri|userhash)"
_DIGEST_VAL = (
    r"(?:\\\"[^\\\"\r\n]*(?:(?:\\\\|\\(?![\\\"\r\n]))[^\\\"\r\n]*)*\\\""
    r"|\"[^\"\\\r\n]*(?:\\.[^\"\\\r\n]*)*(?:\"|$)"
    r"|'[^'\\\r\n]*(?:\\.[^'\\\r\n]*)*(?:'|$)"
    r"|(?:" + _RED_TOK + r"[ \t]+)*(?:" + _RED_TOK + r"|(?:(?!\\[rn])[^\s,;)\"'])+))"
)
_DIGEST_RE = re.compile(
    r"(?i)" + _HDR_BOUND + r"(" + _join("Di", "gest") + r")([ \t]+)"
    r"(?:"
    r"((?:" + _RED_TOK + r"[ \t]+)+)?"
    r"("
    + _DIGEST_KEY + r"[ \t]*=[ \t]*" + _DIGEST_VAL
    + r"(?:[ \t]*,?[ \t]*" + _DIGEST_KEY + r"[ \t]*=[ \t]*" + _DIGEST_VAL + r")*"
    r")"
    r"|"
    r"((?:" + _RED_TOK + r"[ \t]+)+)"
    r"(" + _RED_TOK + r"|(?:(?!\\[rn])[^\s,;)\"'])+)"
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
        r"(?i)", _HDR_BOUND, r"((?:Proxy-)?", "Author", "ization)([ \t]*[:=][ \t]*)",
        r"((?:Bea", "rer|Ba", "sic|To", "ken|Di", "gest|OAuth|Negotiate|AWS4-HMAC-SHA256|Api", "Key)[ \t]+)?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|(?:(?!\\[rn])[^\r\n\"',;}])+)",
    )
)
_COOKIE_HDR_RE = re.compile(
    _join(
        r"(?i)", _HDR_BOUND, r"((?:Set-)?", "Coo", "kie)([ \t]*[:=][ \t]*)",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|(?:(?!\\[rn])[^\r\n\"'}])+)",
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
        r"(?i)", _HDR_BOUND, r"(X-(?:Auth|Access|Refresh|Gitlab|CSRF|XSRF)-", "Tok", "en",
        r"|X-", "Sec", "ret(?:-", "Key)?",
        r"|(?:Private|Job|Deploy)-", "Tok", "en",
        r"|X-Amz-", "Sec", "urity-", "Tok", "en",
        r"|X-Goog-", "Api-", "Key",
        r"|X-Ovh-(?:Application(?:-", "Sec", "ret|-Key)?|App-(?:Key|", "Sec", "ret)|Consumer(?:-Key)?|", "Sig", "nature|", "Sec", "ret)",
        r")([ \t]*[:=][ \t]*|[ \t]+)",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|(?:(?!\\[rn])[^\s,;\"')\]}>])+)",
    )
)
_API_KEY_HDR_RE = re.compile(
    _join(
        r"(?i)", _HDR_BOUND, r"(X-", "Api", "[-_]", "Key", "|", "Api", "[-_]", "Key", "|", "Api", "Key", ")",
        r"([ \t]*[:=][ \t]*|[ \t]+)",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|(?:(?!\\[rn])[^\s,;\"')\]}>])+)",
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
_CLI_USER_ATOM = _join(
    r"(?:\[", _RED_WORD, r"\]|\[(?!", _RED_WORD, r"\])|[^\s,;\"')\]}>\[]+)",
)
_CLI_USER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(",
        "--(?:proxy-)?", "us", "er",
        "|-[uU]",
        r")([=]|[ \t]+|(?=[A-Za-z0-9._:/\[%-]))",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|" + _CLI_USER_ATOM + r"+)",
        r"([ \t]*:(?!//)[ \t]*" + _CLI_USER_ATOM + r"+)?",
    )
)
_CLI_CURL_HINT_RE = re.compile(r"(?:^|[;&|]\s*|\s)(?:curl|wget)\s", re.IGNORECASE)

_SCHEME_TOK_RE = re.compile(
    _join(
        r"(?i)", _HDR_BOUND, r"(Bea", "rer|Ba", "sic|To", "ken)([ \t]+)",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|(?:(?!\\[rn])[^\s,;\"')\]}>])+)",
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
    "set-cook", "ie|cook", "ie|",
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
    "set[-_]cook", "ie|cook", "ie|",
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
    r"([^\\\"\r\n]*(?:(?:\\\\\\\"|\\\\|\\(?![\\\"\r\n]))[^\\\"\r\n]*)*)(\1)",
    re.IGNORECASE,
)
_JSON_ESC_KV_NO_US_RE = re.compile(
    r"(\\{1,2}\")(" + _SECRET_KEY_NO_US_ALT + r")(\1[ \t]*:[ \t]*\1)"
    r"([^\\\"\r\n]*(?:(?:\\\\\\\"|\\\\|\\(?![\\\"\r\n]))[^\\\"\r\n]*)*)(\1)",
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
_KV_VAL_SEP = r"(?:/+(?:@(?:/|%2[fF]|%252[fF])?)?|@(?:/|%2[fF]|%252[fF])?|:)"
_KV_NO_US_FAST_RE = re.compile(
    r"(?i)\b("
    + _SECRET_KEY_NO_US_ALT
    + r"|(?<=[?&;#])key"
    + r")([ \t]*(?:=|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:" + _KV_VAL_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
    + r"|[A-Za-z0-9-]+=" + _RED_TOK
    + r"|[^\s&;\"',)\]}>#?]+)"
    + _KV_TAIL_RED,
)
_KV_FAST_RE = re.compile(
    r"(?i)\b("
    + _SECRET_KEY_ALT
    + r"|(?<=[?&;#])key"
    + r")([ \t]*(?:=|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:" + _KV_VAL_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
    + r"|[A-Za-z0-9_-]+=" + _RED_TOK
    + r"|[^\s&;\"',)\]}>#?]+)"
    + _KV_TAIL_RED,
)
_KV_NO_US_RAW_RE = re.compile(
    r"(?i)" + _HDR_BOUND + r"("
    + _SECRET_KEY_NO_US_ALT
    + r"|(?<=[?&;#])key"
    + r")([ \t]*(?:=|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:" + _KV_VAL_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
    + r"|[A-Za-z0-9-]+=" + _RED_TOK
    + r"|(?:(?!\\[rn])[^\s&;\"',)\]}>#?])+)"
    + _KV_TAIL_RED,
)
_KV_RAW_RE = re.compile(
    r"(?i)" + _HDR_BOUND + r"("
    + _SECRET_KEY_ALT
    + r"|(?<=[?&;#])key"
    + r")([ \t]*(?:=|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:" + _KV_VAL_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
    + r"|[A-Za-z0-9_-]+=" + _RED_TOK
    + r"|(?:(?!\\[rn])[^\s&;\"',)\]}>#?])+)"
    + _KV_TAIL_RED,
)
_PCT_ATOM = r"(?:[^%\s&;\"',)\]}>#?]+|%(?!26|2526|3[fF]|253[fF]|23|2523))"
_QUERY_BOUND = r"(?:(?<![A-Za-z0-9_-])|(?<=%3[fF])|(?<=%253[fF])|(?<=%26)|(?<=%2526)|(?<=%3[bB])|(?<=%253[bB])|(?<=%23)|(?<=%2523))"
_KV_RE = re.compile(
    r"(?i)" + _QUERY_BOUND + r"("
    + _SECRET_KEY_ALT
    + r"|(?:(?<=[?&;#])|(?<=%3[fF])|(?<=%253[fF])|(?<=%26)|(?<=%2526)|(?<=%3[bB])|(?<=%253[bB])|(?<=%23)|(?<=%2523))key"
    + r")([ \t]*(?:=|%3[dD]|%253[dD]|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:(?:(?:/|%2[fF]|%252[fF])+(?:(?:@|%40|%2540)(?:/|%2[fF]|%252[fF])?)?|(?:@|%40|%2540)(?:/|%2[fF]|%252[fF])?|:)(?:" + _RED_TOK + r"|" + _PCT_ATOM + r"+))*"
    + r"|[A-Za-z0-9_-]+=" + _RED_TOK
    + r"|" + _PCT_ATOM + r"+)"
    + r"((?:[ \t]+" + _RED_TOK + r"(?:(?:@|%40|%2540|(?:/|%2[fF]|%252[fF])+|:)" + _PCT_ATOM + r"+|[ \t]+(?!(?:[A-Za-z0-9_-]+(?:[:=]|%3[dD]|%253[dD])|https?://|-))" + _PCT_ATOM + r"+)?)*)",
)
_AT_SLASH_TOKEN_RE = re.compile(
    r"((?:@|%40|%2540)(?:[ \t]|%20|%2520)*(?:/|%2[fF]|%252[fF])(?:[ \t]|%20|%2520)*)"
    r"((?:" + _RED_TOK + r"[ \t]+)*)"
    r"(" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+)"
)
_AT_SLASH_RAW_RE = re.compile(
    r"(@[ \t]*/[ \t]*)"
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
        r"((?:/|%2[fF]|%252[fF])+[ \t]*(?:@|%40|%2540)(?:[ \t]|%20|%2520)*(?:/|%2[fF]|%252[fF])?"
        r"|[ \t]+(?:@|%40|%2540)(?:(?:[ \t]|%20|%2520)*(?:/|%2[fF]|%252[fF]))?"
        r"|[ \t]*(?:@|%40|%2540)(?:[ \t]|%20|%2520)+(?:/|%2[fF]|%252[fF])"
        r"|[ \t]*(?:@|%40|%2540)(?:[ \t]|%20|%2520)*(?:/|%2[fF]|%252[fF])"
        r"|[ \t]*(?:@|%40|%2540)[ \t]+"
        r"|[ \t]*(?:@|%40|%2540):(?:[ \t]*(?:/|%2[fF]|%252[fF]))"
        r"|[ \t]*:(?:[ \t]*(?:/|%2[fF]|%252[fF]))"
        r"|[ \t]+/+[ \t]*"
        r"|[ \t]*(?:%2[fF]|%252[fF])+"
        r"|[ \t]*//+"
        r"|/(?!$))[ \t]*",
        r"((?:", _RED_TOK, r"[ \t]+)*)",
        r"(", _RED_TOK, r"|[^\s&;\"',)\]}>#?]+)",
    )
)
_SMUG_PRE_AT_RED_RE = re.compile(
    _join(r"(?:@|%40|%2540)[ \t]*", r"(", _RED_TOK, r")"),
)
_PRE_AT_STOP_CHARS = frozenset(" \t\r\n&;\"',)]}>#?@")
_AGE_KEY_RE = re.compile(
    _join(r"(?<![A-Za-z0-9])", "AGE-", "SEC", "RET-", "KEY-", r"1[A-Za-z0-9]{16,}"),
    re.IGNORECASE,
)

_PROVIDER_PREFIX_RE = re.compile(
    "(?:"
    + _join(r"\b", "gh", r"[pousr]_", r"[A-Za-z0-9_]{16,}")
    + "|" + _join(r"\b", "git", "hub_pat_", r"[A-Za-z0-9_]{16,}")
    + "|" + _join(r"\b", "xo", r"x[bpars]-", r"[A-Za-z0-9-]{10,}")
    + "|" + _join(r"\b", "(?:AK", "|AS)", "IA", r"[0-9A-Z]{16}\b")
    + "|" + _join(r"\b", "sk", "-(?:ant-|proj-)?", r"[A-Za-z0-9_-]{16,}")
    + "|" + _join(r"\b", "AI", "za", r"[0-9A-Za-z_-]{30,}")
    + "|" + _join(r"\b", "wh", "sec_", r"[A-Za-z0-9_-]{10,}")
    + "|" + _join(r"\b", "py", "pi-", r"[A-Za-z0-9_-]{10,}")
    + "|" + _join(r"\b", "hf", "_", r"[A-Za-z0-9]{12,}")
    + "|" + _join(r"\b", "eyJ", r"[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
    + ")"
)

_EXACT_REDACT_RE = re.compile(r"^\[+" + _RED_WORD + r"\]+$")
_KV_NEXT_RED_RE = re.compile(r"^[A-Za-z0-9_-]+=" + _RED_TOK + r"$")
_AUTH_SCHEME_PREFIX_RE = re.compile(
    _join(
        r"(?i)^(?:Bea", "rer|Ba", "sic|To", "ken|Di", "gest|OAuth|Negotiate|AWS4-HMAC-SHA256|Api",
        r"Key)[ \t]+", _RED_TOK, r"(?:$|[\s,;\"')])",
    )
)
_YAML_KEEP_LITERALS = frozenset({"null", "none", "~", "true", "false", "[]", "{}"})
_JSON_KEEP_LITERALS = frozenset({"", "null", "none", "true", "false"})
_KV_FAST_KEYWORDS = (
    "tok", "sec", "pass", "pwd", "key", "auth", _join("cook", "ie"),
    "cred", "sig", "jwt", "bear", "sess", "code", "ovh",
)


def _collapse_redacted_brackets(text: str) -> str:
    if f"[{_REDACTED}]" not in text:
        return text
    n = len(text)
    out: list[str] = []
    floor = 0
    pos = 0
    red_len = len(_REDACTED)
    while pos < n:
        hit = text.find(_REDACTED, pos)
        if hit == -1:
            out.append(text[floor:])
            break
        left = hit
        while left > floor and text[left - 1] == "[":
            left -= 1
        right = hit + red_len
        while right < n and text[right] == "]":
            right += 1
        extra = min(hit - left, right - (hit + red_len))
        if extra > 0:
            out.append(text[floor:hit - extra])
            out.append(_REDACTED)
            floor = hit + red_len + extra
        else:
            out.append(text[floor:hit + red_len])
            floor = hit + red_len
        pos = floor
    return "".join(out)


def _find_line_end(text: str, pos: int, n: int) -> tuple[int, int]:
    """Return (content_end, next_line_start) stopping at real/escaped newlines or unescaped quote."""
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


def _is_ppk_back_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if _PPK_HEADER_RE.match(stripped):
        return True
    if len(stripped) >= 4 and stripped.startswith("AAAA") and _PPK_BACK_B64_RE.fullmatch(stripped):
        return True
    return (
        len(stripped) >= 8
        and bool(_PPK_BACK_B64_RE.fullmatch(stripped))
        and not (stripped.isalpha() and stripped.islower())
    )


def _find_prev_line_bounds(text: str, line_start: int, floor: int) -> tuple[int, int] | None:
    if line_start <= floor:
        return None
    marker_len = 0
    for marker in _PREV_NL_MARKERS:
        if text.endswith(marker, floor, line_start):
            marker_len = len(marker)
            break
    if marker_len == 0:
        return None
    prev_end = line_start - marker_len
    i = prev_end
    while i > floor:
        ch = text[i - 1]
        if ch in "\"'\n":
            break
        if ch in "nr" and any(text.endswith(mk, floor, i) for mk in _PREV_NL_MARKERS):
            break
        i -= 1
    return i, prev_end


def _find_ppk_back_start(text: str, match_start: int, floor: int) -> int:
    line_start = match_start
    while line_start > floor and text[line_start - 1] in " \t":
        line_start -= 1
    if line_start > floor and text[line_start - 1] not in "\"'\n":
        if not any(text.endswith(mk, floor, line_start) for mk in _PREV_NL_MARKERS):
            return match_start
    block_start = line_start
    cur_start = line_start
    while cur_start > floor:
        bounds = _find_prev_line_bounds(text, cur_start, floor)
        if bounds is None:
            break
        prev_start, prev_end = bounds
        if not _is_ppk_back_line(text[prev_start:prev_end]):
            break
        block_start = prev_start
        cur_start = prev_start
    return block_start


def _redact_pem_and_ppk(text: str) -> str:
    n = len(text)
    lower = text.lower()
    if (
        "-----" not in text
        and "putty" not in lower
        and "private-lines:" not in lower
        and "public-lines:" not in lower
        and "private-mac:" not in lower
        and "private-hash:" not in lower
    ):
        return text
    out: list[str] = []
    pos = 0
    while pos < n:
        m = _BLOCK_START_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        token = m.group(0)
        if token.startswith("-----"):
            out.append(text[pos:m.start()])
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
            tok_low = token.lower()
            is_hdrless = tok_low.startswith(("public-lines:", "private-lines:", "private-mac:", "private-hash:"))
            block_start = _find_ppk_back_start(text, m.start(), pos) if is_hdrless else m.start()
            out.append(text[pos:block_start])
            line_end, nxt = _find_line_end(text, m.end(), n)
            if tok_low.startswith(("private-mac:", "private-hash:")):
                end_m = _PPK_END_RE.match(text, m.start())
                cursor = end_m.end() if end_m else line_end
                if not end_m:
                    while cursor > m.end() and text[cursor - 1] in "',;)]}":
                        cursor -= 1
                out.append(_REDACTED)
                pos = max(cursor, m.end())
                continue
            count_m = _PPK_COUNT_RE.match(text, m.start(), line_end)
            rem_lines = min(int(count_m.group(1)), n) if count_m else 0
            cursor = nxt
            while cursor < n:
                cur_end, cur_nxt = _find_line_end(text, cursor, n)
                line = text[cursor:cur_end]
                stripped_left = line.lstrip()
                end_m = _PPK_END_RE.match(stripped_left)
                if end_m:
                    cursor = cursor + (len(line) - len(stripped_left)) + end_m.end()
                    break
                if stripped_left.startswith("-----"):
                    break
                if _PPK_HEADER_RE.match(stripped_left):
                    cm = _PPK_COUNT_RE.match(stripped_left)
                    if cm:
                        rem_lines = min(int(cm.group(1)), n)
                    cursor = cur_nxt
                    if cur_nxt == cur_end:
                        break
                    continue
                if rem_lines > 0 and stripped_left:
                    if _B64_LINE_RE.fullmatch(stripped_left.strip()):
                        cursor = cur_nxt
                        rem_lines -= 1
                        if cur_nxt == cur_end:
                            break
                        continue
                    stop_idx = -1
                    for idx_c, ch_c in enumerate(line):
                        if ch_c in "'}])":
                            stop_idx = idx_c
                            break
                    if stop_idx != -1:
                        cursor = cursor + stop_idx
                        break
                    cursor = cur_nxt
                    rem_lines -= 1
                    if cur_nxt == cur_end:
                        break
                    continue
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
    if "cord" not in lower and "slack" not in lower and "hook" not in lower:
        return text

    def repl(match: re.Match[str]) -> str:
        prefix = match.group(1) or match.group(2) or match.group(3)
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
    wlen = len(_RED_WORD)
    while cur > floor:
        i = cur
        while i > floor and text[i - 1] in " \t":
            i -= 1
        if i == cur:
            break
        if i > floor and text[i - 1] == "]":
            j = i
            while j > floor and text[j - 1] == "]":
                j -= 1
            if j - floor >= wlen and text[j - wlen:j] == _RED_WORD:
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
            if _ends_with_marker(lower_cache, len(lower_cache), _SCHEME_MARKERS):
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
    has_any_scheme: bool,
    has_pct_slash: bool,
) -> tuple[int, bool]:
    stop_chars = _UI_STOP_CHARS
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


def _find_last_slash_end(lower: str, start: int, end: int, has_pct_slash: bool) -> int:
    i = end
    while i > start:
        if lower[i - 1] == "/":
            return i
        if has_pct_slash:
            if i - 3 >= start and lower.startswith("%2f", i - 3):
                return i
            if i - 5 >= start and lower.startswith("%252f", i - 5):
                return i
        i -= 1
    return -1


def _trim_trailing_slashes(lower: str, start: int, end: int, has_pct_slash: bool) -> int:
    i = end
    while i > start:
        if lower[i - 1] == "/":
            i -= 1
        elif has_pct_slash and i - 3 >= start and lower.startswith("%2f", i - 3):
            i -= 3
        elif has_pct_slash and i - 5 >= start and lower.startswith("%252f", i - 5):
            i -= 5
        else:
            break
    return i


def _is_slash_colon_ws_only(lower: str, start: int, end: int, has_pct_slash: bool, has_pct_colon: bool) -> bool:
    i = start
    while i < end:
        ch = lower[i]
        if ch in " \t/:":
            i += 1
        elif has_pct_slash and lower.startswith("%2f", i) and i + 3 <= end:
            i += 3
        elif has_pct_slash and lower.startswith("%252f", i) and i + 5 <= end:
            i += 5
        elif has_pct_colon and lower.startswith("%3a", i) and i + 3 <= end:
            i += 3
        elif has_pct_colon and lower.startswith("%253a", i) and i + 5 <= end:
            i += 5
        else:
            return False
    return True


def _scan_slash_colon_left(
    text: str,
    lower: str,
    end_pos: int,
    floor: int,
    has_any_scheme: bool,
    has_pct_slash: bool,
    has_pct_colon: bool,
) -> int:
    i = end_pos
    saw_slash = False
    saw_colon = False
    while i > floor:
        ch = text[i - 1]
        if ch in " \t":
            i -= 1
            continue
        if ch == "/":
            saw_slash = True
            i -= 1
            continue
        if ch == ":":
            saw_colon = True
            i -= 1
            continue
        if has_pct_slash:
            slen = _ends_with_marker(lower, i, ("%2f", "%252f"))
            if slen:
                saw_slash = True
                i -= slen
                continue
        if has_pct_colon:
            clen = _ends_with_marker(lower, i, ("%3a", "%253a"))
            if clen:
                saw_colon = True
                i -= clen
                continue
        break
    if not (saw_slash and saw_colon) or i <= floor or text[i - 1] in _UI_STOP_CHARS:
        return -1
    cand_start, cand_scheme = _scan_userinfo_left(
        text, lower, i, i, floor, has_any_scheme, has_pct_slash,
    )
    if cand_start == i:
        return -1
    if not cand_scheme and lower[cand_start:i] in _KNOWN_SCHEMES:
        return -1
    return cand_start


def _scan_scheme_before_ws(
    text: str,
    lower: str,
    pos: int,
    floor: int,
    has_any_scheme: bool,
    has_pct_slash: bool,
    has_pct_colon: bool,
) -> tuple[int, bool]:
    ws_left = pos
    while ws_left > floor and text[ws_left - 1] in " \t":
        ws_left -= 1
    if ws_left <= floor:
        return -1, False
    if _ends_with_marker(lower, ws_left, _SCHEME_MARKERS):
        mlen = _ends_with_marker(lower, ws_left, _SCHEME_MARKERS)
        cpos = ws_left - mlen
        k = cpos
        while k > floor and (text[k - 1].isalnum() or text[k - 1] in "+-."):
            k -= 1
        scheme_name = lower[k:cpos]
        if scheme_name and scheme_name not in _KNOWN_SCHEMES:
            return k, True
        return pos, True
    col_len = _ends_with_marker(lower, ws_left, _COLON_MARKERS) if (":" in text or has_pct_colon) else 0
    if col_len:
        after_col = ws_left - col_len
        if after_col > floor and _ends_with_marker(lower, after_col, _SCHEME_MARKERS):
            mlen = _ends_with_marker(lower, after_col, _SCHEME_MARKERS)
            cpos = after_col - mlen
            k = cpos
            while k > floor and (text[k - 1].isalnum() or text[k - 1] in "+-."):
                k -= 1
            scheme_name = lower[k:cpos]
            if scheme_name and scheme_name not in _KNOWN_SCHEMES:
                return k, True
            return after_col, True
        if after_col > floor and text[after_col - 1] in " \t":
            ws2 = after_col
            while ws2 > floor and text[ws2 - 1] in " \t":
                ws2 -= 1
            if ws2 > floor and text[ws2 - 1] not in _UI_STOP_CHARS:
                s2, sch2 = _scan_userinfo_left(text, lower, ws2, ws2, floor, has_any_scheme, has_pct_slash)
                if sch2:
                    return s2, True
        elif after_col > floor and text[after_col - 1] not in _UI_STOP_CHARS:
            s2, sch2 = _scan_userinfo_left(text, lower, after_col, after_col, floor, has_any_scheme, has_pct_slash)
            if sch2:
                return s2, True
        return -1, False
    if text[ws_left - 1] not in _UI_STOP_CHARS:
        s2, sch2 = _scan_userinfo_left(text, lower, ws_left, ws_left, floor, has_any_scheme, has_pct_slash)
        if sch2:
            return s2, True
    return -1, False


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

    stop_chars = _UI_STOP_CHARS
    has_red = _RED_WORD in text
    has_pct_colon = has_pct and ("%3a" in lower or "%253a" in lower)
    has_pct_slash = has_pct and ("%2f" in lower or "%252f" in lower)
    has_any_colon = (":" in text) or has_pct_colon
    has_any_slash = ("/" in text) or has_pct_slash
    has_any_scheme = ("://" in text) or (
        has_pct_slash and ("%3a%2f%2f" in lower or "%253a%252f%252f" in lower or ":%2f%2f" in lower)
    )
    if not has_any_colon and not has_any_scheme and not has_red and not has_any_slash:
        return text
    slash_colon_ends = (":/", ":%2f", ":%252f", "%3a/", "%3a%2f", "%253a%252f")
    out: list[str] = []
    emitted = 0
    scan_floor = 0
    ws_start = -1
    ws_end = -1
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
            if (
                not has_pct
                and not has_red
                and at_pos > scan_floor
                and text[at_pos - 1] in " \t"
                and aft_ch == " "
                and after + 1 < n
                and text[after + 1] == "@"
            ):
                p = after + 1
                while p + 1 < n and text[p] == "@" and text[p + 1] == " ":
                    p += 2
                if p < n and text[p] == "@":
                    scan_floor = p - 1
                    next_at = p
                    continue
                if p > after + 1:
                    scan_floor = p
                    next_at = text.find("@", p)
                    continue
            if (
                not has_pct
                and not has_red
                and at_pos > 0
                and text[at_pos - 1] == "@"
                and aft_ch == "@"
            ):
                p = after
                while p < n and text[p] == "@":
                    p += 1
                if p > after + 1:
                    scan_floor = p - 2
                    next_at = p - 1
                    continue
            if aft_ch == "/" or (has_pct_slash and (lower.startswith("%2f", after) or lower.startswith("%252f", after))):
                ok, is_slash = True, True
            elif aft_ch in " \t":
                if ws_start <= after < ws_end:
                    p = ws_end
                else:
                    p = after
                    while p < n and text[p] in " \t":
                        p += 1
                    ws_start, ws_end = after, p
                if p < n and (
                    text[p] == "/" or (has_pct_slash and (lower.startswith("%2f", p) or lower.startswith("%252f", p)))
                ):
                    ok, is_slash = True, True
                else:
                    ok, is_slash = False, False
            elif aft_ch == "@":
                ok, is_slash = False, False
            elif aft_ch.isalnum() or aft_ch in "._-[":
                ok, is_slash = True, False
            else:
                ok, is_slash = False, False
        else:
            ok, is_slash = False, False

        if not ok and (not has_any_colon and not has_any_scheme and not has_red):
            if after > scan_floor:
                scan_floor = after
        elif not ok and at_pos > scan_floor and text[at_pos - 1] in stop_chars and not has_red and not (
            text[at_pos - 1] in " \t" and (has_any_scheme or has_any_colon)
        ):
            if after > scan_floor:
                scan_floor = after
        elif not ok and at_pos >= 2 and at_pos > scan_floor and text[at_pos - 1] in " \t" and not has_red and text[at_pos - 2] == "@":
            if after > scan_floor:
                scan_floor = after
        elif at_pos == scan_floor or (at_pos == scan_floor + 1 and text[scan_floor] == "/"):
            if after > scan_floor:
                scan_floor = after
        else:
            if ok and not is_slash:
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
                    text, lower, at_pos, at_pos, scan_floor, has_any_scheme, has_pct_slash,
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
                            text, lower, seg_start, at_pos, scan_floor, has_any_scheme, has_pct_slash,
                        )
                    elif has_any_scheme and seg_start > scan_floor and text[seg_start - 1] in " \t":
                        sch_s, sch_ok = _scan_scheme_before_ws(
                            text, lower, seg_start, scan_floor, has_any_scheme, has_pct_slash, has_pct_colon,
                        )
                        if sch_ok:
                            seg_start = sch_s
                            has_scheme = True

            if not has_scheme and not has_redacted_prefix and seg_start > scan_floor and text[seg_start - 1] in " \t":
                ws_left = seg_start
                while ws_left > scan_floor and text[ws_left - 1] in " \t":
                    ws_left -= 1
                if (
                    has_any_colon
                    and seg_start < at_pos
                    and _is_slash_colon_ws_only(lower, seg_start, at_pos, has_pct_slash, has_pct_colon)
                ):
                    sc_start = _scan_slash_colon_left(
                        text, lower, at_pos, scan_floor, has_any_scheme, has_pct_slash, has_pct_colon,
                    )
                    if sc_start != -1:
                        seg_start = sc_start
                elif has_any_scheme and ws_left > scan_floor and seg_start < at_pos:
                    sch_s, sch_ok = _scan_scheme_before_ws(
                        text, lower, seg_start, scan_floor, has_any_scheme, has_pct_slash, has_pct_colon,
                    )
                    if sch_ok:
                        seg_start = sch_s
                        has_scheme = True
                elif has_any_colon and has_any_slash and ws_left > scan_floor and seg_start < at_pos:
                    sc_start = _scan_slash_colon_left(
                        text, lower, ws_left, scan_floor, has_any_scheme, has_pct_slash, has_pct_colon,
                    )
                    if sc_start != -1:
                        seg_start = sc_start
                elif seg_start == at_pos and ws_left > scan_floor:
                    sc_start = (
                        _scan_slash_colon_left(
                            text, lower, ws_left, scan_floor, has_any_scheme, has_pct_slash, has_pct_colon,
                        )
                        if (has_any_colon or has_any_slash)
                        else -1
                    )
                    if sc_start != -1:
                        seg_start = sc_start
                    else:
                        cand_start, cand_scheme = _scan_userinfo_left(
                            text, lower, ws_left, ws_left, scan_floor, has_any_scheme, has_pct_slash,
                        )
                        if not cand_scheme and has_any_scheme and cand_start > scan_floor and text[cand_start - 1] in " \t":
                            sch_s, sch_ok = _scan_scheme_before_ws(
                                text, lower, cand_start, scan_floor, has_any_scheme, has_pct_slash, has_pct_colon,
                            )
                            if sch_ok:
                                cand_start = sch_s
                                cand_scheme = True
                        tok_low = lower[cand_start:ws_left]
                        if cand_scheme:
                            seg_start = cand_start
                            has_scheme = True
                        elif has_red and cand_start > scan_floor and text[cand_start - 1] in " \t":
                            pref_start, _scheme_end = _scan_redacted_prefix_left(text, cand_start, scan_floor)
                            if pref_start != -1:
                                seg_start = pref_start
                                has_redacted_prefix = True
                        elif tok_low.endswith(slash_colon_ends) or (
                            is_slash and (":" in tok_low or (has_pct_colon and ("%3a" in tok_low or "%253a" in tok_low)))
                        ):
                            seg_start = cand_start
                        elif (
                            is_slash
                            and cand_start < ws_left
                            and not _ends_with_marker(lower, ws_left, _SCHEME_MARKERS)
                            and not _EXACT_REDACT_RE.fullmatch(text[cand_start:ws_left])
                            and not tok_low.startswith(_BENIGN_BARE_PREFIXES)
                        ):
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
                            text, lower, ws_left - col_len, at_pos, scan_floor, has_any_scheme, has_pct_slash,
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
            replace_end = at_pos
            if seg_start < at_pos:
                seg = text[seg_start:at_pos]
                if seg.strip() and seg != _REDACTED and (not has_red or not _EXACT_REDACT_RE.fullmatch(seg)):
                    defer_to_smug = False
                    if has_red and seg.startswith("[") and _RED_WORD in seg:
                        r_end = seg.find("]")
                        if r_end != -1:
                            while r_end < len(seg) and seg[r_end] == "]":
                                r_end += 1
                            if _EXACT_REDACT_RE.fullmatch(seg[:r_end]) and _is_slash_colon_ws_only(
                                seg[r_end:].lower(), 0, len(seg) - r_end, has_pct_slash, has_pct_colon,
                            ):
                                defer_to_smug = True
                    if defer_to_smug:
                        pass
                    elif has_redacted_prefix:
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
                            ends_slash = (text[at_pos - 1] == "/") or (
                                has_pct_slash and bool(_ends_with_marker(lower, at_pos, _SLASH_MARKERS))
                            )
                            if c_pos != -1 and c_pos < s_pos:
                                before_colon = lower[check_start:c_pos] if has_pct else text[check_start:c_pos].lower()
                                after_colon = lower[c_pos + c_len:s_pos]
                                looks_host_port = (
                                    after_colon.isdigit()
                                    and ends_slash
                                    and ("." in before_colon or before_colon == "localhost")
                                )
                                should_redact = not looks_host_port
                            elif c_pos != -1 and is_slash:
                                should_redact = True
                            elif c_pos == -1 and is_slash:
                                if ends_slash:
                                    if "." not in lower[check_start:s_pos]:
                                        should_redact = True
                                else:
                                    last_sl_end = _find_last_slash_end(lower, check_start, at_pos, has_pct_slash)
                                    if last_sl_end != -1 and last_sl_end < at_pos:
                                        tail_seg = text[last_sl_end:at_pos]
                                        if not _EXACT_REDACT_RE.fullmatch(tail_seg):
                                            seg_start = last_sl_end
                                            should_redact = True
                            elif c_pos == -1 and not is_slash and has_pct_slash:
                                if _ends_with_marker(lower, at_pos, ("%2f", "%252f")) and "." not in lower[check_start:at_pos]:
                                    should_redact = True
                    elif has_any_colon and (
                        (
                            _find_first_marker(lower, seg_start, at_pos, _COLON_MARKERS)[0]
                            if has_pct_colon
                            else text.find(":", seg_start, at_pos)
                        ) != -1
                    ):
                        if not seg.lower().startswith(_BENIGN_BARE_PREFIXES):
                            should_redact = True
                    elif is_slash:
                        seg_low = lower[seg_start:at_pos]
                        if not seg_low.startswith(_BENIGN_BARE_PREFIXES):
                            if "/" not in seg and (not has_pct_slash or ("%2f" not in seg_low and "%252f" not in seg_low)):
                                should_redact = True
                            else:
                                last_sl_end = _find_last_slash_end(lower, seg_start, at_pos, has_pct_slash)
                                if last_sl_end != -1 and last_sl_end < at_pos:
                                    tail_seg = text[last_sl_end:at_pos]
                                    if not _EXACT_REDACT_RE.fullmatch(tail_seg):
                                        seg_start = last_sl_end
                                        should_redact = True
                                elif last_sl_end == at_pos:
                                    trim_end = _trim_trailing_slashes(lower, seg_start, at_pos, has_pct_slash)
                                    prev_sl_end = _find_last_slash_end(lower, seg_start, trim_end, has_pct_slash)
                                    if (
                                        prev_sl_end == -1
                                        and trim_end > seg_start
                                        and "." not in lower[seg_start:trim_end]
                                        and not _EXACT_REDACT_RE.fullmatch(text[seg_start:trim_end])
                                    ):
                                        replace_end = trim_end
                                        should_redact = True

            if should_redact:
                out.append(text[emitted:seg_start])
                out.append(_REDACTED)
                emitted = replace_end
            elif (
                seg_start == at_pos
                and ok
                and not is_slash
                and has_any_scheme
                and _ends_with_marker(lower, at_pos, _SCHEME_MARKERS)
            ):
                tok_end = after
                while tok_end < n and text[tok_end] not in _HOST_STOP_CHARS:
                    if text[tok_end] == "%" and has_pct_slash and (
                        lower.startswith("%2f", tok_end) or lower.startswith("%252f", tok_end)
                    ):
                        break
                    tok_end += 1
                aft_tok = text[after:tok_end]
                if aft_tok and "." not in aft_tok and not _EXACT_REDACT_RE.fullmatch(aft_tok):
                    out.append(text[emitted:after])
                    out.append(_REDACTED)
                    emitted = tok_end
                    after = tok_end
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
    return token.strip(".,;:!?)\"}]'")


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


def _keep_unbalanced_brackets(val: str) -> str:
    """Collapse balanced outer brackets around REDACTED while keeping unmatched brackets."""
    wlen = len(_RED_WORD)
    idx = val.find(_RED_WORD)
    if idx == -1:
        return _REDACTED
    left = idx
    right = len(val) - (idx + wlen)
    if left > right:
        return ("[" * (left - right)) + _REDACTED
    if right > left:
        return _REDACTED + ("]" * (right - left))
    return _REDACTED


def _redact_quoted_keep_delims(raw: str) -> str:
    if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
        inner = raw[1:-1]
        if inner in _JSON_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(inner):
            return raw
        return raw[0] + _REDACTED + raw[0]
    if _EXACT_REDACT_RE.fullmatch(raw):
        return _keep_unbalanced_brackets(raw)
    return _REDACTED


def _redact_auth_headers(text: str) -> str:
    lower = text.lower()
    auth_sub = _join("author", "ization")
    api_key_sub = _join("api-", "key")
    cook_sub = _join("cook", "ie")
    if (
        "digest" not in lower
        and auth_sub not in lower
        and cook_sub not in lower
        and "token" not in lower
        and "secret" not in lower
        and "key" not in lower
        and "ovh" not in lower
    ):
        return text

    def digest_repl(match: re.Match[str]) -> str:
        if match.group(5) is not None:
            tail = match.group(6)
            if _EXACT_REDACT_RE.fullmatch(tail):
                return match.group(1) + match.group(2) + _keep_unbalanced_brackets(tail)
            if _is_tail_safe_to_preserve(tail):
                return match.group(1) + match.group(2) + _REDACTED + " " + tail
        return match.group(1) + match.group(2) + _REDACTED

    def auth_repl(match: re.Match[str]) -> str:
        header, sep, scheme, val = match.groups()
        if scheme:
            stripped = val.strip()
            if _EXACT_REDACT_RE.fullmatch(stripped):
                return header + sep + scheme + _keep_unbalanced_brackets(stripped)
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

    if "digest" in lower:
        text = _DIGEST_RE.sub(digest_repl, text)
    if auth_sub in lower:
        text = _AUTH_HDR_RE.sub(auth_repl, text)
    if cook_sub in lower:
        text = _COOKIE_HDR_RE.sub(cookie_repl, text)
    if (
        ("token" in lower or "secret" in lower or api_key_sub in lower or "ovh" in lower)
        and ("x-" in lower or "private-" in lower or "job-" in lower or "deploy-" in lower)
    ):
        text = _NAMED_TOKEN_HDR_RE.sub(named_hdr_repl, text)
    if "key" in lower and ("api" in lower or "x-" in lower):
        text = _API_KEY_HDR_RE.sub(named_hdr_repl, text)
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
        flag, sep, red_prefix, val, colon_tail = match.groups()
        if red_prefix:
            if not colon_tail and _is_tail_safe_to_preserve(val):
                return flag + sep + _REDACTED + " " + val
            return flag + sep + _REDACTED
        if _EXACT_REDACT_RE.fullmatch(val) and not colon_tail:
            return flag + sep + _keep_unbalanced_brackets(val)
        start = match.start()
        prefix_window = text[max(0, start - 64):start]
        is_curl_wget = bool(_CLI_CURL_HINT_RE.search(prefix_window))
        has_colon = ":" in val or bool(colon_tail)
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
    if "bearer" not in lower and "basic" not in lower and "token " not in lower and "token\t" not in lower:
        return text

    def repl(match: re.Match[str]) -> str:
        scheme, sep, red_prefix, val = match.groups()
        if red_prefix:
            if _is_tail_safe_to_preserve(val):
                return scheme + sep + _REDACTED + " " + val
            return scheme + sep + _REDACTED
        if _EXACT_REDACT_RE.fullmatch(val):
            return scheme + sep + _keep_unbalanced_brackets(val)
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
    has_esc_rn = "\\r" in text or "\\n" in text
    auth_keys = (_join("author", "ization"), _join("proxy-", "author", "ization"))

    def esc_json_repl(match: re.Match[str]) -> str:
        q, key, mid, val, end_q = match.groups()
        if val == _REDACTED or val.lower() in _JSON_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(val):
            return match.group(0)
        return q + key + mid + _REDACTED + end_q

    def json_repl(match: re.Match[str]) -> str:
        q, key, mid, val, end_q = match.groups()
        if val == _REDACTED or val.lower() in _JSON_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(val):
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
        if val == _REDACTED or val.lower() in _YAML_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(val):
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
    elif has_esc_rn:
        text = (_KV_RAW_RE if has_us else _KV_NO_US_RAW_RE).sub(kv_repl, text)
    else:
        text = (_KV_FAST_RE if has_us else _KV_NO_US_FAST_RE).sub(kv_repl, text)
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

    return (_AT_SLASH_TOKEN_RE if has_pct else _AT_SLASH_RAW_RE).sub(repl, text)


def _redact_pre_at_red(text: str) -> str:
    if _RED_WORD not in text or ("@" not in text and "%" not in text):
        return text
    if "@[" not in text and " [" not in text and "\t[" not in text and "0[" not in text:
        return text
    if "@" not in text:
        low = text.lower()
        if "%40" not in low and "%2540" not in low:
            return text
    out: list[str] = []
    emitted = 0
    stop = _PRE_AT_STOP_CHARS
    for match in _SMUG_PRE_AT_RED_RE.finditer(text):
        m_start = match.start()
        j = m_start
        while j > emitted and text[j - 1] in " \t":
            j -= 1
        k = j
        while k > emitted and text[k - 1] not in stop:
            k -= 1
        if k == j:
            continue
        tok = text[k:j]
        if _EXACT_REDACT_RE.fullmatch(tok):
            out.append(text[emitted:k])
            out.append(_REDACTED)
            emitted = match.end()
            continue
        sch_idx = tok.find("://")
        eq_idx = tok.rfind("=")
        if eq_idx != -1 and (sch_idx == -1 or eq_idx > sch_idx):
            rep_start = k + eq_idx + 1
        elif sch_idx != -1:
            rep_start = k + sch_idx + 3
        else:
            rep_start = k
        out.append(text[emitted:rep_start])
        out.append(_REDACTED)
        emitted = match.end()
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_redacted_smuggling(text: str) -> str:
    if _RED_WORD not in text:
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
    if ("] " in text or "]\t" in text) and _RED_WORD in text:
        text = _SMUG_LEADING_RE.sub(lead_repl, text)
    if ("@" in text or "%" in text) and _RED_WORD in text:
        text = _redact_pre_at_red(text)
    return text


def _truncate_diagnostic(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 0:
        return ""
    cut = max_len
    red_len = len(_REDACTED)
    search_start = max(0, cut - red_len + 1)
    hit = text.find(_REDACTED, search_start, min(len(text), cut + red_len - 1))
    if hit != -1 and hit < cut < hit + red_len:
        cut = hit
    return text[:cut]


def sanitize_diagnostic(text: object, max_len: int | None = MAX_DIAGNOSTIC_LEN) -> str:
    """Strip ANSI/C1/ISO-2022/bidi/controls/surrogates and redact secrets in O(N) time."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    elif not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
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
    text = _redact_pre_at_red(text)
    text = _redact_kv(text)
    text = _redact_redacted_smuggling(text)
    if "_" in text or "-" in text or "." in text or "AK" in text or "AS" in text or "AI" in text:
        text = _PROVIDER_PREFIX_RE.sub(_REDACTED, text)
    if "-" in text and ("age-" in text or "AGE-" in text or "age-" in text.lower()):
        text = _AGE_KEY_RE.sub(_REDACTED, text)
    text = _collapse_redacted_brackets(text)
    if max_len is not None:
        text = _truncate_diagnostic(text, max_len)
    return text


def is_strict_int(value: object, low: int | None = None, high: int | None = None) -> bool:
    if type(value) is not int:
        return False
    if low is not None and value < low:
        return False
    if high is not None and value > high:
        return False
    return True


def validate_env_str(value: object, *, max_len: int = MAX_ENV_LEN, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid-env")
    if not allow_empty and not value:
        raise ValueError("invalid-env")
    if len(value) > max_len or _PATH_BAD_CHAR_RE.search(value):
        raise ValueError("invalid-env")
    try:
        if len(value.encode("utf-8")) > max_len:
            raise ValueError("invalid-env")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid-env") from exc
    return value


def parse_env_int(env, name: str, default: str = "0") -> int:
    raw = env.get(name, default)
    if not isinstance(raw, str) or not raw or len(raw) > MAX_INT_DIGITS:
        raise ValueError("invalid-env-int")
    if not _ENV_INT_RE.fullmatch(raw):
        raise ValueError("invalid-env-int")
    return int(raw)


def validate_path(path: object, *, max_len: int = MAX_PATH_LEN, require_absolute: bool = False) -> Path:
    """Validate a filesystem path without resolving symlinks."""
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise ValueError("invalid-path") from exc
    if not isinstance(raw, str) or not (0 < len(raw) <= max_len):
        raise ValueError("invalid-path")
    if _PATH_BAD_CHAR_RE.search(raw):
        raise ValueError("invalid-path")
    try:
        if len(raw.encode("utf-8")) > max_len:
            raise ValueError("invalid-path")
    except UnicodeEncodeError as exc:
        raise ValueError("invalid-path") from exc
    if raw == "." or raw.startswith("-"):
        raise ValueError("invalid-path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ValueError("invalid-path")
    if require_absolute and not os.path.isabs(raw):
        raise ValueError("invalid-path")
    return Path(raw)


def validate_home(value: object) -> Path:
    """Validate HOME against MAX_HOME_LEN chars/UTF-8 bytes, controls, bidi, and surrogates."""
    return validate_path(value, max_len=MAX_HOME_LEN, require_absolute=True)


def _check_no_surrogates(value: object) -> None:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _SURROGATE_RE.search(item):
                raise ValueError("invalid-json-encoding")
        elif isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str) and _SURROGATE_RE.search(key):
                    raise ValueError("invalid-json-encoding")
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


def _check_json_depth(text: str) -> None:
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
            stack.append("}" if tok == "{" else "]")
            if len(stack) > MAX_JSON_DEPTH:
                raise ValueError("json-too-deep")
        elif tok in "}]":
            if not stack or stack.pop() != tok:
                raise ValueError("invalid-json")
        else:
            raise ValueError("invalid-json")
    if in_string or stack:
        raise ValueError("invalid-json")


def _parse_json_int(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError("invalid-json-number")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    if len(raw) > MAX_FLOAT_CHARS:
        raise ValueError("invalid-json-number")
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("invalid-json-number")
    return value


def _reject_json_constant(_value: str) -> None:
    raise ValueError("invalid-json-number")


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if _SURROGATE_RE.search(key):
            raise ValueError("invalid-json-encoding")
        if key in result:
            raise ValueError("duplicate-json-key")
        result[key] = value
    return result


def parse_json_bytes(data: bytes | bytearray, *, max_bytes: int = MAX_INPUT) -> object:
    """Decode bounded UTF-8 JSON with depth, duplicate-key, number, and surrogate guards."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid-json")
    if len(data) > max_bytes:
        raise ValueError("oversized-input")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid-json-encoding") from exc
    if text.startswith("\ufeff"):
        raise ValueError("invalid-json-encoding")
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
        raise ValueError("json-too-deep") from exc
    _check_no_surrogates(parsed)
    return parsed


def _read_bounded_fd(fd: int, max_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) <= max_bytes:
        to_read = min(_READ_CHUNK, (max_bytes + 1) - len(buf))
        try:
            chunk = os.read(fd, to_read)
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if not chunk:
            break
        buf.extend(chunk)
    if len(buf) > max_bytes:
        raise ValueError("oversized-input")
    return bytes(buf)


def read_bounded_bytes(path: object, *, max_bytes: int = MAX_INPUT) -> bytes:
    """Read a regular, non-symlink, non-hardlinked file with bounded size."""
    target = validate_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(target, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("unreadable-input")
        if st.st_size > max_bytes:
            raise ValueError("oversized-input")
        data = _read_bounded_fd(fd, max_bytes)
        st_after = os.fstat(fd)
        if not stat.S_ISREG(st_after.st_mode) or st_after.st_nlink != 1:
            raise ValueError("unreadable-input")
    finally:
        os.close(fd)
    return data


def read_json(path: object, *, max_bytes: int = MAX_INPUT) -> object:
    return parse_json_bytes(read_bounded_bytes(path, max_bytes=max_bytes), max_bytes=max_bytes)


def _is_regular_file_nofollow(path: object) -> bool:
    try:
        target = validate_path(path)
        st = os.lstat(target)
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        try:
            step = os.write(fd, view[written:])
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if step <= 0:
            raise OSError(errno.EIO, "short write")
        written += step


def _fsync_dir(parent: Path) -> None:
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(parent, dir_flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def atomic_write_json(
    path: object,
    payload: object,
    *,
    max_bytes: int = MAX_OUTPUT,
    preserve_mode: bool = False,
) -> None:
    """Atomically write bounded JSON to a regular, non-hardlinked file (0o600 or preserved mode)."""
    target = validate_path(path)
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(data) > max_bytes:
        raise ValueError("oversized-output")
    parent = target.parent
    try:
        existing = os.lstat(target)
    except FileNotFoundError:
        existing = None
    if existing is not None and (not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1):
        raise ValueError("invalid-output-path")
    write_mode = stat.S_IMODE(existing.st_mode) if (preserve_mode and existing is not None) else 0o600
    parent_st = os.lstat(parent)
    if not stat.S_ISDIR(parent_st.st_mode):
        raise ValueError("invalid-output-path")
    fd, tmp_name = tempfile.mkstemp(prefix=".ade-shadow-wf-", dir=parent)
    replaced = False
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, write_mode)
        tmp_st = os.fstat(fd)
        if not stat.S_ISREG(tmp_st.st_mode) or tmp_st.st_nlink != 1:
            raise ValueError("invalid-output-path")
        _write_all_fd(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        try:
            existing_now = os.lstat(target)
        except FileNotFoundError:
            existing_now = None
        if existing_now is not None and (not stat.S_ISREG(existing_now.st_mode) or existing_now.st_nlink != 1):
            raise ValueError("invalid-output-path")
        os.replace(tmp_name, target)
        replaced = True
        _fsync_dir(parent)
    finally:
        if fd != -1:
            os.close(fd)
        if not replaced:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass


def append_bounded_text(path: object, text: str, *, max_bytes: int = MAX_OUTPUT) -> None:
    """Safely append bounded UTF-8 text to a regular, non-symlink, non-hardlinked file."""
    target = validate_path(path)
    if not isinstance(text, str):
        raise ValueError("invalid-output")
    data = text.encode("utf-8")
    if len(data) > max_bytes:
        raise ValueError("oversized-output")
    flags = (
        os.O_WRONLY
        | os.O_APPEND
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(target, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            raise ValueError("invalid-output-path") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise ValueError("invalid-output-path")
        if st.st_size + len(data) > MAX_INPUT:
            raise ValueError("oversized-output")
        _write_all_fd(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if hasattr(os, "killpg") and hasattr(os, "getpgid"):
        try:
            pgid = os.getpgid(proc.pid)
            if pgid == proc.pid:
                os.killpg(pgid, signal.SIGKILL)
                return
        except ProcessLookupError:
            return
        except OSError:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _run_command(
    argv: list[str] | tuple[str, ...],
    *,
    cwd: object | None = None,
    env: dict[str, str] | None = None,
    timeout: float = GIT_TIMEOUT_SECONDS,
    max_output: int = GIT_MAX_OUTPUT,
) -> subprocess.CompletedProcess[str]:
    if not argv or not all(isinstance(arg, str) and arg and "\x00" not in arg for arg in argv):
        raise ValueError("invalid-command")
    if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("invalid-timeout")
    if not is_strict_int(max_output, 1, MAX_INPUT):
        raise ValueError("invalid-output-limit")
    safe_cwd = str(validate_path(cwd)) if cwd is not None else None
    base_env = dict(os.environ if env is None else env)
    if "HOME" in base_env:
        validate_home(base_env["HOME"])
    base_env["GIT_OPTIONAL_LOCKS"] = "0"
    base_env["GIT_TERMINAL_PROMPT"] = "0"
    deadline = time.monotonic() + float(timeout)
    proc = subprocess.Popen(
        list(argv),
        cwd=safe_cwd,
        env=base_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        start_new_session=(os.name == "posix"),
    )
    completed = False
    try:
        if proc.stdout is None or proc.stderr is None:
            raise OSError(errno.EIO, "missing subprocess pipes")
        if hasattr(os, "set_blocking"):
            os.set_blocking(proc.stdout.fileno(), False)
            os.set_blocking(proc.stderr.fileno(), False)
        out_buf = bytearray()
        err_buf = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(list(argv), timeout)
                events = selector.select(remaining)
                if not events:
                    raise subprocess.TimeoutExpired(list(argv), timeout)
                for key, _ in events:
                    stream = key.fileobj
                    fd = stream.fileno()
                    try:
                        chunk = os.read(fd, _READ_CHUNK)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                            continue
                        raise
                    if not chunk:
                        selector.unregister(stream)
                        continue
                    if key.data == "stdout":
                        if len(out_buf) + len(chunk) > max_output:
                            raise ValueError("oversized-command-output")
                        out_buf.extend(chunk)
                    elif len(err_buf) < max_output:
                        keep = max_output - len(err_buf)
                        err_buf.extend(chunk[:keep])
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(list(argv), timeout)
        rc = proc.wait(timeout=remaining)
        completed = True
        return subprocess.CompletedProcess(
            args=list(argv),
            returncode=rc,
            stdout=out_buf.decode("utf-8", errors="replace"),
            stderr=err_buf.decode("utf-8", errors="replace"),
        )
    finally:
        if not completed:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=1.0)
            except (OSError, subprocess.SubprocessError):
                pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def load(name, filename):
    if not isinstance(filename, str) or filename not in ALLOWED_MODULES:
        raise ValueError("invalid-module")
    target = SCRIPTS / filename
    st = os.lstat(target)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("invalid-module")
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def live_head():
    res = _run_command(
        [
            "git",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.fsmonitorHook=",
            "-c",
            "core.hooksPath=/dev/null",
            "rev-parse",
            "--verify",
            "HEAD",
        ],
        timeout=GIT_TIMEOUT_SECONDS,
        max_output=GIT_MAX_OUTPUT,
    )
    if res.returncode != 0:
        raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
    head = res.stdout.strip()
    if not SHA40_RE.fullmatch(head):
        raise ValueError("invalid-head")
    return head


def _opt_env_str(env, name: str) -> str | None:
    value = env.get(name)
    if value is None:
        return None
    return validate_env_str(value, max_len=MAX_ENV_LEN, allow_empty=True)


def identity(env, reader):
    event = _opt_env_str(env, "GITHUB_EVENT_NAME")
    pr = event == "pull_request"
    data = {
        "event": event,
        "tested_sha": live_head(),
        "pr_head_sha": _opt_env_str(env, "ADE_SHADOW_PR_HEAD") if pr else None,
        "pr_base_sha": _opt_env_str(env, "ADE_SHADOW_PR_BASE") if pr else None,
        "push_before_sha": None if pr else _opt_env_str(env, "ADE_SHADOW_PUSH_BEFORE"),
        "pr_number": parse_env_int(env, "ADE_SHADOW_PR_NUMBER", "0") if pr else None,
        "run_id": parse_env_int(env, "GITHUB_RUN_ID", "0"),
        "run_attempt": parse_env_int(env, "GITHUB_RUN_ATTEMPT", "0"),
        # Explicit operator pin; prediction verifies it against source bytes.
        "selector_version": _opt_env_str(env, "ADE_SHADOW_SELECTOR_VERSION"),
    }
    reader.validate_identity(data)
    return data


def _resolve_stage_root(env) -> Path:
    root_path = validate_path(env["RUNNER_TEMP"])
    root = root_path.resolve(strict=True)
    if not stat.S_ISDIR(os.stat(root).st_mode):
        raise ValueError("invalid-runner-temp")
    return root


def configure(env):
    if env.get("ADE_SHADOW_ENABLED") != "true":
        return None
    try:
        collector = load("ade_pytest_shadow_collect", "ade_pytest_shadow_collect.py")
        meta = identity(env, collector.evidence)
        root = _resolve_stage_root(env)
        stage = Path(tempfile.mkdtemp(prefix="ade-shadow-", dir=root))

        def before_run(repo, node_ids):
            if meta["event"] != "pull_request":
                return
            predictor = load("shadow_predictor", "pytest-shadow-predict.py")
            _, prediction = predictor.plan(repo, meta, {
                "schema": 1, "identity": meta, "complete": True, "node_ids": node_ids,
            })
            if prediction is not None and prediction["plan"] == "select":
                prediction["selected"] = [collector.evidence.digest(node) for node in prediction["selected"]]
                prediction["node_encoding"] = "sha256"
                collector.publish_once(stage / "prediction.json", prediction)

        reg = collector.Enrollment(meta, stage / "outcome.json", before_run)
        return stage, reg
    except Exception:  # noqa: BLE001 - optional shadow setup cannot block normal pytest
        # No extra output or exception details; a missing record is not evidence.
        return None


def run(env, pytest_main):
    prepared = configure(env)
    if prepared is None:
        return int(pytest_main(ARGS.copy()))
    stage, registration = prepared
    code = int(pytest_main(ARGS.copy(), plugins=[registration]))
    try:
        # Bind this private stage to this particular completed process, not
        # to a file from an earlier invocation on the same runner.
        atomic_write_json(stage / "exit.json", {"pytest_exit": code})
        if _is_regular_file_nofollow(stage / "outcome.json"):
            append_bounded_text(env["GITHUB_OUTPUT"], f"shadow_stage={stage.name}\n")
    except (KeyError, OSError, ValueError):
        pass
    return code


def report(env):
    if env.get("ADE_SHADOW_ENABLED") != "true":
        return None
    stage_name = env.get("ADE_SHADOW_STAGE", "")
    step_outcome = env.get("ADE_SHADOW_TEST_STEP_OUTCOME")
    if (
        not isinstance(stage_name, str)
        or len(stage_name) > MAX_STAGE_NAME_LEN
        or _PATH_BAD_CHAR_RE.search(stage_name)
        or not DIR.fullmatch(stage_name)
        or not isinstance(step_outcome, str)
        or step_outcome not in ("failure", "success")
    ):
        return None
    evidence = load("shadow_evidence", "pytest-shadow-evidence.py")
    try:
        root = _resolve_stage_root(env)
        stage = root / stage_name
        st = os.lstat(stage)
        if not stat.S_ISDIR(st.st_mode) or stage.resolve(strict=True).parent != root:
            return None
        value = read_json(stage / "outcome.json")
        process = read_json(stage / "exit.json")
        evidence.shape(process, {"pytest_exit"})
        evidence.validate_top(value, {
            "node_encoding", "session_complete", "pytest_exit", "collected", "results",
        })
        code = process["pytest_exit"]
        if (
            value["identity"] != identity(env, evidence)
            or value["node_encoding"] != "sha256"
            or value["session_complete"] is not True
            or not is_strict_int(code, 0, 1)
            or not evidence.integer(code, 0, 1)
            or not is_strict_int(value["pytest_exit"], code, code)
            or not evidence.integer(value["pytest_exit"], code, code)
            or (code == 0) != (step_outcome == "success")
            or not is_strict_int(value["collected"], 1, evidence.MAX_COLLECTED)
            or not evidence.integer(value["collected"], 1, evidence.MAX_COLLECTED)
            or not isinstance(value["results"], list)
            or len(value["results"]) != value["collected"]
        ):
            return None
        counts: Counter[str] = Counter()
        seen: set[str] = set()
        for pair in value["results"]:
            if not isinstance(pair, list) or len(pair) != 2:
                return None
            node, status = pair
            if (
                not isinstance(node, str)
                or not DIGEST_RE.fullmatch(node)
                or node in seen
                or not isinstance(status, str)
                or status not in evidence.STATUSES
            ):
                return None
            seen.add(node)
            counts[status] += 1
        if bool(counts["failed"] + counts["error"]) != (code == 1):
            return None
        result = {
            "status": "collected-not-compared",
            "identity": value["identity"],
            "outcomes": {state: counts[state] for state in sorted(evidence.STATUSES)},
        }
        try:
            prediction = read_json(stage / "prediction.json")
        except FileNotFoundError:
            return result
        except (OSError, ValueError, RecursionError):
            return result | {"status": "comparison-unknown", "reason": "unreadable-prediction"}
        compared = evidence.compare(prediction, value)
        if not isinstance(compared, dict) or not isinstance(compared.get("status"), str):
            return result | {"status": "comparison-unknown", "reason": "unreadable-prediction"}
        if compared["status"] == "unknown":
            reason = sanitize_diagnostic(compared.get("reason", "unknown"), max_len=128)
            return result | {"status": "comparison-unknown", "reason": reason}
        # Explicit projection: no raw OR hashed node IDs, test output or JUnit.
        return result | {"status": compared["status"], "comparison": compared["counts"]}
    except (KeyError, OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return None


def summarize(env):
    data = report(env)
    if data is not None:
        try:
            payload = (
                "\n### ADE CI shadow observation (no selection)\n\n"
                "```json\n" + json.dumps(data, sort_keys=True, allow_nan=False) + "\n```\n"
            )
            append_bounded_text(env["GITHUB_STEP_SUMMARY"], payload)
        except (KeyError, OSError, ValueError):
            pass


def main():
    try:
        if sys.argv[1:] == ["summarize"]:
            summarize(os.environ)
            return
        import pytest

        raise SystemExit(run(os.environ, pytest.main))
    except KeyboardInterrupt:
        raise SystemExit(130) from None


if __name__ == "__main__":
    main()
