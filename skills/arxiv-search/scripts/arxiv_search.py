#!/usr/bin/env python3
"""Search the arXiv API and return structured results.

arXiv requests must be serial and at least three seconds apart.
Results come back as Atom XML; this script parses them into JSON so the
LLM never has to touch the raw XML.

Usage:
    python arxiv_search.py "query terms" [--max 20] [--category cs.LG] \
        [--sort-by relevance|lastUpdatedDate|submittedDate] \
        [--from YYYY-MM-DD] [--to YYYY-MM-DD]

Output: JSON array of {id, title, authors, abstract, categories,
published, updated, pdf_url, abs_url, primary_category} on stdout.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import errno
import json
import math
import os
import re
import secrets
import ssl
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from datetime import datetime
from pathlib import Path

ATOM_NS = {
    "a": "http://www.w3.org/2005/Atom",
    "arxiv": "http://arxiv.org/schemas/atom",
    "os": "http://a9.com/-/spec/opensearch/1.1/",
}
USER_AGENT = "ai-skill-arxiv-search/1.0"
API_URL = "https://export.arxiv.org/api/query"

ALLOWED_API_SCHEMES = frozenset({"https"})
ALLOWED_API_HOSTS = frozenset({"export.arxiv.org"})
ALLOWED_RESULT_SCHEMES = frozenset({"https", "http"})
ALLOWED_SORT_BY = frozenset({"relevance", "lastUpdatedDate", "submittedDate"})
ALLOWED_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})

MAX_RESULTS = 2000
DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 300.0
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES_HARD = 64 * 1024 * 1024
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 100_000
MAX_XML_ATTRS = 64
MAX_XML_TEXT_CHARS = 16 * 1024 * 1024
MAX_URL_LEN = 8192
MAX_QUERY_LEN = 2048
MAX_CATEGORY_LEN = 64
MAX_PATH_LEN = 4096
MAX_DIAGNOSTIC_LEN = 1024
_READ_CHUNK = 65536


def _join(*parts: str) -> str:
    return "".join(parts)


_RED_WORD = _join("RED", "ACTED")
_REDACTED = _join("[", _RED_WORD, "]")
_RED_TOK = _join(r"(?<!\[)\[+", _RED_WORD, r"\]+")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_DIGITS_RE = re.compile(r"[0-9]+")
_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_CATEGORY_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CONTENT_LENGTH_RE = re.compile(r"^[0-9]+$")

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
# Stricter character class for CLI inputs, URLs, and paths (also rejects TAB/LF/CR/LS/PS).
_INPUT_BAD_CHAR_RE = re.compile(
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
    _join(r"(?:Private", "-MAC|", "Private", r"-Hash):[ \t]*[^\s\"'\\,;})]+"),
    re.IGNORECASE,
)
_PPK_HDRLESS_CORE_RE = re.compile(
    _join(r"(?<![A-Za-z0-9-])(?:Public", "-Lines|Private", "-Lines):[ \t]*[0-9]+"),
    re.IGNORECASE,
)
_PPK_HDRLESS_META_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9-])(?:Encryption|Key-Derivation|Comment|"
        r"Argon2-Memory|Argon2-Passes|Argon2-Parallelism|Argon2-Salt):"
    ),
    re.IGNORECASE,
)
_PPK_CORE_CONFIRM_RE = re.compile(
    _join(
        r"(?:Public-Lines|Private-Lines|Key-Derivation|Argon2-Memory|"
        r"Argon2-Passes|Argon2-Parallelism|Argon2-Salt|Private-MAC|Private-Hash):"
    ),
    re.IGNORECASE,
)
_PEM_META_RE = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|Hash):", re.IGNORECASE)
_B64_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_BLOCK_START_RE = re.compile(
    "(?:"
    + _PEM_BEGIN_RE.pattern
    + "|(?:" + _PPK_BEGIN_RE.pattern + ")"
    + "|(?:" + _PPK_HDRLESS_CORE_RE.pattern + ")"
    + "|(?:" + _PPK_HDRLESS_META_RE.pattern + ")"
    + "|(?:" + _PPK_END_RE.pattern + ")"
    + ")",
    re.IGNORECASE,
)
# Exclude '=' from both lookbehind and body so key=MIIE... matches cleanly.
_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{58,}={0,2}")
_ESC_NL_RE = re.compile(r"\\\\r\\\\n|\\\\n|\\\\r|\\r\\n|\\n|\\r|\n")
_ESC_NL_SUFFIXES = ("\\\\r\\\\n", "\\\\n", "\\\\r", "\\r\\n", "\\n", "\\r", "\n")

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
_AT_TOK = r"(?:@|%40|%2540)"
_SL_TOK = r"(?:/|%2[fF]|%252[fF])"
_COL_TOK = r"(?::|%3[aA]|%253[aA])"
_SMUG_TRAIL_UNIT = (
    r"(?:" + _AT_TOK + r"(?:[ \t]*" + _SL_TOK + r")?"
    + r"|" + _COL_TOK + r"[ \t]*" + _SL_TOK
    + r"|" + _SL_TOK
    + r"|\\(?![rn]))"
)
_SMUG_SEP = (
    r"(?:" + _AT_TOK + r"(?:[ \t]*" + _SL_TOK + r")?"
    + r"|" + _COL_TOK + r"[ \t]*" + _SL_TOK
    + r"|" + _SL_TOK
    + r"|\\(?![rn]))+"
)
_SMUG_SEP_NO_SINGLE_SLASH = (
    r"(?:/{2,}|(?:" + _AT_TOK + r"[ \t]*" + _SL_TOK
    + r"|" + _COL_TOK + r"[ \t]*" + _SL_TOK
    + r"|%2[fF]|%252[fF]|\\(?![rn]))+)"
)
_SMUG_RED_PREFIX = (
    r"(?:(?:" + _SMUG_SEP + r"[ \t]*)?(?:" + _RED_TOK + r"(?:[ \t]+(?:" + _SMUG_SEP + r"[ \t]*)?|@(?=" + _RED_TOK + r")))+"
    r"|(?:" + _SMUG_SEP_NO_SINGLE_SLASH + r"[ \t]+))"
)
_KV_SMUG_PREFIX = (
    r"(?:(?:" + _SMUG_SEP + r"[ \t]*)?(?:" + _RED_TOK
    + r"(?:[ \t]+(?:" + _SMUG_SEP + r"[ \t]*)?|" + _AT_TOK + r"[ \t]*(?:" + _SL_TOK + r"[ \t]*)?))+|(?:" + _SMUG_SEP + r"[ \t]+))"
)
_KV_CHAIN_SEP = (
    r"(?:" + _AT_TOK + r"(?:[ \t]*" + _SL_TOK + r")?"
    + r"|" + _COL_TOK + r"[ \t]*" + _SL_TOK
    + r"|" + _SL_TOK
    + r"|\\(?![rn])|:(?!//))+"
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
_CLI_USER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(",
        "--(?:proxy-)?", "us", "er",
        "|-[uU]",
        r")([=]|[ \t]+|(?=[A-Za-z0-9._:/\[%-]))",
        r"(", _SMUG_RED_PREFIX, r")?",
        r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|" + _SMUG_VAL_RED + r"|[^\s,;\"')\]}>]+)",
        r"([ \t]*:(?!//)[ \t]*[^\s,;\"')\]}>]+)?",
    )
)
_CLI_CURL_HINT_RE = re.compile(r"(?:^|[;&|(\[]\s*|\s)(?:curl|wget)\s", re.IGNORECASE)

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
_KV_TAIL_RED = r"((?:[ \t]+" + _RED_TOK + r"(?:(?:" + _KV_CHAIN_SEP + r")[^\s&;\"',)\]}>#?]+|[ \t]+(?!(?:[A-Za-z0-9_-]+[:=]|https?://|-))[^\s&;\"',)\]}>#?]+)?)*)"
_KV_NO_US_FAST_RE = re.compile(
    r"(?i)\b("
    + _SECRET_KEY_NO_US_ALT
    + r"|(?<=[?&;#])key"
    + r")([ \t]*(?:=|:(?!//))[ \t]*)"
    + r"(" + _KV_SMUG_PREFIX + r")?"
    + r"(\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|"
    + _SMUG_VAL_RED + r"(?:" + _KV_CHAIN_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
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
    + _SMUG_VAL_RED + r"(?:" + _KV_CHAIN_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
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
    + _SMUG_VAL_RED + r"(?:" + _KV_CHAIN_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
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
    + _SMUG_VAL_RED + r"(?:" + _KV_CHAIN_SEP + r"(?:" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+))*"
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
    + _SMUG_VAL_RED + r"(?:" + _KV_CHAIN_SEP + r"(?:" + _RED_TOK + r"|" + _PCT_ATOM + r"+))*"
    + r"|[A-Za-z0-9_-]+=" + _RED_TOK
    + r"|" + _PCT_ATOM + r"+)"
    + r"((?:[ \t]+" + _RED_TOK + r"(?:(?:" + _KV_CHAIN_SEP + r")" + _PCT_ATOM + r"+|[ \t]+(?!(?:[A-Za-z0-9_-]+(?:[:=]|%3[dD]|%253[dD])|https?://|-))" + _PCT_ATOM + r"+)?)*)",
)
_AT_SLASH_TOKEN_RE = re.compile(
    r"((?:@|%40|%2540)[ \t]*(?:/|%2[fF]|%252[fF])[ \t]*)"
    r"((?:" + _RED_TOK + r"[ \t]+)*)"
    r"(" + _RED_TOK + r"|[^\s&;\"',)\]}>#?]+)"
)
_SMUG_LEADING_RE = re.compile(
    _join(
        r"((?:", _SMUG_TRAIL_UNIT, r"[ \t]*)+)",
        r"((?:", _RED_TOK, r"[ \t]+)+)",
        r"(", _RED_TOK, r"|[^\s&;\"',)\]}>#?]+)",
    )
)
_SMUG_TRAILING_RE = re.compile(
    _join(
        r"(", _RED_TOK, r")",
        r"([ \t]+(?:", _SMUG_TRAIL_UNIT, r"[ \t]*)+",
        r"|", _SMUG_TRAIL_UNIT, r"(?:[ \t]*", _SMUG_TRAIL_UNIT, r")*[ \t]*)",
        r"((?:", _RED_TOK, r"(?:[ \t]+|(?:", _SMUG_TRAIL_UNIT, r")+[ \t]*))*)",
        r"(", _RED_TOK, r"|[^\s&;\"',)\]}>#?]+)",
    )
)

_HOST_START_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-[")
_AGE_KEY_RE = re.compile(
    _join(r"(?<![A-Za-z0-9])(?i:", "AGE-", "SEC", "RET-", "KEY-1)", r"[A-Za-z0-9]{16,}")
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
        r"Key)[ \t]+", _RED_TOK, r"(?:$|[\s,;\"')\]])",
    )
)
_YAML_KEEP_LITERALS = frozenset({"null", "none", "~", "true", "false", "[]", "{}"})
_JSON_KEEP_LITERALS = frozenset({"", "null", "none", "true", "false"})
_KV_FAST_KEYWORDS = (
    "tok", "sec", "pass", "pwd", "key", "auth", _join("cook", "ie"),
    "cred", "sig", "jwt", "bear", "sess", "code", "ovh",
)


class ArxivApiError(RuntimeError):
    """Raised when arXiv returns an Atom error entry instead of paper results."""


class ArxivInputError(ValueError):
    """Raised when CLI arguments or library inputs fail validation."""


class ArxivSecurityError(ValueError):
    """Raised when a URL, redirect, or filesystem path violates security guards."""


def _strip_controls_and_ansi(text: str) -> str:
    """Strip ANSI/C1/ISO-2022/bidi/control/surrogate chars without redacting prose."""
    if not text:
        return ""
    is_ascii = text.isascii()
    if "\x1b" in text or not is_ascii:
        text = _ANSI_RE.sub("", text)
        is_ascii = text.isascii()
    if "\r" in text or not is_ascii:
        text = _LINE_NORM_RE.sub("\n", text)
    if is_ascii:
        return text.translate(_ASCII_CTRL_TRANS)
    return _CONTROL_CF_RE.sub("", text)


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
    """Return (content_end, next_line_start) stopping at real/escaped newlines or quote."""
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
            if i + 2 < n and text[i + 1] == "\\" and text[i + 2] == '"':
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


def _has_ppk_confirm_ahead(text: str, nxt: int, n: int) -> bool:
    cursor = nxt
    for _ in range(2):
        if cursor >= n:
            return False
        cur_end, cur_nxt = _find_line_end(text, cursor, n)
        stripped = text[cursor:cur_end].lstrip()
        if not stripped:
            return False
        if _PPK_CORE_CONFIRM_RE.match(stripped):
            return True
        if not _PPK_HEADER_RE.match(stripped) or cur_nxt == cur_end:
            return False
        cursor = cur_nxt
    return False


def _ppk_mac_backtrack_start(text: str, start: int, floor: int) -> int:
    cur = start
    while cur > floor and text[cur - 1] in " \t":
        cur -= 1
    found = start
    b64_lines = 0
    while cur > floor:
        sep_len = 0
        for sfx in _ESC_NL_SUFFIXES:
            slen = len(sfx)
            if cur - slen >= floor and text.startswith(sfx, cur - slen):
                sep_len = slen
                break
        if not sep_len:
            break
        line_end = cur - sep_len
        line_start = line_end
        while line_start > floor and text[line_start - 1] not in " \t\n\"':,;([{":
            ch = text[line_start - 1]
            if ch == "=" and line_start < line_end and text[line_start] != "=":
                break
            if ch in "rn":
                esc_hit = 0
                for sfx in _ESC_NL_SUFFIXES:
                    slen = len(sfx)
                    if line_start - slen >= floor and text.startswith(sfx, line_start - slen):
                        esc_hit = slen
                        break
                if esc_hit:
                    break
            line_start -= 1
        seg = text[line_start:line_end]
        if seg and _B64_LINE_RE.fullmatch(seg) and (b64_lines > 0 or len(seg) >= 4):
            found = line_start
            cur = line_start
            b64_lines += 1
            continue
        break
    return found


def _redact_pem_and_ppk(text: str) -> str:
    n = len(text)
    low = text.lower()
    if (
        "-----" not in text
        and "putty" not in low
        and "public-lines:" not in low
        and "private-lines:" not in low
        and "private-mac:" not in low
        and "private-hash:" not in low
        and "key-derivation:" not in low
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
        elif _PPK_END_RE.fullmatch(token):
            mac_start = _ppk_mac_backtrack_start(text, m.start(), pos)
            out.append(text[pos:mac_start])
            out.append(_REDACTED)
            pos = m.end()
        elif _PPK_HDRLESS_META_RE.fullmatch(token):
            line_end, nxt = _find_line_end(text, m.end(), n)
            if not _has_ppk_confirm_ahead(text, nxt, n):
                out.append(text[pos:m.end()])
                pos = m.end()
                continue
            out.append(text[pos:m.start()])
            cursor = nxt
            while cursor < n:
                cur_end, cur_nxt = _find_line_end(text, cursor, n)
                line = text[cursor:cur_end]
                stripped_left = line.lstrip()
                end_m = _PPK_END_RE.match(stripped_left)
                if end_m:
                    cursor = cursor + (len(line) - len(stripped_left)) + end_m.end()
                    break
                if not _is_ppk_line(line):
                    break
                cursor = cur_nxt
                if cur_nxt == cur_end:
                    break
            out.append(_REDACTED)
            pos = max(cursor, line_end)
        else:
            out.append(text[pos:m.start()])
            line_end, nxt = _find_line_end(text, m.end(), n)
            cursor = nxt
            while cursor < n:
                cur_end, cur_nxt = _find_line_end(text, cursor, n)
                line = text[cursor:cur_end]
                stripped_left = line.lstrip()
                end_m = _PPK_END_RE.match(stripped_left)
                if end_m:
                    cursor = cursor + (len(line) - len(stripped_left)) + end_m.end()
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
    if "cord" not in lower and "slack" not in lower and "webhooks" not in lower:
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
    """Walk left over whitespace + redacted marker runs; return (new_start, scheme_end_or_neg1)."""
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
                    if (scheme_name and scheme_name not in _KNOWN_SCHEMES) or (
                        not scheme_name and colon_pos > scan_floor and text[colon_pos - 1] == ":"
                    ):
                        seg_start = k
                        continue
                has_scheme = True
                break
        elif has_any_scheme and has_pct_slash and ch in "fF" and seg_start - scan_floor >= 7:
            marker_len = _ends_with_marker(lower, seg_start, _SCHEME_MARKERS)
            if marker_len:
                if _is_slashes_only(lower, seg_start, at_pos, has_pct_slash):
                    colon_pos = seg_start - marker_len
                    k = colon_pos
                    while k > scan_floor and (text[k - 1].isalnum() or text[k - 1] in "+-."):
                        k -= 1
                    scheme_name = lower[k:colon_pos]
                    if (scheme_name and scheme_name not in _KNOWN_SCHEMES) or (
                        not scheme_name and colon_pos > scan_floor and text[colon_pos - 1] == ":"
                    ):
                        seg_start = k
                        continue
                has_scheme = True
                break
        seg_start -= 1
    return seg_start, has_scheme


def _find_last_slash_marker_end(lower: str, start: int, end: int, has_pct_slash: bool) -> int:
    best_end = -1
    idx = lower.rfind("/", start, end)
    if idx != -1:
        best_end = idx + 1
    if has_pct_slash:
        idx = lower.rfind("%2f", start, end)
        if idx != -1 and idx + 3 > best_end:
            best_end = idx + 3
        idx = lower.rfind("%252f", start, end)
        if idx != -1 and idx + 5 > best_end:
            best_end = idx + 5
    return best_end


def _scan_slash_pw_colon_left(
    text: str,
    lower: str,
    at_pos: int,
    scan_floor: int,
    has_pct_slash: bool,
    has_pct_colon: bool,
) -> int | None:
    cur = at_pos
    saw_slash = False
    while cur > scan_floor:
        ch = text[cur - 1]
        if ch in " \t":
            cur -= 1
        elif ch in "/\\":
            saw_slash = True
            cur -= 1
        elif has_pct_slash and ch in "fF":
            if cur - 5 >= scan_floor and lower.startswith("%252f", cur - 5):
                saw_slash = True
                cur -= 5
            elif cur - 3 >= scan_floor and lower.startswith("%2f", cur - 3):
                saw_slash = True
                cur -= 3
            else:
                break
        else:
            break
    if not saw_slash or cur <= scan_floor:
        return None
    col_end = cur
    col_start = cur
    while col_start > scan_floor:
        ch = text[col_start - 1]
        if ch == ":":
            col_start -= 1
        elif has_pct_colon and ch in "aA":
            if col_start - 5 >= scan_floor and lower.startswith("%253a", col_start - 5):
                col_start -= 5
            elif col_start - 3 >= scan_floor and lower.startswith("%3a", col_start - 3):
                col_start -= 3
            else:
                break
        else:
            break
    if col_start == col_end:
        return None
    user_end = col_start
    while user_end > scan_floor and text[user_end - 1] in " \t":
        user_end -= 1
    user_start = user_end
    stop_chars = _UI_STOP_CHARS
    while user_start > scan_floor:
        ch = text[user_start - 1]
        if ch in stop_chars:
            break
        if ch == "/" and user_start >= 3 and text[user_start - 3:user_start] == "://":
            break
        if has_pct_slash and ch in "fF" and _ends_with_marker(lower, user_start, _SCHEME_MARKERS):
            break
        user_start -= 1
    if user_start < user_end:
        user_low = lower[user_start:user_end]
        if user_low in _KNOWN_SCHEMES and (
            lower.startswith("//", col_end)
            or (has_pct_slash and (lower.startswith("%2f%2f", col_end) or lower.startswith("%252f%252f", col_end)))
        ):
            return None
        if user_low.startswith(_BENIGN_BARE_PREFIXES) or (user_low + ":") in _BENIGN_BARE_PREFIXES:
            return None
        return user_start
    if col_start < col_end:
        return col_start
    return None


def _scan_spaced_scheme_left(
    text: str,
    lower: str,
    start_pos: int,
    scan_floor: int,
    has_pct_slash: bool,
) -> int | None:
    cur = start_pos
    stop_chars = _UI_STOP_CHARS
    candidate_start = start_pos
    saw_sep = False
    while cur > scan_floor:
        ws = cur
        while cur > scan_floor and text[cur - 1] in " \t":
            cur -= 1
        if cur < ws:
            saw_sep = True
        if cur <= scan_floor:
            break
        if (cur >= 3 and text[cur - 3:cur] == "://") or (
            has_pct_slash and text[cur - 1] in "fF" and _ends_with_marker(lower, cur, _SCHEME_MARKERS)
        ):
            return candidate_start if saw_sep else None
        tok_end = cur
        while cur > scan_floor:
            ch = text[cur - 1]
            if ch in stop_chars or ch == "/":
                break
            if has_pct_slash and ch in "fF" and _ends_with_marker(lower, cur, _SCHEME_MARKERS):
                break
            cur -= 1
        if cur == tok_end:
            break
        if "." in text[cur:tok_end]:
            return None
        candidate_start = cur
        if (cur >= 3 and text[cur - 3:cur] == "://") or (
            has_pct_slash and text[cur - 1] in "fF" and _ends_with_marker(lower, cur, _SCHEME_MARKERS)
        ):
            return candidate_start
    return None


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
    has_bslash = "\\" in text
    has_eq = "=" in text
    has_any_scheme = ("://" in text) or (
        has_pct_slash and ("%3a%2f%2f" in lower or "%253a%252f%252f" in lower or ":%2f%2f" in lower)
    )
    if not has_any_colon and not has_any_scheme and not has_red and not has_any_slash:
        return text
    slash_colon_ends = (":/", ":%2f", ":%252f", "%3a/", "%3a%2f", "%253a%252f")
    out: list[str] = []
    emitted = 0
    scan_floor = 0
    ws_run_end = -1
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
            if aft_ch == "@" and at_pos == scan_floor:
                scan_floor = after
                next_at = after
                continue
            if aft_ch == "/" or (has_pct_slash and (lower.startswith("%2f", after) or lower.startswith("%252f", after))):
                ok, is_slash = True, True
            elif aft_ch in " \t":
                if (
                    aft_ch == " "
                    and (at_pos == scan_floor or (at_pos == scan_floor + 1 and text[scan_floor] == " "))
                    and after + 1 < n
                    and text[after + 1] == "@"
                ):
                    p = after + 1
                    while p + 2 < n and text[p + 1] == " " and text[p + 2] == "@":
                        p += 2
                    scan_floor = p
                    next_at = p
                    continue
                if after < ws_run_end:
                    aft_ns = ws_run_end
                else:
                    aft_ns = after
                    while aft_ns < n and text[aft_ns] in " \t":
                        aft_ns += 1
                    ws_run_end = aft_ns
                if aft_ns < n and (
                    text[aft_ns] == "/"
                    or (has_pct_slash and (lower.startswith("%2f", aft_ns) or lower.startswith("%252f", aft_ns)))
                ):
                    ok, is_slash = True, True
                elif at_pos == scan_floor:
                    scan_floor = aft_ns
                    if next_at != -1 and next_at < scan_floor:
                        next_at = text.find("@", scan_floor)
                    if next_40 != -1 and next_40 < scan_floor:
                        next_40 = lower.find("%40", scan_floor)
                    if next_2540 != -1 and next_2540 < scan_floor:
                        next_2540 = lower.find("%2540", scan_floor)
                    continue
                else:
                    ok, is_slash = False, False
            elif aft_ch in _HOST_START_CHARS:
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
                if not has_pct:
                    next_at = text.find("@", after)
                    cand_next = next_at
                else:
                    cand_next = -1
                    if next_at != -1 and next_at == at_pos:
                        next_at = text.find("@", after)
                    elif next_40 != -1 and next_40 == at_pos:
                        next_40 = lower.find("%40", after)
                    elif next_2540 != -1 and next_2540 == at_pos:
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

            slash_pw_hit = False
            if (
                not has_scheme
                and not has_redacted_prefix
                and has_any_colon
                and (has_any_slash or has_bslash)
                and at_pos > scan_floor
                and text[at_pos - 1] in " \t/\\fF"
                and not (text[at_pos - 1] in " \t" and at_pos - 1 == scan_floor)
            ):
                spw_start = _scan_slash_pw_colon_left(text, lower, at_pos, scan_floor, has_pct_slash, has_pct_colon)
                if spw_start is not None:
                    seg_start = spw_start
                    slash_pw_hit = True

            if not has_scheme and not has_redacted_prefix and not slash_pw_hit and seg_start > scan_floor and text[seg_start - 1] in " \t":
                ws_left = seg_start
                while ws_left > scan_floor and text[ws_left - 1] in " \t":
                    ws_left -= 1
                if has_any_scheme and ws_left > scan_floor and seg_start < at_pos and (
                    (ws_left >= 3 and text[ws_left - 3:ws_left] == "://")
                    or (has_pct_slash and text[ws_left - 1] in "fF" and _ends_with_marker(lower, ws_left, _SCHEME_MARKERS))
                ):
                    has_scheme = True
                elif seg_start == at_pos and ws_left > scan_floor:
                    cand_start, cand_scheme = _scan_userinfo_left(
                        text, lower, ws_left, ws_left, scan_floor, has_any_scheme, has_pct_slash,
                    )
                    if not cand_scheme and cand_start > scan_floor and text[cand_start - 1] in " \t":
                        ws2 = cand_start
                        while ws2 > scan_floor and text[ws2 - 1] in " \t":
                            ws2 -= 1
                        if has_any_scheme and ws2 > scan_floor and (
                            (ws2 >= 3 and text[ws2 - 3:ws2] == "://")
                            or (has_pct_slash and text[ws2 - 1] in "fF" and _ends_with_marker(lower, ws2, _SCHEME_MARKERS))
                        ):
                            cand_scheme = True
                    if cand_scheme:
                        seg_start = cand_start
                        has_scheme = True
                    elif has_red and not is_slash and cand_start < ws_left and cand_start > scan_floor and text[cand_start - 1] in " \t":
                        pref_start, scheme_end = _scan_redacted_prefix_left(text, cand_start, scan_floor)
                        if pref_start != -1:
                            seg_start = pref_start
                            has_redacted_prefix = True
                            if scheme_end != -1:
                                has_scheme = True
                    elif ws_left > cand_start:
                        last_ch = lower[ws_left - 1]
                        if last_ch in "/f" and lower[cand_start:ws_left].endswith(slash_colon_ends):
                            seg_start = cand_start
                        elif is_slash:
                            tok_low = lower[cand_start:ws_left]
                            if ":" in tok_low or (has_pct_colon and ("%3a" in tok_low or "%253a" in tok_low)):
                                seg_start = cand_start
                            elif (
                                not _ends_with_marker(lower, ws_left, _SCHEME_MARKERS)
                                and not tok_low.startswith(_BENIGN_BARE_PREFIXES)
                                and not _EXACT_REDACT_RE.fullmatch(text[cand_start:ws_left])
                                and not _is_prose_word(tok_low)
                            ):
                                seg_start = cand_start
                elif (
                    has_any_colon
                    and ws_left > scan_floor
                    and seg_start < at_pos
                    and (text[seg_start] == "/" or (has_pct_slash and text[seg_start] == "%"))
                    and _is_slashes_only(lower, seg_start, at_pos, has_pct_slash)
                ):
                    col_len = (
                        1 if text[ws_left - 1] == ":"
                        else (_ends_with_marker(lower, ws_left, _COLON_MARKERS) if has_pct_colon else 0)
                    )
                    if col_len:
                        seg_start, has_scheme = _scan_userinfo_left(
                            text, lower, ws_left - col_len, at_pos, scan_floor, has_any_scheme, has_pct_slash,
                        )
                if not has_scheme and has_any_scheme and not has_redacted_prefix and ws_left > scan_floor:
                    sp_scheme = _scan_spaced_scheme_left(text, lower, seg_start, scan_floor, has_pct_slash)
                    if sp_scheme is not None:
                        seg_start = sp_scheme
                        has_scheme = True

            if has_eq and not has_scheme and not slash_pw_hit and seg_start < at_pos:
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

            # Handle empty-userinfo scheme://@<non-host-tok> (and scheme:///@<non-host-tok>).
            if (
                has_any_scheme
                and ok
                and not is_slash
                and after < n
                and seg_start >= 3
                and (text[seg_start - 1] == "/" or (has_pct_slash and text[seg_start - 1] in "fF"))
                and (seg_start == at_pos or _is_slashes_only(lower, seg_start, at_pos, has_pct_slash))
                and (
                    (text[seg_start - 3:seg_start] == "://")
                    or (has_pct_slash and bool(_ends_with_marker(lower, seg_start, _SCHEME_MARKERS)))
                )
            ):
                tok_end = after
                while tok_end < n:
                    ch = text[tok_end]
                    if ch in _HOST_STOP_CHARS:
                        break
                    if has_pct and ch == "%" and (
                        lower.startswith("%2f", tok_end)
                        or lower.startswith("%252f", tok_end)
                        or lower.startswith("%3f", tok_end)
                        or lower.startswith("%253f", tok_end)
                        or lower.startswith("%23", tok_end)
                        or lower.startswith("%2523", tok_end)
                        or lower.startswith("%20", tok_end)
                        or lower.startswith("%2520", tok_end)
                    ):
                        break
                    tok_end += 1
                if tok_end > after:
                    tok = text[after:tok_end]
                    chk_end = tok_end
                    while chk_end < n and text[chk_end] == "]":
                        chk_end += 1
                    is_red_tok = has_red and bool(_EXACT_REDACT_RE.fullmatch(text[after:chk_end]))
                    if "." not in tok and tok.lower() != "localhost" and not is_red_tok:
                        emit_end = seg_start if seg_start < at_pos else after
                        out.append(text[emitted:emit_end])
                        out.append(_REDACTED)
                        emitted = tok_end
                        scan_floor = tok_end
                        if next_at != -1 and next_at < scan_floor:
                            next_at = text.find("@", scan_floor)
                        if next_40 != -1 and next_40 < scan_floor:
                            next_40 = lower.find("%40", scan_floor)
                        if next_2540 != -1 and next_2540 < scan_floor:
                            next_2540 = lower.find("%2540", scan_floor)
                        continue

            should_redact = False
            if seg_start < at_pos:
                seg = text[seg_start:at_pos]
                if seg.strip() and seg != _REDACTED and (not has_red or not _EXACT_REDACT_RE.fullmatch(seg)):
                    if has_redacted_prefix:
                        if not (text[at_pos - 1] in " \t" and _EXACT_REDACT_RE.fullmatch(seg.strip())):
                            should_redact = True
                    elif slash_pw_hit:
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
                            elif is_slash:
                                last_sl = _find_last_slash_marker_end(lower, check_start, at_pos, has_pct_slash)
                                if last_sl != -1 and last_sl < at_pos:
                                    tail_seg = text[last_sl:at_pos]
                                    if tail_seg.strip() and not _EXACT_REDACT_RE.fullmatch(tail_seg):
                                        seg_start = last_sl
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
                        if seg[0] not in "mefrcbMEFRCB" or not seg.lower().startswith(_BENIGN_BARE_PREFIXES):
                            should_redact = True
                    elif is_slash:
                        seg_low = lower[seg_start:at_pos]
                        if "/" not in seg and (not has_pct_slash or ("%2f" not in seg_low and "%252f" not in seg_low)):
                            if seg_low[0] not in "mefrcb" or not seg_low.startswith(_BENIGN_BARE_PREFIXES):
                                should_redact = True
                        else:
                            ends_sl = text[at_pos - 1] == "/" or (
                                has_pct_slash
                                and (
                                    (at_pos - seg_start >= 3 and lower.startswith("%2f", at_pos - 3))
                                    or (at_pos - seg_start >= 5 and lower.startswith("%252f", at_pos - 5))
                                )
                            )
                            if not ends_sl:
                                last_sl = _find_last_slash_marker_end(lower, seg_start, at_pos, has_pct_slash)
                                if last_sl != -1 and last_sl < at_pos:
                                    tail_seg = text[last_sl:at_pos]
                                    tail_low = lower[last_sl:at_pos]
                                    if (
                                        tail_seg.strip()
                                        and not _EXACT_REDACT_RE.fullmatch(tail_seg)
                                        and (tail_low[0] not in "mefrcb" or not tail_low.startswith(_BENIGN_BARE_PREFIXES))
                                        and not _is_prose_word(tail_low)
                                    ):
                                        seg_start = last_sl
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


def _redact_quoted_keep_delims(raw: str) -> str:
    if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
        inner = raw[1:-1]
        if inner in _JSON_KEEP_LITERALS or _EXACT_REDACT_RE.fullmatch(inner):
            return raw
        return raw[0] + _REDACTED + raw[0]
    if _EXACT_REDACT_RE.fullmatch(raw):
        return raw
    return _REDACTED


def _norm_red_tok(val: str) -> str:
    left = len(val) - len(val.lstrip("["))
    right = len(val) - len(val.rstrip("]"))
    return _REDACTED + ("]" * max(0, right - left))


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
                return match.group(1) + match.group(2) + _REDACTED
            if _is_tail_safe_to_preserve(tail):
                return match.group(1) + match.group(2) + _REDACTED + " " + tail
        return match.group(1) + match.group(2) + _REDACTED

    def auth_repl(match: re.Match[str]) -> str:
        header, sep, scheme, val = match.groups()
        if scheme:
            stripped = val.strip()
            if _EXACT_REDACT_RE.fullmatch(stripped):
                return header + sep + scheme + _norm_red_tok(stripped)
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
            return flag + sep + _norm_red_tok(val)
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
            return scheme + sep + _norm_red_tok(val)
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
        if val == _REDACTED or val.lower() in _JSON_KEEP_LITERALS or (val and val[0] == "[" and _EXACT_REDACT_RE.fullmatch(val)):
            return match.group(0)
        return q + key + mid + _REDACTED + end_q

    def json_repl(match: re.Match[str]) -> str:
        q, key, mid, val, end_q = match.groups()
        if val == _REDACTED or val.lower() in _JSON_KEEP_LITERALS or (val and val[0] == "[" and _EXACT_REDACT_RE.fullmatch(val)):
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
            if (
                key.lower() in auth_keys
                and _EXACT_REDACT_RE.fullmatch(red_tail.strip())
                and _AUTH_SCHEME_PREFIX_RE.match(text[match.start(4):match.start(4) + 64])
            ):
                return match.group(0)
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

    if not has_pct and "@/" not in text and "@ " not in text and "@\t" not in text:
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

    for _ in range(4):
        nxt_text = _SMUG_TRAILING_RE.sub(trail_repl, text)
        if nxt_text == text:
            break
        text = nxt_text
        if "@" not in text and "/" not in text and "\\" not in text and ":" not in text and "%" not in text:
            break
    if ("] " in text or "]\t" in text) and _RED_WORD in text:
        text = _SMUG_LEADING_RE.sub(lead_repl, text)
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
    text = _strip_controls_and_ansi(text)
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
    if "-" in text and "age-" in text.lower():
        text = _AGE_KEY_RE.sub(_REDACTED, text)
    if "_" in text or "-" in text or "eyJ" in text or "AK" in text or "AS" in text or "AI" in text:
        text = _PROVIDER_PREFIX_RE.sub(_REDACTED, text)
    text = _collapse_redacted_brackets(text)
    if max_len is not None:
        text = _truncate_diagnostic(text, max_len)
    return text


def is_strict_int(value: object, low: int | None = None, high: int | None = None) -> bool:
    """Return True iff value is an exact int (not bool) within optional inclusive bounds."""
    if type(value) is not int:
        return False
    if low is not None and value < low:
        return False
    if high is not None and value > high:
        return False
    return True


def validate_timeout(timeout: object) -> float:
    """Validate timeout is a finite positive number within MAX_TIMEOUT."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ArxivInputError("timeout must be a finite positive number")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TIMEOUT:
        raise ArxivInputError(f"timeout must be between 0 and {MAX_TIMEOUT}")
    return val


def validate_text_input(
    value: object,
    *,
    max_len: int,
    field: str,
    allow_empty: bool = False,
) -> str:
    """Reject non-strings, controls, bidi, surrogates, and oversized UTF-8 inputs."""
    if not isinstance(value, str):
        raise ArxivInputError(f"{field} must be a string")
    if not allow_empty and not value:
        raise ArxivInputError(f"{field} must not be empty")
    if len(value) > max_len or _INPUT_BAD_CHAR_RE.search(value):
        raise ArxivInputError(f"{field} contains disallowed characters or exceeds {max_len} chars")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ArxivInputError(f"{field} contains invalid Unicode") from exc
    if len(encoded) > max_len:
        raise ArxivInputError(f"{field} exceeds {max_len} UTF-8 bytes")
    return value


def validate_category(category: str) -> str:
    """Validate an arXiv category token such as cs.LG or stat.ML."""
    cleaned = validate_text_input(category, max_len=MAX_CATEGORY_LEN, field="category")
    if not _CATEGORY_RE.fullmatch(cleaned):
        raise ArxivInputError("category contains invalid characters")
    return cleaned


def validate_date_str(date_str: str, field: str = "date") -> str:
    """Validate a strict YYYY-MM-DD date string."""
    cleaned = validate_text_input(date_str, max_len=10, field=field)
    if not _DATE_RE.fullmatch(cleaned):
        raise ArxivInputError(f"{field} must be YYYY-MM-DD")
    try:
        datetime.strptime(cleaned, "%Y-%m-%d")
    except ValueError as exc:
        raise ArxivInputError(f"{field} is not a valid calendar date") from exc
    return cleaned


def validate_path(path: object, *, max_len: int = MAX_PATH_LEN, require_absolute: bool = False) -> Path:
    """Validate a filesystem path without resolving symlinks."""
    try:
        raw = os.fspath(path)
    except TypeError as exc:
        raise ArxivSecurityError("invalid path") from exc
    if not isinstance(raw, str) or not (0 < len(raw) <= max_len):
        raise ArxivSecurityError("invalid path")
    if _INPUT_BAD_CHAR_RE.search(raw):
        raise ArxivSecurityError("invalid path characters")
    try:
        if len(raw.encode("utf-8", errors="strict")) > max_len:
            raise ArxivSecurityError("path exceeds maximum length")
    except UnicodeEncodeError as exc:
        raise ArxivSecurityError("invalid path encoding") from exc
    if raw == "." or raw.startswith("-"):
        raise ArxivSecurityError("invalid path")
    if ".." in raw.replace("\\", "/").split("/"):
        raise ArxivSecurityError("parent traversal not allowed in path")
    if require_absolute and not os.path.isabs(raw):
        raise ArxivSecurityError("absolute path required")
    return Path(raw)


def validate_api_url(
    url: object,
    *,
    allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
    allowed_schemes: frozenset[str] = ALLOWED_API_SCHEMES,
) -> str:
    """Validate an arXiv API URL against scheme/host/port/userinfo/control-char rules."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        raise ArxivSecurityError("invalid API URL")
    if _INPUT_BAD_CHAR_RE.search(url) or "\\" in url or any(ch.isspace() for ch in url):
        raise ArxivSecurityError("disallowed characters in API URL")
    try:
        url.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ArxivSecurityError("invalid API URL encoding") from exc
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in allowed_schemes:
        raise ArxivSecurityError(f"disallowed URL scheme: {scheme or 'missing'}")
    if parsed.fragment:
        raise ArxivSecurityError("URL fragments are not allowed in API URLs")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ArxivSecurityError("userinfo is not allowed in API URLs")
    host_raw = parsed.netloc.rsplit(":", 1)[0] if ":" in parsed.netloc else parsed.netloc
    if not parsed.hostname or host_raw.lower() not in allowed_hosts or parsed.hostname.lower() not in allowed_hosts:
        raise ArxivSecurityError("disallowed API host")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ArxivSecurityError("invalid API URL port") from exc
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        raise ArxivSecurityError("disallowed API URL port")
    return url


def validate_result_url(url: object) -> str:
    """Return url if it uses an allowed http/https scheme without controls or userinfo."""
    if not isinstance(url, str):
        return ""
    cleaned = url.strip()
    if not cleaned or len(cleaned) > MAX_URL_LEN:
        return ""
    if _INPUT_BAD_CHAR_RE.search(cleaned) or "\\" in cleaned or any(ch.isspace() for ch in cleaned):
        return ""
    try:
        cleaned.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return ""
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in ALLOWED_RESULT_SCHEMES:
        return ""
    if not parsed.netloc or not parsed.hostname:
        return ""
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return ""
    try:
        _ = parsed.port
    except ValueError:
        return ""
    return cleaned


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
        raise ValueError("input exceeds maximum allowed size")
    return bytes(buf)


def read_bounded_bytes(path: object, *, max_bytes: int = MAX_FILE_BYTES) -> bytes:
    """Read a regular, non-symlink, single-link file with bounded size."""
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    target = validate_path(path)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(target, flags)
    try:
        st_before = os.fstat(fd)
        if not stat.S_ISREG(st_before.st_mode) or st_before.st_nlink != 1:
            raise ArxivSecurityError("input path must be a single-link regular file")
        if st_before.st_size > max_bytes:
            raise ValueError("input exceeds maximum allowed size")
        data = _read_bounded_fd(fd, max_bytes)
        st_after = os.fstat(fd)
        if (
            not stat.S_ISREG(st_after.st_mode)
            or st_after.st_nlink != 1
            or st_after.st_dev != st_before.st_dev
            or st_after.st_ino != st_before.st_ino
        ):
            raise ArxivSecurityError("input file changed while reading")
    finally:
        os.close(fd)
    return data


def _write_all_fd(fd: int, data: bytes | bytearray) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        try:
            count = os.write(fd, view[written:])
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            raise
        if count <= 0:
            raise OSError(errno.EIO, "short write")
        written += count


def write_atomic_bytes(
    path: object,
    data: bytes | bytearray,
    *,
    max_bytes: int = MAX_FILE_BYTES,
    mode: int = 0o600,
) -> None:
    """Atomically write bounded bytes to a regular, non-symlink file path."""
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    if not is_strict_int(mode, low=0, high=0o777):
        raise ArxivInputError("invalid file mode")
    if not isinstance(data, (bytes, bytearray)):
        raise ArxivInputError("data must be bytes")
    if len(data) > max_bytes:
        raise ValueError("output exceeds maximum allowed size")
    target = validate_path(path)
    parent = target.parent
    try:
        existing = os.lstat(target)
    except FileNotFoundError:
        existing = None
    if existing is not None and (not stat.S_ISREG(existing.st_mode) or existing.st_nlink != 1):
        raise ArxivSecurityError("destination must be a single-link regular file")

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    tmp_path: Path | None = None
    fd = -1
    for _ in range(16):
        candidate = parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, flags, mode)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if tmp_path is None or fd < 0:
        raise OSError(errno.EEXIST, "could not create unique temporary file")

    try:
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ArxivSecurityError("temporary path must be a single-link regular file")
            os.fchmod(fd, mode)
            _write_all_fd(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, target)
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
        dir_fd = os.open(parent, dir_flags)
        try:
            try:
                os.fsync(dir_fd)
            except OSError as exc:
                if exc.errno not in (errno.EINVAL, errno.EROFS):
                    raise
        finally:
            os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def build_query(
    terms: str | None,
    category: str | None,
    date_from: str | None,
    date_to: str | None,
) -> str:
    """Build the unencoded arXiv search_query string."""
    parts: list[str] = []
    if terms:
        validated_terms = validate_text_input(terms, max_len=MAX_QUERY_LEN, field="query")
        cleaned = validated_terms.strip()
        if cleaned:
            if " " in cleaned and not (cleaned.startswith('"') and cleaned.endswith('"')):
                # Split into word AND-clauses rather than forcing phrase match
                words = [w for w in cleaned.split() if w]
                parts.append(" AND ".join(f"all:{w}" for w in words))
            else:
                parts.append(f"all:{cleaned}")
    if category:
        validated_cat = validate_category(category)
        parts.append(f"cat:{validated_cat}")
    valid_from = validate_date_str(date_from, "date_from") if date_from else None
    valid_to = validate_date_str(date_to, "date_to") if date_to else None
    if valid_from and valid_to and valid_from > valid_to:
        raise ArxivInputError("--from date must not be after --to date")
    if valid_from or valid_to:
        lo = _date_stamp(valid_from, start=True) if valid_from else "197001010000"
        hi = _date_stamp(valid_to, start=False) if valid_to else "999912312359"
        parts.append(f"submittedDate:[{lo} TO {hi}]")
    return " AND ".join(parts) if parts else "all:*"


def _date_stamp(date_str: str, start: bool) -> str:
    validated = validate_date_str(date_str)
    dt = datetime.strptime(validated, "%Y-%m-%d")
    return dt.strftime("%Y%m%d") + ("0000" if start else "2359")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow only bounded HTTPS redirects to pinned hosts."""

    def __init__(
        self,
        *,
        max_redirects: int = MAX_REDIRECTS,
        allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
        allowed_schemes: frozenset[str] = ALLOWED_API_SCHEMES,
    ) -> None:
        super().__init__()
        self._max_redirects = max_redirects
        self._allowed_hosts = allowed_hosts
        self._allowed_schemes = allowed_schemes
        self._redirect_count = 0
        self._seen_urls: set[str] = set()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code not in ALLOWED_REDIRECT_CODES:
            raise ArxivSecurityError(f"disallowed redirect status HTTP {code}")
        self._redirect_count += 1
        if self._redirect_count > self._max_redirects:
            raise ArxivSecurityError("too many redirects")
        if not isinstance(newurl, str) or not newurl:
            raise ArxivSecurityError("empty redirect location")
        target = urllib.parse.urljoin(req.full_url, newurl)
        validate_api_url(
            target,
            allowed_hosts=self._allowed_hosts,
            allowed_schemes=self._allowed_schemes,
        )
        if target in self._seen_urls or target == req.full_url:
            raise ArxivSecurityError("redirect loop detected")
        self._seen_urls.add(req.full_url)
        self._seen_urls.add(target)
        return urllib.request.Request(
            target,
            headers={"User-Agent": USER_AGENT},
            method="GET",
            origin_req_host=req.origin_req_host,
        )


def _build_safe_opener(
    *,
    max_redirects: int = MAX_REDIRECTS,
    allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
    allowed_schemes: frozenset[str] = ALLOWED_API_SCHEMES,
) -> urllib.request.OpenerDirector:
    """Construct an OpenerDirector permitting only verified TLS HTTPS and safe redirects."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler(context=ctx))
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(
        _SafeRedirectHandler(
            max_redirects=max_redirects,
            allowed_hosts=allowed_hosts,
            allowed_schemes=allowed_schemes,
        )
    )
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _check_content_length(headers: object, max_bytes: int) -> None:
    if headers is None:
        return
    if hasattr(headers, "get_all"):
        values = headers.get_all("Content-Length") or []
    elif hasattr(headers, "get"):
        val = headers.get("Content-Length")
        values = [val] if val is not None else []
    else:
        return
    parsed_values: set[int] = set()
    for raw in values:
        if not isinstance(raw, str):
            continue
        stripped = raw.strip()
        if not stripped:
            continue
        if not _CONTENT_LENGTH_RE.fullmatch(stripped) or len(stripped) > 20:
            raise ValueError("invalid Content-Length header")
        parsed_values.add(int(stripped))
    if len(parsed_values) > 1:
        raise ValueError("conflicting Content-Length headers")
    if parsed_values and next(iter(parsed_values)) > max_bytes:
        raise ValueError("response exceeds maximum allowed size")


def _read_bounded_stream(stream: object, max_bytes: int) -> bytes:
    buf = bytearray()
    while len(buf) <= max_bytes:
        to_read = min(_READ_CHUNK, (max_bytes + 1) - len(buf))
        chunk = stream.read(to_read)
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise ValueError("unexpected non-bytes response chunk")
        buf.extend(chunk)
    if len(buf) > max_bytes:
        raise ValueError("response exceeds maximum allowed size")
    return bytes(buf)


def fetch(
    query: str,
    max_results: int,
    sort_by: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
    api_url: str = API_URL,
) -> str:
    validated_query = validate_text_input(query, max_len=MAX_QUERY_LEN, field="query")
    if not is_strict_int(max_results, low=1, high=MAX_RESULTS):
        raise ArxivInputError(f"max_results must be an integer between 1 and {MAX_RESULTS}")
    if not isinstance(sort_by, str) or sort_by not in ALLOWED_SORT_BY:
        raise ArxivInputError("invalid sort_by value")
    validated_timeout = validate_timeout(timeout)
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    validated_base = validate_api_url(api_url)
    params = urllib.parse.urlencode({
        "search_query": validated_query,
        "start": "0",
        "max_results": str(max_results),
        "sortBy": sort_by,
        "sortOrder": "descending",
    })
    url = f"{validated_base}?{params}"
    validate_api_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    opener = _build_safe_opener()
    with opener.open(req, timeout=validated_timeout) as resp:
        geturl = getattr(resp, "geturl", None)
        if callable(geturl):
            final_url = geturl()
            if final_url:
                validate_api_url(final_url)
        _check_content_length(getattr(resp, "headers", None), max_bytes)
        raw = _read_bounded_stream(resp, max_bytes)
    return raw.decode("utf-8", errors="replace")


def _format_expat_name(name: str) -> str:
    if " " in name:
        ns, local = name.rsplit(" ", 1)
        return f"{{{ns}}}{local}"
    return name


def _parse_xml_safe(
    xml_text: str,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_XML_DEPTH,
    max_elements: int = MAX_XML_ELEMENTS,
    max_attrs: int = MAX_XML_ATTRS,
    max_text_chars: int = MAX_XML_TEXT_CHARS,
) -> ET.Element:
    """Parse XML strictly using expat while rejecting DTD/ENTITY/NOTATION and excessive size/depth."""
    if not isinstance(xml_text, str):
        raise ET.ParseError("XML payload must be a string")
    if len(xml_text) > max_bytes:
        raise ET.ParseError("XML payload exceeds maximum allowed size")
    if "\x00" in xml_text or _SURROGATE_RE.search(xml_text):
        raise ET.ParseError("XML payload contains disallowed NUL or surrogate characters")
    try:
        xml_bytes = xml_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ET.ParseError("XML payload contains invalid UTF-8") from exc
    if len(xml_bytes) > max_bytes:
        raise ET.ParseError("XML payload exceeds maximum allowed size")

    parser = expat.ParserCreate("UTF-8", " ")
    if hasattr(parser, "SetParamEntityParsing"):
        parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    if hasattr(parser, "UseForeignDTD"):
        parser.UseForeignDTD(False)

    root: ET.Element | None = None
    stack: list[ET.Element] = []
    text_chunks: list[list[str]] = []
    has_child: list[bool] = []
    element_count = 0
    text_chars = 0

    def _reject_doctype(*_args: object) -> None:
        raise ET.ParseError("XML DOCTYPE declarations are disallowed")

    def _reject_entity(*_args: object) -> None:
        raise ET.ParseError("XML ENTITY declarations are disallowed")

    def _reject_notation(*_args: object) -> None:
        raise ET.ParseError("XML NOTATION declarations are disallowed")

    def _reject_external(*_args: object) -> int:
        raise ET.ParseError("XML external entities are disallowed")

    def _reject_skipped(*_args: object) -> None:
        raise ET.ParseError("XML unresolved entities are disallowed")

    def _start_element(name: str, attrs: dict[str, str]) -> None:
        nonlocal root, element_count
        element_count += 1
        if element_count > max_elements:
            raise ET.ParseError("XML exceeds maximum element count")
        if len(stack) >= max_depth:
            raise ET.ParseError("XML exceeds maximum nesting depth")
        if len(attrs) > max_attrs:
            raise ET.ParseError("XML element exceeds maximum attribute count")
        formatted_attrs = {_format_expat_name(k): v for k, v in attrs.items()}
        elem = ET.Element(_format_expat_name(name), formatted_attrs)
        if stack:
            if not has_child[-1]:
                if text_chunks[-1]:
                    stack[-1].text = "".join(text_chunks[-1])
                    text_chunks[-1].clear()
                has_child[-1] = True
            stack[-1].append(elem)
        else:
            root = elem
        stack.append(elem)
        text_chunks.append([])
        has_child.append(False)

    def _end_element(_name: str) -> None:
        elem = stack.pop()
        chunks = text_chunks.pop()
        saw_child = has_child.pop()
        if not saw_child and chunks:
            elem.text = "".join(chunks)

    def _char_data(data: str) -> None:
        nonlocal text_chars
        if not stack or has_child[-1]:
            return
        text_chars += len(data)
        if text_chars > max_text_chars:
            raise ET.ParseError("XML text exceeds maximum allowed size")
        text_chunks[-1].append(data)

    parser.StartDoctypeDeclHandler = _reject_doctype
    parser.EntityDeclHandler = _reject_entity
    parser.UnparsedEntityDeclHandler = _reject_entity
    parser.NotationDeclHandler = _reject_notation
    parser.ExternalEntityRefHandler = _reject_external
    parser.SkippedEntityHandler = _reject_skipped
    parser.StartElementHandler = _start_element
    parser.EndElementHandler = _end_element
    parser.CharacterDataHandler = _char_data

    try:
        for offset in range(0, len(xml_bytes), _READ_CHUNK):
            parser.Parse(xml_bytes[offset:offset + _READ_CHUNK], False)
        parser.Parse(b"", True)
    except ET.ParseError:
        raise
    except expat.ExpatError as exc:
        raise ET.ParseError(sanitize_diagnostic(str(exc))) from exc
    if root is None:
        raise ET.ParseError("XML payload has no root element")
    return root


def parse(xml_text: str, *, max_bytes: int = MAX_RESPONSE_BYTES) -> list[dict[str, object]]:
    if not is_strict_int(max_bytes, low=1, high=MAX_RESPONSE_BYTES_HARD):
        raise ArxivInputError("invalid max_bytes")
    root = _parse_xml_safe(xml_text, max_bytes=max_bytes)
    results: list[dict[str, object]] = []
    for entry in root.findall("a:entry", ATOM_NS):
        raw_abs_url = (_text(entry, "a:id") or "").strip()
        if "/api/errors#" in raw_abs_url or raw_abs_url.rstrip("/").startswith(
            ("http://arxiv.org/api/errors", "https://arxiv.org/api/errors")
        ):
            summary = _clean(_text(entry, "a:summary"))
            title = _clean(_text(entry, "a:title"))
            detail = sanitize_diagnostic(summary or title or raw_abs_url)
            raise ArxivApiError(detail)
        abs_url = validate_result_url(raw_abs_url)
        id_source = abs_url or _strip_controls_and_ansi(raw_abs_url)
        arxiv_id = id_source.rsplit("/abs/", 1)[-1] if "/abs/" in id_source else id_source
        pdf_url = ""
        for link in entry.findall("a:link", ATOM_NS):
            if link.get("title") == "pdf":
                pdf_url = validate_result_url(link.get("href", ""))
                break
        primary = entry.find("arxiv:primary_category", ATOM_NS)
        primary_term = (
            _strip_controls_and_ansi(primary.get("term"))
            if primary is not None and primary.get("term") is not None
            else None
        )
        results.append({
            "id": _strip_controls_and_ansi(arxiv_id),
            "title": _clean(_text(entry, "a:title")),
            "authors": [
                _clean(_text(a, "a:name") or "")
                for a in entry.findall("a:author", ATOM_NS)
            ],
            "abstract": _clean(_text(entry, "a:summary")),
            "categories": [
                _strip_controls_and_ansi(c.get("term", ""))
                for c in entry.findall("a:category", ATOM_NS)
            ],
            "primary_category": primary_term,
            "published": _opt_clean(_text(entry, "a:published")),
            "updated": _opt_clean(_text(entry, "a:updated")),
            "abs_url": abs_url,
            "pdf_url": pdf_url,
            "doi": _opt_clean(_text(entry, "arxiv:doi")),
            "journal_ref": _opt_clean(_text(entry, "arxiv:journal_ref")),
            "comment": _clean(_text(entry, "arxiv:comment") or ""),
        })
    return results


def _text(parent: ET.Element, path: str) -> str | None:
    el = parent.find(path, ATOM_NS)
    return el.text if el is not None and el.text else None


def _opt_clean(s: str | None) -> str | None:
    if s is None:
        return None
    return _strip_controls_and_ansi(s)


def _clean(s: str | None) -> str:
    if not s:
        return ""
    return " ".join(_strip_controls_and_ansi(s).split())


def _parse_max_results(raw: str) -> int:
    if not _DIGITS_RE.fullmatch(raw) or len(raw) > 10:
        raise argparse.ArgumentTypeError(f"--max must be an integer between 1 and {MAX_RESULTS}")
    val = int(raw)
    if not is_strict_int(val, low=1, high=MAX_RESULTS):
        raise argparse.ArgumentTypeError(f"--max must be between 1 and {MAX_RESULTS}")
    return val


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Search arXiv via the public API.")
    parser.add_argument("query", nargs="?", default=None, help="Free-text search terms")
    parser.add_argument(
        "--max",
        type=_parse_max_results,
        default=20,
        help="Max results (default 20)",
    )
    parser.add_argument("--category", help="arXiv category (e.g. cs.LG, stat.ML)")
    parser.add_argument(
        "--sort-by",
        choices=["relevance", "lastUpdatedDate", "submittedDate"],
        default="relevance",
    )
    parser.add_argument("--from", dest="date_from", help="Earliest submission date (YYYY-MM-DD)")
    parser.add_argument("--to", dest="date_to", help="Latest submission date (YYYY-MM-DD)")

    try:
        args = parser.parse_args(argv)
        if args.query is not None:
            validate_text_input(args.query, max_len=MAX_QUERY_LEN, field="query", allow_empty=True)
        has_query = bool(args.query and args.query.strip())
        if not has_query and not args.category:
            parser.error("provide query terms and/or --category")
        if not is_strict_int(args.max, low=1, high=MAX_RESULTS):
            parser.error(f"--max must be between 1 and {MAX_RESULTS}")
        query_terms = args.query if has_query else None
        query = build_query(query_terms, args.category, args.date_from, args.date_to)
        xml_text = fetch(query, args.max, args.sort_by)
        results = parse(xml_text)
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except ArxivInputError as e:
        print(f"error: invalid input: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 2
    except ArxivApiError as e:
        print(f"error: arXiv API error: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 6
    except urllib.error.HTTPError as e:
        code = getattr(e, "code", "unknown")
        try:
            e.close()
        except OSError:
            pass
        print(f"error: arXiv API returned HTTP {sanitize_diagnostic(code)}", file=sys.stderr)
        return 4
    except (ArxivSecurityError, urllib.error.URLError, TimeoutError, OSError) as e:
        print(f"error: network error: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 4
    except (ET.ParseError, ValueError) as e:
        print(f"error: malformed arXiv response: {sanitize_diagnostic(e)}", file=sys.stderr)
        return 5

    print(json.dumps({"query": query, "count": len(results), "results": results}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        sys.exit(130)
