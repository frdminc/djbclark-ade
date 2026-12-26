"""ade_gh_cache: shared GitHub REST ETag cache, cached login, and 20% REST-core reserve ledger.

Pure stdlib (Python 3.9+), zero external dependencies. Used by `bin/ade-merge-ready`,
`bin/review_bots.py`, `bin/ade_fork_sync.py`, and `bin/ade-gh-guard` to reduce shared
GitHub REST core API consumption:

- Conditional GETs (`If-None-Match` via `gh api <path> -i`): HTTP 304 Not Modified returns
  the cached body at 0 REST quota cost.
- Passive REST-core rate-limit ledger (`rate-limit-*.json`, 0600, atomic write, flock):
  updated for free from `X-RateLimit-*` response headers whenever `X-RateLimit-Resource`
  is `core`. `check_rest_reserve()` guards non-essential REST callers at a 20% reserve
  floor (default 1,000/5,000) without making extra `rate_limit` API calls.
- Cached `gh api user` login (`login-<hash>.json`, 24h TTL, keyed by real `gh` binary
  identity + `GH_HOST` + `GH_CONFIG_DIR`/`XDG_CONFIG_HOME` + `hosts.yml` fingerprint +
  token env fingerprints).
- Lightweight REST-risk classification for `bin/ade-gh-guard` (warn below 20% REST core;
  shed `--watch` REST polls below 20%, non-essential REST reads below 5% or when
  `ADE_GH_SHED_REST=1`, and conditional `If-None-Match` GETs only at 0 remaining unless
  `ADE_GH_ALLOW_LOW_QUOTA=1`; never blocks GraphQL, `rate_limit`, `gh event`, `--help`,
  or writes).

Cache directory defaults to `~/.local/state/djbclark-ade/gh-cache` (override via
`ADE_GH_CACHE_DIR`). Never persists tokens, cookies, or authorization headers.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import tempfile
import time
from typing import Any, Callable, Mapping
from urllib.parse import unquote

ENV_CACHE_DIR = "ADE_GH_CACHE_DIR"
ENV_ALLOW_LOW_QUOTA = "ADE_GH_ALLOW_LOW_QUOTA"
ENV_SHED_REST = "ADE_GH_SHED_REST"

DEFAULT_RESERVE_RATIO = 0.20
CRITICAL_SHED_RATIO = 0.05
DEFAULT_LOGIN_TTL_S = 86400
MAX_LEDGER_AGE_S = 3600
MAX_CACHE_FILE_BYTES = 4 * 1024 * 1024
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_HOSTS_YML_BYTES = 64 * 1024
MAX_ETAG_LEN = 256
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 100_000
MAX_JSON_INT_DIGITS = 64
MAX_TIMEOUT_S = 300.0
MAX_PATH_LEN = 4096
MAX_HEADER_COUNT = 32
MAX_HEADER_LEN = 4096
MAX_HTTP_CHAINS = 16
MAX_HTTP_HEADERS = 256
MAX_DIAG_PRE_SANITIZE_CHARS = 65_536
MAX_DIAG_CHARS = 300
MAX_INT_STR_LEN = 20
LOCK_TIMEOUT_S = 5.0
LOCK_POLL_INTERVAL_S = 0.02
MAX_PPK_SKIP_LINES = 2048
MAX_NESTED_URL_DEPTH = 2

_HTTP_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s[^\r\n]*)?\r?$", re.IGNORECASE)
_ETAG_SAFE_RE = re.compile(r"^[\x21-\x7e]{1,256}$")
_LOGIN_SAFE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$")
_HOST_SAFE_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][!#$%&'*+\-.^_`|~0-9A-Za-z]*$")
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_GLOBAL_VALUE_FLAGS = frozenset({"-R", "--repo", "--hostname"})
_API_VALUE_FLAGS = frozenset({
    "-H", "--header",
    "-q", "--jq",
    "-t", "--template",
    "-p", "--preview",
    "--hostname",
    "--cache",
    "-X", "--method",
})

# Diagnostic sanitizer compiled patterns (strictly linear-time, disjoint character classes).
_ANSI_STR_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|$)"
)
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ANSI_ESC_RE = re.compile(r"\x1b(?:\$[()*+][0-~]|[()*+\-./#][0-~]|[ -/]*[@-~])")
_CTRL_FORMAT_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\ud800-\udfff]+"
)
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_C1_STR_START_CHARS = ("\x1b", "\x90", "\x98", "\x9d", "\x9e", "\x9f")

_PEM_BEGIN_RE = re.compile(r"-{4,5}\s*BEGIN\s+([A-Z0-9][A-Z0-9 _-]{0,63}?)\s*-{4,5}")
_PEM_END_RE = re.compile(r"-{4,5}\s*END\s+([A-Z0-9][A-Z0-9 _-]{0,63}?)\s*-{4,5}")
_PEM_PUBLIC_LABELS = frozenset({
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
})
_OID_RSA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
_OID_EC = b"\x2a\x86\x48\xce\x3d\x02\x01"
_OID_DSA = b"\x2a\x86\x48\xce\x38\x04\x01"
_ED_X_KEY_LENS = {
    b"\x2b\x65\x70": 32,  # Ed25519
    b"\x2b\x65\x6e": 32,  # X25519
    b"\x2b\x65\x71": 57,  # Ed448
    b"\x2b\x65\x6f": 56,  # X448
}
_EC_CURVE_COORD_BYTES = {
    b"\x2a\x86\x48\xce\x3d\x03\x01\x07": 32,  # P-256
    b"\x2b\x81\x04\x00\x22": 48,              # P-384
    b"\x2b\x81\x04\x00\x23": 66,              # P-521
    b"\x2b\x81\x04\x00\x0a": 32,              # secp256k1
}
_PEM_HEADER_LINE_RE = re.compile(r"^(?:Proc-Type|DEK-Info|Comment|Version|Subject):\s*.*$", re.IGNORECASE)
_PEM_BODY_LINE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{1,}$")

_PPK_START_RE = re.compile(r"PuTTY-User-Key-File-\d+:", re.IGNORECASE)
_PPK_LINES_RE = re.compile(r"(?:Public|Private)-Lines:[ \t]*(\d{1,12})", re.IGNORECASE)
_PPK_END_RE = re.compile(r"^(?:Private-MAC|Private-Hash):", re.IGNORECASE)
_PPK_STANDALONE_KV_RE = re.compile(r"((?:Private-MAC|Private-Hash|Argon2-Salt):[ \t]*)([^\s\"'<>]+)", re.IGNORECASE)
_PPK_HEADER_LINE_RE = re.compile(
    r"^(?:Encryption|Comment|Key-Derivation|Argon2-(?:Memory|Passes|Parallelism|Salt)):",
    re.IGNORECASE,
)
_PPK_HDRLESS_BODY_LINE_RE = re.compile(
    r"^(?:AAAA[A-Za-z0-9+/=_-]*|[A-Za-z0-9+/=_-]{16,}|(?=[A-Za-z0-9+/=_-]{4,}\Z)(?=[A-Za-z0-9+/=_-]*[+/=])[A-Za-z0-9+/=_-]+)\Z"
)
_PPK_HDRLESS_TAIL_TOK_RE = re.compile(r"(.*[ \t:])(AAAA[A-Za-z0-9+/=_-]*|[A-Za-z0-9+/=_-]{20,})\Z")
_PPK_ESC_SPLIT_RE = re.compile(r"(\\r\\n|\\r|\\n)")
_PPK_ESC_MARKER_RE = re.compile(
    r"(?:PuTTY-User-Key-File-\d+:|(?:Public|Private)-Lines:|(?:Private-MAC|Private-Hash|Argon2-Salt):)",
    re.IGNORECASE,
)

_DISCORD_WEBHOOK_RE = re.compile(
    r"(?i)((?:https?://(?:(?:ptb|canary)\.)?discord(?:app)?\.com|(?<![A-Za-z0-9_-]))/api(?:/v\d{1,3})?/webhooks/)"
    r"(?!\[REDACTED\](?=$|[\s\"'<>?#&,\]\)}]|/(?:$|[\s\"'<>?#&,\]\)}])))"
    r"(?:\[+REDACTED\]+|[^\s\"'<>?#&/,\]\)}]+)(?:/[^\s\"'<>?#&/,\]\)}]+)?"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(?i)(https?://hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/)"
    r"(?!\[REDACTED\](?=$|[\s\"'<>?#&,\]\)}]|/(?:$|[\s\"'<>?#&,\]\)}])))"
    r"(?:\[+REDACTED\]+(?:/[^\s\"'<>?#&/,\]\)}]+)?|[^\s\"'<>?#&,\]\)}]+)"
)

_SECRET_HEADER_NAMES = (
    r"proxy-authorization|authorization|set-cookie|cookie|"
    r"x-goog-api-key|x-api-key|x-api-token|x-auth-token|x-access-token|"
    r"x-github-token|x-gitlab-token|private-token|api-key|apikey|"
    r"x-csrf-token|x-xsrf-token|x-session-token|x-secret-key|x-secret|"
    r"ocp-apim-subscription-key|dd-api-key|xi-api-key|anthropic-api-key|"
    r"openai-api-key|x-amz-security-token|"
    r"x-ovh-application|x-ovh-app-key|x-ovh-consumer|x-ovh-cons-key|x-ovh-signature|x-ovh-token"
)
_NOCOLON_API_HEADER_NAMES = (
    r"x-goog-api-key|x-api-key|x-api-token|x-auth-token|private-token|api-key|apikey|"
    r"x-ovh-application|x-ovh-app-key|x-ovh-consumer|x-ovh-cons-key|x-ovh-signature|x-ovh-token"
)

_HDR_DQ_NAME_RE = re.compile(
    rf'(?i)("(?:{_SECRET_HEADER_NAMES})"\s*:\s*")((?:\\[^\n]|[^"\\\n])*)"'
)
_HDR_SQ_NAME_RE = re.compile(
    rf"(?i)('(?:{_SECRET_HEADER_NAMES})'\s*:\s*')((?:\\[^\n]|[^'\\\n])*)'"
)
_HDR_IN_DQ_RE = re.compile(
    rf'(?i)("(?:{_SECRET_HEADER_NAMES})[ \t]*:[ \t]*)((?:\\[^\n]|[^"\\\n])*)"'
)
_HDR_IN_SQ_RE = re.compile(
    rf"(?i)('(?:{_SECRET_HEADER_NAMES})[ \t]*:[ \t]*)((?:\\[^\n]|[^'\\\n])*)'"
)
_HDR_UNQUOTED_RE = re.compile(
    rf'(?im)(?<![A-Za-z0-9_-])((?:{_SECRET_HEADER_NAMES})[ \t]*:)(?![ \t]*\[REDACTED\]["\'](?=$|[\s,;]))([ \t]*)([^\n]*)'
)
_NOCOLON_DQ_RE = re.compile(
    rf'(?i)("(?:{_NOCOLON_API_HEADER_NAMES})[ \t]+)((?:\\[^\n]|[^"\\\n])*)"'
)
_NOCOLON_SQ_RE = re.compile(
    rf"(?i)('(?:{_NOCOLON_API_HEADER_NAMES})[ \t]+)((?:\\[^\n]|[^'\\\n])*)'"
)
_NOCOLON_UNQUOTED_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])((?:{_NOCOLON_API_HEADER_NAMES})[ \t]+)"
    r"(?:((?:\[+REDACTED\]+[ \t]+)*\[+REDACTED\]+)(?=$|[\s\"';,}])(?:([ \t]+)([^\s\"';,}]+))?|([^\s\"';,}]+))"
)

_CLI_SECRET_LONG_FLAGS = (
    r"--(?:api-key|apikey|api-secret|api-token|access-token|refresh-token|id-token|"
    r"auth-token|github-token|gh-token|gitlab-token|oauth2-bearer|bearer|token|"
    r"password|passwd|passphrase|client-secret|secret|private-key|proxy-user|"
    r"authorization|auth|user|ovh-application|ovh-app-key|ovh-consumer|ovh-cons-key|ovh-signature|"
    r"application-key|consumer-key)"
)
_CLI_LONG_FLAG_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])({_CLI_SECRET_LONG_FLAGS})(=(?:[ \t]*//?[ \t]*)?|[ \t]+(?://?[ \t]*)?)"
    r"((?:\[+REDACTED\]+(?:[ \t]+(?://?[ \t]*)?|//?[ \t]*|(?=\[)))+)?"
    r"(?!https?://)"
    r'("(?:\\[^\n]|[^"\\\n])*"|\'(?:\\[^\n]|[^\'\\\n])*\'|[^\s"\'<>]+)'
)
_CLI_U_ATTACHED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU])(?!(?i:https?://))([^\s\"'<>]*:[^\s\"'<>]*)"
)
_CLI_U_COLON_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU])([ \t]+)(?:(?:\[+REDACTED\]+[ \t]+)+)?"
    r"(?!(?i:https?://))"
    r'("(?:\\[^\n]|[^"\\\n])*:[^"\\\n]*"|\'(?:\\[^\n]|[^\'\\\n])*:[^\'\\\n]*\''
    r"|[^\s\"'<>:]*[ \t]*:[ \t]*(?!(?i:https?://))[^\s\"'<>]+"
    r"|[^\s\"'<>]*:[^\s\"'<>]*)"
)
_CURL_CMD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])curl(?=[ \t])")
_CURL_SINGLE_U_VAL_RE = re.compile(
    r'(?!-|(?i:https?://))("(?:\\[^\n]|[^"\\\n])*"|\'(?:\\[^\n]|[^\'\\\n])*\'|\[+REDACTED\]+|[^\s"\'<>]+)'
)
_CURL_REDACTED_TOK_RE = re.compile(r"^\[+REDACTED\]+$")

_DIGEST_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(Digest)([ \t]+)(?:\[+REDACTED\]+(?:[ \t]*,[ \t]+|[ \t]+))*"
    r"(?:[A-Za-z0-9_-]+=(?:\"(?:\\[^\n]|[^\"\\\n])*\"|[^\s,\"';\n\]\)}]+)(?:[ \t]*,[ \t]*|(?=$|[\s\"';\n\]\)}])))+"
)
_AWS4_HEAD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(AWS4-HMAC-SHA256)((?:[ \t]|%09)+)"
)
_AWS4_KV_RE = re.compile(r"(?i)(?:Credential|SignedHeaders|Signature)=")
_AWS4_VAL_RE = re.compile(r"[^\s,\"';\n\]\)}]+")
_AWS4_PLAIN_TOK_RE = re.compile(r"[^\s,\"';\n\]\)}]+")
_AUTH_SCHEME_HEAD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer|basic|token)([ \t]+)"
)
_AUTH_SCHEME_RAW_TOK_RE = re.compile(r"[^\s\"'<>;,\]}\[()]+")
_AUTH_SCHEME_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(bearer|basic|token)([ \t]+)(?!\[REDACTED\](?=$|[\s\"'<>;,\]}]))([^\s\"'<>;,\]}]+)"
)
_AUTH_SCHEME_KEYWORDS = frozenset({"bearer", "basic", "token"})
_ENC_HDR_START_RE = re.compile(rf"(?i)({_SECRET_HEADER_NAMES})(%253[Aa]|%3[Aa])")
_ENC_HDR_TOK_END_RE = re.compile(r"[ \t\r\n\"'<>&#%]")
_ENC_AUTH_TOK_END_RE = re.compile(r"[\s\"'<>;,\]})&#%]")
_PARAM_RAW_TOK_END_RE = re.compile(r"[\s\"'<>&#;%]")
_AUTH_SCHEME_ENC1_HEAD_RE = re.compile(r"(?i)(bearer|basic|token)((?:%20)+)")
_AUTH_SCHEME_ENC2_HEAD_RE = re.compile(r"(?i)(bearer|basic|token)((?:%2520)+)")
_AUTH_PROSE_STOPWORDS = frozenset({
    "is", "was", "were", "are", "be", "been", "being", "do", "does", "did",
    "has", "have", "had", "will", "would", "could", "can", "may", "might",
    "must", "should", "cannot", "not", "no", "none", "null", "empty",
    "expired", "invalid", "valid", "missing", "present", "absent", "unset",
    "required", "failed", "denied", "revoked", "rejected", "refused",
    "blocked", "throttled", "exhausted", "depleted", "exceeded", "remaining",
    "available", "consumed", "refill", "refilled", "usage", "used", "spent",
    "left", "cleared", "stale", "fresh", "already", "still", "just", "now",
    "again", "bucket", "quota", "budget", "pool", "allowance", "supply",
    "balance", "limit", "limits", "count", "counter", "window", "reserve",
    "capacity", "ttl", "expiry", "expiration", "timeout", "mismatch",
    "validation", "verification", "rotation", "rotated", "refresh",
    "refreshed", "auth", "authentication", "authorization", "header",
    "scheme", "credential", "credentials", "error", "found", "provided",
    "format", "type", "with", "within", "without", "for", "from", "and",
    "or", "the", "a", "an", "to", "in", "on", "of", "by", "at", "as", "if",
    "it", "its", "this", "that", "these", "those", "when", "while", "before",
    "after", "until", "since", "above", "below", "over", "under",
    "arrived", "received", "returned", "succeeded", "passed", "completed",
    "finished", "started", "stopped", "accepted", "confirmed", "sent",
    "items", "ok", "done", "retry", "next", "end", "subcommand",
})
_NON_SECRET_ALNUM_TOKENS = frozenset({
    "sha1", "sha256", "sha384", "sha512", "md5", "base64", "utf8", "utf16",
    "ipv4", "ipv6", "http2", "http3", "tls12", "tls13", "oauth2", "python3",
    "node22", "ubuntu24", "ed25519", "x25519", "ed448", "x448", "rsa2048",
    "rsa4096", "ecdsa256", "pkcs8", "x509",
})
_SECRET_LOWER_STEMS = ("secret", "passwd", "passw", "apikey", "privkey", "tok")
_B64_TOK_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_JWT_SEG_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SLASH_BENIGN_DIR_PREFIXES = frozenset({
    "users", "docs", "members", "people", "authors", "profiles", "accounts",
    "from", "to", "org", "dir",
})
_SLASH_BENIGN_USER_PWS = frozenset({"git", "alice", "alice_smith"})

_URI_SCHEME_RE = re.compile(r"(?i)[a-z][a-z0-9+.-]{0,31}(://|%3a%2f%2f|%253a%252f%252f)")
_URI_SCAN_PLAIN_RE = re.compile(r"[@:/ \t\r\n\"'<>?#&;]")
_URI_SCAN_RED_RE = re.compile(r"[@:/ \t\r\n\"'<>?#&;\[]")
_URI_SCAN_PCT_RE = re.compile(r"[@:/ \t\r\n\"'<>?#&;%]")
_URI_SCAN_PCT_RED_RE = re.compile(r"[@:/ \t\r\n\"'<>?#&;%\[]")
_TOK_END_PCT_RE = re.compile(r"[\s\"'<>?#&;/@%]")
_URI_PK_BITS = {"at": 1, "colon": 2, "slash": 4, "other": 8}
_BARE_HOST_RE = re.compile(
    r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|\d{1,3})$"
)
_PLAIN_BARE_USERINFO_RE = re.compile(
    r"(?<![^\s\"'<>()\[\]{};,?#&=])([^\s\"'<>()\[\]{};,?#&=/]*(?::/+)?)@"
)
_AT_MARKER_RE = re.compile(r"@|%40|%2540", re.IGNORECASE)
_SPACE_REDACTED_PREFIX_RE = re.compile(
    r"(?i)(?:(?:[ \t]|%20|%2520)*(?:\[+|(?:%5b|%255b)+)REDACTED(?:\]+|(?:%5d|%255d)+)(?:[ \t]|%20|%2520)+)+"
)
_ENC_URL_INTERESTING_RE = re.compile(r"(?i)%(?:2[56fF]|3[abdfABDF]|40|5[bdBD]|6[1-9a-fA-F]|7[0-9a-fA-F])")
_BARE_STOP_BEFORE_AT = frozenset(
    " \t\r\n\"'<>()[]{};,?#&="
)

_NESTED_URL_KEYS = (
    r"redirect_uri|redirect_url|callback_url|return_url|return_to|"
    r"redirect|destination|continue|callback|location|target|return|"
    r"href|next|goto|dest|uri|url|link|ref|src"
)
_NESTED_URL_PARAM_RE = re.compile(
    rf"(?i)(^|[^A-Za-z0-9_-]|%3[Ff]|%26|%3[Bb]|%253[Ff]|%2526|%253[Bb])"
    rf"({_NESTED_URL_KEYS})(=)([^\s\"'<>&#;]+)"
)

_SECRET_PARAM_NAMES = (
    r"secret_access_key|client_secret|client-secret|webhook_secret|webhook-secret|"
    r"signing_secret|signing-secret|app_secret|app-secret|secret_key|secret-key|"
    r"access_token|access-token|refresh_token|refresh-token|session_token|session-token|"
    r"auth_token|auth-token|id_token|id-token|api_token|api-token|x-amz-security-token|"
    r"x-amz-signature|x-amz-credential|x-goog-signature|x-goog-credential|"
    r"x-goog-api-key|x_goog_api_key|goog_api_key|x-api-key|x_api_key|api_key|api-key|"
    r"apikey|access_key|access-key|auth_key|auth-key|private_key|private-key|ssh_key|"
    r"signing_key|master_key|encryption_key|subscription_key|license_key|app_key|app-key|"
    r"application_key|application-key|applicationkey|consumer_key|consumer-key|consumerkey|"
    r"application_secret|application-secret|applicationsecret|"
    r"x-ovh-application|x-ovh-app-key|x-ovh-consumer|x-ovh-cons-key|x-ovh-signature|x-ovh-token|"
    r"ovh_application_key|ovh-application-key|ovhapplicationkey|"
    r"ovh_app_key|ovh-app-key|ovhappkey|"
    r"ovh_consumer_key|ovh-consumer-key|ovhconsumerkey|"
    r"ovh_cons_key|ovh-cons-key|ovhconskey|"
    r"ovh_application_secret|ovh-application-secret|ovhapplicationsecret|"
    r"ovh_application|ovh-application|ovh_consumer|ovh-consumer|ovh_signature|ovh-signature|"
    r"client_key|session_id|sessionid|authorization|credential|credentials|passphrase|"
    r"password|passwd|bearer|secret|token|auth|pwd|signature|sig"
)
_ENV_SECRET_SUFFIXES = (
    r"secret_access_key|client_secret|client-secret|webhook_secret|webhook-secret|"
    r"signing_secret|signing-secret|app_secret|app-secret|secret_key|secret-key|"
    r"access_token|access-token|refresh_token|refresh-token|session_token|session-token|"
    r"auth_token|auth-token|id_token|id-token|api_token|api-token|api_key|api-key|apikey|"
    r"access_key|access-key|auth_key|auth-key|private_key|private-key|app_key|app-key|"
    r"application_key|application-key|applicationkey|consumer_key|consumer-key|consumerkey|"
    r"ovh_app_key|ovh-app-key|ovhappkey|ovh_cons_key|ovh-cons-key|ovhconskey|"
    r"application_secret|application-secret|applicationsecret|"
    r"ovh_application|ovh-application|ovh_consumer|ovh-consumer|ovh_signature|ovh-signature|"
    r"authorization|credential|credentials|passphrase|password|passwd|"
    r"secret|token|pwd"
)
_EXT_PARAM_NAMES = (
    rf"(?:{_SECRET_PARAM_NAMES})|[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}[_-](?:{_ENV_SECRET_SUFFIXES})"
)
_IS_SECRET_KEY_RE = re.compile(
    rf"(?i)^(?:{_SECRET_HEADER_NAMES}|{_SECRET_PARAM_NAMES}|[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}[_-](?:{_ENV_SECRET_SUFFIXES}))$"
)
_HAS_HDR_WORD_RE = re.compile(r"authorization|cookie|key|-token|secret|ovh")
_HAS_NOCOLON_WORD_RE = re.compile(r"(?:key|token|application|consumer|signature)[ \t]")
_HAS_AUTH_SCHEME_RE = re.compile(r"(?:bearer|basic|token)[ \t]")
_HAS_AUTH_SCHEME_ENC_RE = re.compile(r"(?:bearer|basic|token)%(?:20|2520)")
_HAS_PARAM_WORD_RE = re.compile(r"secret|token|key|pass|pwd|auth|cred|session|sig|bearer|ovh")
_HAS_NESTED_KEY_RE = re.compile(
    r"url|uri|redirect|callback|return|dest|continue|location|target|href|next|goto|link|ref|src"
)
_PLAIN_TOK_END_RE = re.compile(r"[\s\"'<>?#&;/@]")
_CURL_NONSEP_RE = re.compile(r"[^ \t;|&]+")
_CURL_SIMPLE_U_RE = re.compile(r"(?:^|(?<=[ \t]))(-[uU][ \t]+)(?!-|(?i:https?://))[^\s\"'<>]+")
_SECRET_PARAM_RAW_NORED_RE = re.compile(
    rf"(?i)(^|[^A-Za-z0-9_-]|%3[Ff]|%26|%3[Bb]|%253[Ff]|%2526|%253[Bb])"
    rf"({_EXT_PARAM_NAMES})(=)"
    r'(?:"(?:\\[^\n]|[^"\\\n])*"|\'(?:\\[^\n]|[^\'\\\n])*\'|[^\s"\'<>&#;]*)'
)
_SECRET_PARAM_RAW_HEAD_RE = re.compile(
    rf"(?i)(^|[^A-Za-z0-9_-]|%3[Ff]|%26|%3[Bb]|%253[Ff]|%2526|%253[Bb])"
    rf"({_EXT_PARAM_NAMES})(=)"
)
_SECRET_PARAM_ENC1_HEAD_RE = re.compile(
    rf"(?i)(^|[^A-Za-z0-9_-]|%3[Ff]|%26|%3[Bb]|%253[Ff]|%2526|%253[Bb])"
    rf"({_EXT_PARAM_NAMES})(%3[Dd])"
)
_SECRET_PARAM_ENC2_HEAD_RE = re.compile(
    rf"(?i)(^|[^A-Za-z0-9_-]|%3[Ff]|%26|%3[Bb]|%253[Ff]|%2526|%253[Bb])"
    rf"({_EXT_PARAM_NAMES})(%253[Dd])"
)
_JSON_SECRET_DQ_RE = re.compile(
    rf'(?i)("(?:{_EXT_PARAM_NAMES})"[ \t]*:[ \t]*")((?:\\[^\n]|[^"\\\n])*)"'
)
_JSON_SECRET_SQ_RE = re.compile(
    rf"(?i)('(?:{_EXT_PARAM_NAMES})'[ \t]*:[ \t]*')((?:\\[^\n]|[^'\\\n])*)'"
)
_JSON_ESC_SECRET_START_RE = re.compile(
    r'(?<!\\)(?P<bs>\\+)(?P<q>["\'])(?P<key>[A-Za-z0-9_-]{1,80})(?P=bs)(?P=q)[ \t]*:[ \t]*(?P=bs)(?P=q)'
)
_YAML_SECRET_HEAD_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])((?:(?:{_ENV_SECRET_SUFFIXES})|[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}[_-](?:{_ENV_SECRET_SUFFIXES}))[ \t]*:[ \t]*)"
)
_YAML_SECRET_NORED_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])((?:(?:{_ENV_SECRET_SUFFIXES})|[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}[_-](?:{_ENV_SECRET_SUFFIXES}))[ \t]*:[ \t]*)"
    r'(?:"((?:\\[^\n]|[^"\\\n])+)"|\'((?:\\[^\n]|[^\'\\\n])+)\'|((?:/+[ \t]*)?[^\s"\',;}\]]+))'
)
_YAML_AUTH_SCHEME_HEAD_RE = re.compile(r"(?i)(?:bearer|basic|token|digest|aws4-hmac-sha256):?[ \t]+")

_SMUGGLED_SLASH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(//=?)([ \t]*)"
    r"(?:(?:\[+|(?:%5[Bb]|%255[Bb])+)REDACTED(?:\]+|(?:%5[Dd]|%255[Dd])+)(?:[ \t]|%20|%2520)*(?:/+(?:[ \t]|%20|%2520)*)?)+"
    r"([^\s\"'<>;,\]}/?#%@]+)"
)

_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"(?i:age-secret-key-1[a-z0-9]{16,})|"
    r"gh[pousr]_[A-Za-z0-9_]{8,}|"
    r"github_pat_[A-Za-z0-9_]{8,}|"
    r"sk-(?:proj-|ant-|svcacct-|admin-)?[A-Za-z0-9_-]{8,}|"
    r"(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}|"
    r"xox[baprs]-[A-Za-z0-9-]{8,}|"
    r"xapp-[A-Za-z0-9-]{8,}|"
    r"AIza[A-Za-z0-9_-]{12,}|"
    r"(?:AKIA|ASIA|AROA|AIDA|AGPA|ANPA|ANVA|AIPA)[0-9A-Z]{16}|"
    r"glpat-[A-Za-z0-9_-]{8,}|"
    r"npm_[A-Za-z0-9]{8,}|"
    r"pypi-[A-Za-z0-9_-]{12,}|"
    r"hf_[A-Za-z0-9]{8,}(?![A-Za-z0-9_])|"
    r"sbp_[A-Za-z0-9]{12,}|"
    r"dop_v1_[a-f0-9]{16,}|"
    r"ya29\.[A-Za-z0-9_-]{12,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}"
    r")"
)
_DER_B64_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:"
    r"(?:MII|MIG|MIH)[A-Za-z0-9+/_-]{57,}"
    r"|(?:MC4CAQ|MEcCAQ|MEYCAQ|MHcCAQ|MHQCAQ|MHgCAQ)[A-Za-z0-9+/_-]{54,}"
    r")={0,2}"
)
_PLAIN_AUTH_STOP_CHARS = frozenset(" \t\r\n\"'<>?#&;")

GhRawRunner = Callable[[list[str]], tuple[int, str, str]]


class GhCacheError(RuntimeError):
    """Base error for `ade_gh_cache` operations."""


class RestReserveLowError(GhCacheError):
    """Raised when local REST-core reserve is below threshold and a network call would spend quota."""

    def __init__(self, decision: ReserveDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


class RestGetError(GhCacheError):
    """Raised when a `gh api` REST GET fails with a non-304/non-200 error."""

    def __init__(self, returncode: int, status: int | None, detail: str) -> None:
        self.returncode = returncode
        self.status = status
        self.detail = sanitize_diagnostic(detail)
        super().__init__(self.detail)


@dataclass(frozen=True)
class ReserveDecision:
    ok: bool
    remaining: int | None = None
    limit: int | None = None
    reset_epoch: int | None = None
    reason: str = ""


@dataclass(frozen=True)
class RestGetResult:
    status: int
    body: str
    from_cache: bool = False
    not_modified: bool = False
    etag: str = ""


def _has_ctrl_or_nul(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _is_finite_real(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(val)


def _check_owner(st: os.stat_result) -> bool:
    return not hasattr(os, "getuid") or st.st_uid == os.getuid()


def _validate_timeout(timeout: float) -> float:
    if not _is_finite_real(timeout) or timeout <= 0 or timeout > MAX_TIMEOUT_S:
        raise GhCacheError(f"invalid timeout: {timeout!r} (must be finite in (0, {MAX_TIMEOUT_S:g}])")
    return float(timeout)


def _validate_gh_bin(gh_bin: str) -> str:
    if (
        not isinstance(gh_bin, str)
        or not gh_bin
        or len(gh_bin) > MAX_PATH_LEN
        or _has_ctrl_or_nul(gh_bin)
        or gh_bin != gh_bin.strip()
        or gh_bin.startswith("-")
    ):
        raise GhCacheError("invalid gh binary path")
    return gh_bin


def _validate_env(env: Mapping[str, str] | None) -> dict[str, str] | None:
    if env is None:
        return None
    if not isinstance(env, Mapping):
        raise GhCacheError("env must be a mapping")
    out: dict[str, str] = {}
    for k, v in env.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise GhCacheError("env keys and values must be strings")
        if not k or "=" in k or _has_ctrl_or_nul(k) or "\x00" in v:
            raise GhCacheError("invalid env entry")
        out[k] = v
    return out


def _validate_path_str(raw: str, label: str) -> Path:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_PATH_LEN or _has_ctrl_or_nul(raw):
        raise GhCacheError(f"invalid {label}")
    return Path(raw).expanduser()


def _strip_ansi_and_controls(text: str) -> str:
    s = text.replace("\r\n", "\n").replace("\r", "\n")
    if any(ch in s for ch in _C1_STR_START_CHARS):
        s = _ANSI_STR_RE.sub("", s)
    if "\x1b" in s or "\x9b" in s:
        s = _ANSI_CSI_RE.sub("", s)
        s = _ANSI_ESC_RE.sub("", s)
    return _CTRL_FORMAT_RE.sub("", s)


def _read_der_tlv(data: bytes, offset: int, limit: int) -> tuple[int, int, int] | None:
    if offset < 0 or offset + 2 > limit:
        return None
    tag = data[offset]
    first_len = data[offset + 1]
    if first_len < 0x80:
        length = first_len
        content_start = offset + 2
    elif first_len == 0x80 or first_len == 0xFF:
        return None
    else:
        num_bytes = first_len & 0x7F
        if num_bytes > 4 or offset + 2 + num_bytes > limit:
            return None
        if data[offset + 2] == 0x00:
            return None
        length = int.from_bytes(data[offset + 2:offset + 2 + num_bytes], "big")
        if length < 0x80:
            return None
        content_start = offset + 2 + num_bytes
    if content_start + length > limit:
        return None
    return tag, content_start, length


def _is_valid_der_pos_int(
    data: bytes,
    start: int,
    length: int,
    min_len: int,
    max_len: int,
    *,
    require_odd: bool = False,
) -> bool:
    if length < 1:
        return False
    b0 = data[start]
    if b0 & 0x80:
        return False
    if b0 == 0x00:
        if length == 1 or not (data[start + 1] & 0x80):
            return False
        mag_len = length - 1
    else:
        mag_len = length
    if mag_len < min_len or mag_len > max_len:
        return False
    if require_odd and not (data[start + length - 1] & 1):
        return False
    return True


def _is_valid_pkcs1_rsa_der(data: bytes, start: int, end: int) -> bool:
    seq = _read_der_tlv(data, start, end)
    if seq is None or seq[0] != 0x30 or seq[1] + seq[2] != end:
        return False
    mod = _read_der_tlv(data, seq[1], end)
    if mod is None or mod[0] != 0x02 or not _is_valid_der_pos_int(data, mod[1], mod[2], 64, 1024, require_odd=True):
        return False
    exp = _read_der_tlv(data, mod[1] + mod[2], end)
    if exp is None or exp[0] != 0x02 or not _is_valid_der_pos_int(data, exp[1], exp[2], 1, 8, require_odd=True):
        return False
    if exp[1] + exp[2] != end:
        return False
    return int.from_bytes(data[exp[1]:exp[1] + exp[2]], "big") >= 3


def _is_valid_dsa_params_der(data: bytes, start: int, end: int) -> bool:
    p = _read_der_tlv(data, start, end)
    if p is None or p[0] != 0x02 or not _is_valid_der_pos_int(data, p[1], p[2], 64, 512, require_odd=True):
        return False
    q = _read_der_tlv(data, p[1] + p[2], end)
    if q is None or q[0] != 0x02 or not _is_valid_der_pos_int(data, q[1], q[2], 20, 32, require_odd=True):
        return False
    g = _read_der_tlv(data, q[1] + q[2], end)
    if g is None or g[0] != 0x02 or not _is_valid_der_pos_int(data, g[1], g[2], 1, 512):
        return False
    return g[1] + g[2] == end


def _is_valid_spki_der(
    b64_compact: str,
    *,
    allow_pkcs1_rsa: bool = False,
    pkcs1_only: bool = False,
) -> bool:
    if not b64_compact or len(b64_compact) < 40 or len(b64_compact) > 16384 or len(b64_compact) % 4 != 0:
        return False
    try:
        der = base64.b64decode(b64_compact, validate=True)
    except (binascii.Error, ValueError):
        return False
    if base64.b64encode(der).decode("ascii") != b64_compact:
        return False
    n = len(der)
    if n < 30:
        return False
    outer = _read_der_tlv(der, 0, n)
    if outer is None or outer[0] != 0x30:
        return False
    total_end = outer[1] + outer[2]
    if total_end != n:
        return False
    if pkcs1_only:
        return _is_valid_pkcs1_rsa_der(der, 0, n)
    alg = _read_der_tlv(der, outer[1], total_end)
    if alg is not None and alg[0] == 0x30:
        alg_end = alg[1] + alg[2]
        oid = _read_der_tlv(der, alg[1], alg_end)
        bits = _read_der_tlv(der, alg_end, total_end)
        if (
            oid is not None
            and oid[0] == 0x06
            and bits is not None
            and bits[0] == 0x03
            and bits[2] >= 2
            and der[bits[1]] == 0x00
            and bits[1] + bits[2] == total_end
        ):
            oid_val = der[oid[1]:oid[1] + oid[2]]
            param_off = oid[1] + oid[2]
            key_start = bits[1] + 1
            key_end = bits[1] + bits[2]
            key_len = key_end - key_start
            if oid_val == _OID_RSA:
                return der[param_off:alg_end] == b"\x05\x00" and _is_valid_pkcs1_rsa_der(der, key_start, key_end)
            if oid_val in _ED_X_KEY_LENS:
                return param_off == alg_end and key_len == _ED_X_KEY_LENS[oid_val]
            if oid_val == _OID_EC:
                param = _read_der_tlv(der, param_off, alg_end)
                if param is not None and param[0] == 0x06 and param[1] + param[2] == alg_end:
                    coord = _EC_CURVE_COORD_BYTES.get(der[param[1]:param[1] + param[2]])
                    if coord is not None:
                        if der[key_start] == 0x04 and key_len == 1 + 2 * coord:
                            return True
                        if der[key_start] in (0x02, 0x03) and key_len == 1 + coord:
                            return True
                return False
            if oid_val == _OID_DSA:
                param = _read_der_tlv(der, param_off, alg_end)
                if param is not None and param[0] == 0x30 and param[1] + param[2] == alg_end:
                    if _is_valid_dsa_params_der(der, param[1], alg_end):
                        y = _read_der_tlv(der, key_start, key_end)
                        return (
                            y is not None
                            and y[0] == 0x02
                            and y[1] + y[2] == key_end
                            and _is_valid_der_pos_int(der, y[1], y[2], 1, 512)
                        )
                return False
    if allow_pkcs1_rsa:
        return _is_valid_pkcs1_rsa_der(der, 0, n)
    return False


def _der_b64_repl(m: re.Match[str]) -> str:
    tok = m.group(0)
    if _is_valid_spki_der(tok, allow_pkcs1_rsa=True):
        return tok
    return "[REDACTED]"


def _der_b64_sub_preserving_public_pem(text: str) -> str:
    if "PUBLIC KEY" not in text:
        return _DER_B64_KEY_RE.sub(_der_b64_repl, text)
    out: list[str] = []
    pos = 0
    while True:
        beg_m = _PEM_BEGIN_RE.search(text, pos)
        if beg_m is None:
            break
        label = beg_m.group(1).strip()
        if label not in _PEM_PUBLIC_LABELS:
            pos_next = beg_m.end()
            out.append(_DER_B64_KEY_RE.sub(_der_b64_repl, text[pos:pos_next]))
            pos = pos_next
            continue
        end_m = _PEM_END_RE.search(text, beg_m.end())
        if end_m is None:
            break
        end_label = end_m.group(1).strip()
        compact = "".join(text[beg_m.end():end_m.start()].split())
        if end_label == label and _is_valid_spki_der(
            compact,
            allow_pkcs1_rsa=False,
            pkcs1_only=(label == "RSA PUBLIC KEY"),
        ):
            out.append(_DER_B64_KEY_RE.sub(_der_b64_repl, text[pos:beg_m.start()]))
            out.append(text[beg_m.start():end_m.end()])
            pos = end_m.end()
            continue
        out.append(_DER_B64_KEY_RE.sub(_der_b64_repl, text[pos:beg_m.end()]))
        pos = beg_m.end()
    if not out:
        return _DER_B64_KEY_RE.sub(_der_b64_repl, text)
    out.append(_DER_B64_KEY_RE.sub(_der_b64_repl, text[pos:]))
    return "".join(out)


def _redact_pem_and_ppk(text: str) -> str:
    if "BEGIN" not in text:
        low_text = text.lower()
        if "putty-user-key-file-" not in low_text and "lines:" not in low_text and "private-" not in low_text and "argon2-salt:" not in low_text:
            return text
    lines = text.split("\n")
    out: list[str] = []
    in_pem = False
    ppk_state: str | None = None
    ppk_skip = 0

    idx = 0
    num_lines = len(lines)
    while idx < num_lines:
        line = lines[idx]
        idx += 1
        if (
            not in_pem
            and ppk_state is None
            and ("\\r" in line or "\\n" in line)
            and _PPK_ESC_MARKER_RE.search(line)
        ):
            parts = _PPK_ESC_SPLIT_RE.split(line)
            sub_lines = parts[0::2]
            seps = parts[1::2]
            red_sub = _redact_pem_and_ppk("\n".join(sub_lines)).split("\n")
            if len(red_sub) == len(sub_lines):
                rebuilt: list[str] = []
                for sub_idx, seg in enumerate(red_sub):
                    rebuilt.append(seg)
                    if sub_idx < len(seps):
                        rebuilt.append(seps[sub_idx])
                out.append("".join(rebuilt))
            else:
                out.append("\n".join(red_sub))
            continue

        if in_pem:
            end_m = _PEM_END_RE.search(line)
            if end_m:
                in_pem = False
                tail = line[end_m.end():].strip()
                if tail:
                    out.append(tail)
                continue
            if _PEM_HEADER_LINE_RE.match(line) or not line.strip() or _PEM_BODY_LINE_RE.match(line.strip()):
                continue
            in_pem = False

        if ppk_state in ("public_body", "private_body"):
            if line and (line[0] in "Pp-" or "BEGIN" in line):
                if _PPK_END_RE.match(line):
                    ppk_state = None
                    ppk_skip = 0
                    continue
                if _PPK_LINES_RE.match(line) or _PPK_START_RE.search(line) or _PEM_BEGIN_RE.search(line):
                    ppk_state = None
                    ppk_skip = 0
                else:
                    ppk_skip -= 1
                    if ppk_skip <= 0:
                        ppk_state = "header"
                    continue
            else:
                ppk_skip -= 1
                if ppk_skip <= 0:
                    ppk_state = "header"
                continue

        if ppk_state == "header":
            if _PPK_END_RE.match(line):
                ppk_state = None
                continue
            lm = _PPK_LINES_RE.match(line)
            if lm:
                ppk_skip = min(int(lm.group(1)), MAX_PPK_SKIP_LINES)
                ppk_state = "private_body" if line.lower().startswith("private-") else "public_body"
                if ppk_skip <= 0:
                    ppk_state = "header"
                continue
            if _PPK_HEADER_LINE_RE.match(line):
                continue
            ppk_state = None

        beg_m = _PEM_BEGIN_RE.search(line)
        if beg_m:
            line_out: list[str] = []
            cursor = 0
            cur_m: re.Match[str] | None = beg_m
            emitted_block = False
            while cur_m is not None:
                label = cur_m.group(1).strip()
                is_strict_pub = label in _PEM_PUBLIC_LABELS
                end_m = _PEM_END_RE.search(line, cur_m.end())
                if end_m is not None:
                    end_label = end_m.group(1).strip()
                    if is_strict_pub and end_label == label:
                        compact = "".join(line[cur_m.end():end_m.start()].split())
                        if _is_valid_spki_der(
                            compact,
                            allow_pkcs1_rsa=False,
                            pkcs1_only=(label == "RSA PUBLIC KEY"),
                        ):
                            line_out.append(line[cursor:end_m.end()])
                            cursor = end_m.end()
                            cur_m = _PEM_BEGIN_RE.search(line, cursor)
                            continue
                    line_out.append(line[cursor:cur_m.start()])
                    line_out.append("[REDACTED]")
                    cursor = end_m.end()
                    cur_m = _PEM_BEGIN_RE.search(line, cursor)
                    continue
                if is_strict_pub:
                    after_beg = line[cur_m.end():]
                    body_parts: list[str] = []
                    valid_body = "BEGIN" not in after_beg
                    if valid_body:
                        after_beg_compact = "".join(after_beg.split())
                        if after_beg_compact:
                            if _PEM_BODY_LINE_RE.fullmatch(after_beg_compact):
                                body_parts.append(after_beg_compact)
                            else:
                                valid_body = False
                    scan_idx = idx
                    found_end_m: re.Match[str] | None = None
                    found_end_idx = -1
                    hit_begin = False
                    while scan_idx < num_lines:
                        sline = lines[scan_idx]
                        em = _PEM_END_RE.search(sline)
                        if em is not None:
                            found_end_m = em
                            found_end_idx = scan_idx
                            if valid_body:
                                before_end_compact = "".join(sline[:em.start()].split())
                                if before_end_compact:
                                    if _PEM_BODY_LINE_RE.fullmatch(before_end_compact):
                                        body_parts.append(before_end_compact)
                                    else:
                                        valid_body = False
                            break
                        if _PEM_BEGIN_RE.search(sline):
                            valid_body = False
                            hit_begin = True
                            break
                        if not valid_body:
                            scan_idx += 1
                            continue
                        s_strip = sline.strip()
                        if not s_strip:
                            scan_idx += 1
                            continue
                        if _PEM_HEADER_LINE_RE.match(sline):
                            valid_body = False
                            scan_idx += 1
                            continue
                        if _PEM_BODY_LINE_RE.fullmatch(s_strip):
                            body_parts.append(s_strip)
                            scan_idx += 1
                            continue
                        valid_body = False
                        scan_idx += 1
                    if (
                        valid_body
                        and found_end_m is not None
                        and found_end_m.group(1).strip() == label
                        and _is_valid_spki_der(
                            "".join(body_parts),
                            allow_pkcs1_rsa=False,
                            pkcs1_only=(label == "RSA PUBLIC KEY"),
                        )
                    ):
                        line_out.append(line[cursor:])
                        out.append("".join(line_out))
                        out.extend(lines[idx:found_end_idx])
                        end_line = lines[found_end_idx]
                        tail = end_line[found_end_m.end():]
                        if tail.strip():
                            out.append(end_line[:found_end_m.end()])
                            lines[found_end_idx] = tail.lstrip()
                            idx = found_end_idx
                        else:
                            out.append(end_line)
                            idx = found_end_idx + 1
                        emitted_block = True
                        break
                    line_out.append(line[cursor:cur_m.start()])
                    line_out.append("[REDACTED]")
                    out.append("".join(line_out))
                    if found_end_m is not None:
                        tail = lines[found_end_idx][found_end_m.end():].strip()
                        if tail:
                            lines[found_end_idx] = tail
                            idx = found_end_idx
                        else:
                            idx = found_end_idx + 1
                    else:
                        idx = scan_idx
                        if not hit_begin:
                            in_pem = True
                    emitted_block = True
                    break
                line_out.append(line[cursor:cur_m.start()])
                line_out.append("[REDACTED]")
                in_pem = True
                cursor = len(line)
                break
            if not emitted_block:
                if cursor < len(line):
                    line_out.append(line[cursor:])
                out.append("".join(line_out))
            continue

        ppk_m = _PPK_START_RE.search(line)
        if ppk_m:
            out.append(f"{line[:ppk_m.start()]}[REDACTED]")
            ppk_state = "header"
            ppk_skip = 0
            continue

        lm = _PPK_LINES_RE.search(line)
        if lm:
            out.append(f"{line[:lm.start()]}[REDACTED]")
            ppk_skip = min(int(lm.group(1)), MAX_PPK_SKIP_LINES)
            if ppk_skip > 0:
                ppk_state = "private_body" if lm.group(0).lower().startswith("private-") else "public_body"
            continue

        if _PPK_END_RE.match(line):
            popped = False
            while out and _PPK_HDRLESS_BODY_LINE_RE.match(out[-1]):
                out.pop()
                popped = True
            if not popped and out:
                tm = _PPK_HDRLESS_TAIL_TOK_RE.match(out[-1])
                if tm:
                    out[-1] = f"{tm.group(1)}[REDACTED]"
            if popped and (not out or out[-1] != "[REDACTED]"):
                out.append("[REDACTED]")
            out.append(_PPK_STANDALONE_KV_RE.sub(r"\1[REDACTED]", line))
            continue

        if _PPK_STANDALONE_KV_RE.search(line):
            line = _PPK_STANDALONE_KV_RE.sub(r"\1[REDACTED]", line)
        out.append(line)

    return "\n".join(out)


def _match_encoded_slash(text: str, pos: int, enc_level: int) -> int:
    low = text[pos:pos + 5].lower()
    if enc_level == 0:
        if pos < len(text) and text[pos] == "/":
            return 1
        if low.startswith("%2f"):
            return 3
        if low == "%252f":
            return 5
        return 0
    if enc_level == 1:
        if low.startswith("%2f"):
            return 3
        if pos < len(text) and text[pos] == "/":
            return 1
        return 0
    if low == "%252f":
        return 5
    return 0


def _match_encoded_colon(text: str, pos: int, enc_level: int) -> int:
    low = text[pos:pos + 5].lower()
    if pos < len(text) and text[pos] == ":" and enc_level == 0:
        return 1
    if enc_level <= 1 and low.startswith("%3a"):
        return 3
    if low == "%253a":
        return 5
    return 0


def _match_encoded_at(text: str, pos: int, enc_level: int) -> int:
    if pos < len(text) and text[pos] == "@" and enc_level == 0:
        return 1
    low = text[pos:pos + 5].lower()
    if enc_level <= 1 and low.startswith("%40"):
        return 3
    if low == "%2540":
        return 5
    return 0


def _match_auth_stop(text: str, pos: int, enc_level: int) -> bool:
    ch = text[pos]
    if ch in " \t\r\n\"'<>?#&;":
        return True
    if ch == "/":
        return True
    if ch == "%":
        low = text[pos:pos + 5].lower()
        if enc_level == 0 and low.startswith(("%3f", "%23", "%26", "%3b", "%20")):
            return True
        if enc_level == 1 and low.startswith(("%2f", "%3f", "%23", "%26", "%3b", "%20", "%22", "%27")):
            return True
        if enc_level == 2 and low in ("%252f", "%253f", "%2523", "%2526", "%253b", "%2520", "%2522", "%2527"):
            return True
        if enc_level == 0 and low in ("%253f", "%2523", "%2526"):
            return True
    return False


def _try_redacted_prefix_len(low: str, pos: int, n: int) -> tuple[int, int]:
    """Return `(matched_len, failed_scan_end)` for a raw or 1x/2x pct-encoded `[REDACTED]` marker at `pos`."""
    j = pos
    ch = low[j]
    if ch == "[":
        while j < n and low[j] == "[":
            j += 1
        if not low.startswith("redacted", j):
            return 0, j
        k = j + 8
        end = k
        while end < n and low[end] == "]":
            end += 1
        return (end - pos, 0) if end > k else (0, end)
    if ch == "%":
        if low.startswith("%5b", j):
            while j < n and low.startswith("%5b", j):
                j += 3
            if not low.startswith("redacted", j):
                return 0, j
            k = j + 8
            end = k
            while end < n and low.startswith("%5d", end):
                end += 3
            return (end - pos, 0) if end > k else (0, end)
        if low.startswith("%255b", j):
            while j < n and low.startswith("%255b", j):
                j += 5
            if not low.startswith("redacted", j):
                return 0, j
            k = j + 8
            end = k
            while end < n and low.startswith("%255d", end):
                end += 5
            return (end - pos, 0) if end > k else (0, end)
    return 0, 0


def _match_encoded_slash_before(low: str, pos: int, floor: int) -> int:
    if pos - 1 >= floor and low[pos - 1] == "/":
        return 1
    if pos - 3 >= floor and low[pos - 3:pos] == "%2f":
        return 3
    if pos - 5 >= floor and low[pos - 5:pos] == "%252f":
        return 5
    return 0


def _match_encoded_colon_before(low: str, pos: int, floor: int) -> int:
    if pos - 1 >= floor and low[pos - 1] == ":":
        return 1
    if pos - 3 >= floor and low[pos - 3:pos] == "%3a":
        return 3
    if pos - 5 >= floor and low[pos - 5:pos] == "%253a":
        return 5
    return 0


def _match_encoded_at_before(low: str, pos: int, floor: int) -> int:
    if pos - 1 >= floor and low[pos - 1] == "@":
        return 1
    if pos - 3 >= floor and low[pos - 3:pos] == "%40":
        return 3
    if pos - 5 >= floor and low[pos - 5:pos] == "%2540":
        return 5
    return 0


def _try_redacted_before(low: str, pos: int, floor: int) -> int:
    """Return start index of a raw/1x/2x `[REDACTED]` marker ending at `pos`, or -1."""
    k = pos
    if k - 1 >= floor and low[k - 1] == "]":
        while k - 1 >= floor and low[k - 1] == "]":
            k -= 1
        if k - 8 < floor or low[k - 8:k] != "redacted":
            return -1
        s = k - 8
        if s - 1 < floor or low[s - 1] != "[":
            return -1
        while s - 1 >= floor and low[s - 1] == "[":
            s -= 1
        return s
    if k - 3 >= floor and low[k - 3:k] == "%5d":
        while k - 3 >= floor and low[k - 3:k] == "%5d":
            k -= 3
        if k - 8 < floor or low[k - 8:k] != "redacted":
            return -1
        s = k - 8
        if s - 3 < floor or low[s - 3:s] != "%5b":
            return -1
        while s - 3 >= floor and low[s - 3:s] == "%5b":
            s -= 3
        return s
    if k - 5 >= floor and low[k - 5:k] == "%255d":
        while k - 5 >= floor and low[k - 5:k] == "%255d":
            k -= 5
        if k - 8 < floor or low[k - 8:k] != "redacted":
            return -1
        s = k - 8
        if s - 5 < floor or low[s - 5:s] != "%255b":
            return -1
        while s - 5 >= floor and low[s - 5:s] == "%255b":
            s -= 5
        return s
    return -1


def _consume_token_end(text: str, pos: int, n: int, enc_level: int, has_pct: bool, low_text: str) -> int:
    if not has_pct:
        m = _PLAIN_TOK_END_RE.search(text, pos, n)
        return m.start() if m else n
    scan = pos
    while scan < n:
        m = _TOK_END_PCT_RE.search(text, scan, n)
        if not m:
            return n
        scan = m.start()
        ch = text[scan]
        if ch != "%":
            return scan
        low = low_text[scan:scan + 5]
        if enc_level == 0 and (low.startswith(("%3f", "%23", "%26", "%3b", "%20", "%40")) or low in ("%253f", "%2523", "%2526", "%2540")):
            return scan
        if enc_level == 1 and low.startswith(("%2f", "%3f", "%23", "%26", "%3b", "%20", "%22", "%27", "%40")):
            return scan
        if enc_level == 2 and low in ("%252f", "%253f", "%2523", "%2526", "%253b", "%2520", "%2522", "%2527", "%2540"):
            return scan
        scan += 1
    return scan


def _redact_uri_userinfo(text: str) -> str:
    has_pct = "%" in text
    if not has_pct:
        if "://" not in text:
            return text
        if "@" not in text and ":/" not in text.replace("://", "") and ":///" not in text:
            return text
        low_text = text.lower() if ("REDACTED" in text or "d" in text or "D" in text) else text
    else:
        low_text = text.lower()
        if "://" not in text and "%3a%2f%2f" not in low_text and "%253a%252f%252f" not in low_text:
            return text
        if (
            "@" not in text
            and "%40" not in low_text
            and "%2540" not in low_text
            and "%3a%2f" not in low_text
            and "%253a%252f" not in low_text
            and ":/" not in text.replace("://", "")
            and ":///" not in text
            and "%3a%2f%2f%2f" not in low_text
            and "%253a%252f%252f%252f" not in low_text
        ):
            return text
    has_red = "redacted" in low_text
    scan_re = (
        (_URI_SCAN_PCT_RED_RE if has_red else _URI_SCAN_PCT_RE)
        if has_pct
        else (_URI_SCAN_RED_RE if has_red else _URI_SCAN_PLAIN_RE)
    )
    max_end = [-1, -1, -1, -1, -1, -1]
    dead_maps: list[bytearray | None] = [None, None, None, None, None, None]
    tok_lo = [-1, -1, -1]
    tok_hi = [-1, -1, -1]
    skip_red_until = 0
    n = len(text)
    stop_chars = _PLAIN_AUTH_STOP_CHARS
    pk_bits = _URI_PK_BITS
    out: list[str] = []
    pos = 0

    def _tok_end(tok_pos: int, lvl: int) -> int:
        if tok_pos >= n:
            return n
        if tok_lo[lvl] <= tok_pos <= tok_hi[lvl]:
            return tok_hi[lvl]
        tc = text[tok_pos]
        if tc in stop_chars or tc == "/" or tc == "@":
            return tok_pos
        if has_pct and tc == "%":
            if (lvl == 1 and low_text.startswith("%2f", tok_pos)) or (lvl == 2 and low_text.startswith("%252f", tok_pos)):
                return tok_pos
        end = _consume_token_end(text, tok_pos, n, lvl, has_pct, low_text)
        tok_lo[lvl] = tok_pos
        tok_hi[lvl] = end
        return end

    for m in _URI_SCHEME_RE.finditer(text):
        start = m.end()
        if start < pos:
            continue
        sep = m.group(1).lower()
        scheme_name = text[m.start():m.start(1)].lower()
        enc_level = 0 if sep == "://" else (1 if sep == "%3a%2f%2f" else 2)
        scan = start
        prev_kind = "start"
        saw_leading_redacted = False
        if has_red:
            sp_m = _SPACE_REDACTED_PREFIX_RE.match(text, scan)
            if sp_m:
                scan = sp_m.end()
                prev_kind = "redacted"
                saw_leading_redacted = True
        track_dead = start < max_end[enc_level] or (has_red and start < max_end[enc_level + 3])
        if track_dead:
            if dead_maps[enc_level] is None:
                dead_maps[enc_level] = bytearray(n)
            if has_red and dead_maps[enc_level + 3] is None:
                dead_maps[enc_level + 3] = bytearray(n)
        steps: list[tuple[int, int, int]] = []
        last_ev_step = 0
        last_at = -1
        last_at_len = 0
        bare_end = -1
        saw_bare_trigger = False
        while scan < n:
            pk_bit = pk_bits.get(prev_kind, 0)
            if pk_bit:
                bucket = enc_level + (3 if (saw_leading_redacted and last_at < start) else 0)
                if track_dead:
                    dmap = dead_maps[bucket]
                    if dmap is not None and (dmap[scan] & pk_bit):
                        break
                    steps.append((bucket, scan, pk_bit))
            ch = text[scan]
            if has_red and scan >= skip_red_until and (ch == "[" or (has_pct and ch == "%")):
                red_len, fail_end = _try_redacted_prefix_len(low_text, scan, n)
                if red_len:
                    if prev_kind in ("start", "redacted"):
                        saw_leading_redacted = True
                    scan += red_len
                    prev_kind = "redacted"
                    sp_scan = scan
                    while sp_scan < n:
                        sc = text[sp_scan]
                        if sc == " " or sc == "\t":
                            sp_scan += 1
                        elif has_pct and sc == "%":
                            sl = low_text[sp_scan:sp_scan + 5]
                            if sl.startswith("%20"):
                                sp_scan += 3
                            elif sl == "%2520":
                                sp_scan += 5
                            else:
                                break
                        else:
                            break
                    if sp_scan > scan and sp_scan < n:
                        nc = text[sp_scan]
                        if nc == "@" or (has_pct and nc == "%" and (low_text.startswith("%40", sp_scan) or low_text.startswith("%2540", sp_scan))):
                            scan = sp_scan
                            at_len = 1 if nc == "@" else (3 if low_text.startswith("%40", sp_scan) else 5)
                            tok_s = sp_scan + at_len
                            if tok_s < n and text[tok_s] not in stop_chars and text[tok_s] != "/":
                                tok_e = _tok_end(tok_s, enc_level)
                                if tok_e > tok_s and (tok_e >= n or text[tok_e] != "@"):
                                    saw_bare_trigger = True
                                    bare_end = tok_e
                                    last_ev_step = len(steps)
                            continue
                        if nc not in stop_chars:
                            scan = sp_scan
                    continue
                if fail_end > skip_red_until:
                    skip_red_until = fail_end

            if ch == "@":
                last_at = scan
                last_at_len = 1
                saw_bare_trigger = False
                bare_end = -1
                last_ev_step = len(steps)
                if prev_kind == "redacted" and scan > start and (
                    text[scan - 1] in " \t"
                    or (has_pct and scan - 3 >= start and low_text[scan - 3:scan] == "%20")
                    or (has_pct and scan - 5 >= start and low_text[scan - 5:scan] == "%2520")
                ):
                    tok_s = scan + 1
                    if tok_s < n and text[tok_s] not in stop_chars and text[tok_s] != "/":
                        tok_e = _tok_end(tok_s, enc_level)
                        if tok_e > tok_s and (tok_e >= n or text[tok_e] != "@"):
                            saw_bare_trigger = True
                            bare_end = tok_e
                scan += 1
                prev_kind = "at"
                continue
            if ch == ":":
                if prev_kind == "at":
                    tok_e = _tok_end(scan + 1, enc_level)
                    if tok_e > scan + 1:
                        saw_bare_trigger = True
                        bare_end = tok_e
                        last_ev_step = len(steps)
                scan += 1
                prev_kind = "colon"
                continue
            if ch == "/":
                if prev_kind in ("start", "colon", "at", "redacted", "slash"):
                    if prev_kind == "at" or prev_kind == "colon" or (prev_kind == "start" and scheme_name != "file"):
                        tok_s = scan + 1
                        while tok_s < n and text[tok_s] in " \t/":
                            tok_s += 1
                        tok_e = _tok_end(tok_s, enc_level)
                        if tok_e > tok_s:
                            saw_bare_trigger = True
                            bare_end = tok_e
                            last_ev_step = len(steps)
                    scan += 1
                    prev_kind = "slash"
                    continue
                if saw_leading_redacted and last_at < start:
                    scan += 1
                    prev_kind = "slash"
                    continue
                break
            if ch == " " or ch == "\t":
                if prev_kind in ("start", "colon", "at", "redacted", "slash"):
                    sp_scan = scan
                    while sp_scan < n and text[sp_scan] in " \t":
                        sp_scan += 1
                    if sp_scan < n and text[sp_scan] not in "\r\n\"'<>?#&;":
                        if prev_kind == "at" and text[sp_scan] != "@":
                            tok_e = _tok_end(sp_scan, enc_level)
                            if tok_e > sp_scan:
                                saw_bare_trigger = True
                                bare_end = tok_e
                                last_ev_step = len(steps)
                        scan = sp_scan
                        continue
                    break
                sp_scan = scan
                while sp_scan < n and text[sp_scan] in " \t":
                    sp_scan += 1
                if sp_scan < n and (
                    text[sp_scan] == "@"
                    or (has_pct and text[sp_scan] == "%" and _match_encoded_at(text, sp_scan, enc_level))
                ):
                    scan = sp_scan
                    continue
                break
            if ch in stop_chars:
                break
            if has_pct and ch == "%":
                low = low_text[scan:scan + 5]
                if enc_level <= 1 and low.startswith("%40"):
                    at_len = 3
                elif low == "%2540":
                    at_len = 5
                else:
                    at_len = 0
                if at_len:
                    last_at = scan
                    last_at_len = at_len
                    saw_bare_trigger = False
                    bare_end = -1
                    last_ev_step = len(steps)
                    scan += at_len
                    prev_kind = "at"
                    continue
                if enc_level <= 1 and low.startswith("%3a"):
                    col_len = 3
                elif low == "%253a":
                    col_len = 5
                else:
                    col_len = 0
                if col_len:
                    if prev_kind == "at":
                        tok_e = _tok_end(scan + col_len, enc_level)
                        if tok_e > scan + col_len:
                            saw_bare_trigger = True
                            bare_end = tok_e
                            last_ev_step = len(steps)
                    scan += col_len
                    prev_kind = "colon"
                    continue
                if enc_level <= 1 and low.startswith("%2f"):
                    sl_len = 3
                elif enc_level != 1 and low == "%252f":
                    sl_len = 5
                else:
                    sl_len = 0
                if sl_len:
                    if prev_kind in ("start", "colon", "at", "redacted", "slash"):
                        if prev_kind == "at" or prev_kind == "colon" or (prev_kind == "start" and scheme_name != "file"):
                            tok_s = scan + sl_len
                            tok_e = _tok_end(tok_s, enc_level)
                            if tok_e > tok_s:
                                saw_bare_trigger = True
                                bare_end = tok_e
                                last_ev_step = len(steps)
                        scan += sl_len
                        prev_kind = "slash"
                        continue
                    if enc_level == 0:
                        # RFC 3986 permits pct-encoded slashes in userinfo; only raw `/` ends authority.
                        scan += sl_len
                        prev_kind = "other"
                        continue
                    if saw_leading_redacted and last_at < start:
                        scan += sl_len
                        prev_kind = "slash"
                        continue
                    break
                if (
                    (enc_level == 0 and (low.startswith(("%3f", "%23", "%26", "%3b")) or low in ("%253f", "%2523", "%2526")))
                    or (enc_level == 1 and low.startswith(("%3f", "%23", "%26", "%3b", "%22", "%27")))
                    or (enc_level == 2 and low in ("%253f", "%2523", "%2526", "%253b", "%2522", "%2527"))
                ):
                    break
                if (
                    (enc_level <= 1 and low.startswith("%20"))
                    or (enc_level == 2 and low == "%2520")
                ):
                    sp_step = 3 if low.startswith("%20") else 5
                    if prev_kind in ("start", "colon", "at", "redacted", "slash"):
                        sp_scan = scan + sp_step
                        while sp_scan < n:
                            if text[sp_scan] in " \t":
                                sp_scan += 1
                            elif low_text.startswith("%20", sp_scan):
                                sp_scan += 3
                            elif low_text.startswith("%2520", sp_scan):
                                sp_scan += 5
                            else:
                                break
                        if sp_scan < n and text[sp_scan] not in "\r\n\"'<>?#&;":
                            if prev_kind == "at" and text[sp_scan] != "@":
                                tok_e = _tok_end(sp_scan, enc_level)
                                if tok_e > sp_scan:
                                    saw_bare_trigger = True
                                    bare_end = tok_e
                                    last_ev_step = len(steps)
                            scan = sp_scan
                            continue
                        break
                    break
            m_int = scan_re.search(text, scan + 1)
            if not m_int:
                scan = n
                prev_kind = "other"
                break
            scan = m_int.start()
            prev_kind = "other"
        if scan > max_end[enc_level]:
            max_end[enc_level] = scan
        if saw_leading_redacted and scan > max_end[enc_level + 3]:
            max_end[enc_level + 3] = scan
        if track_dead:
            for b, s_pos, bit in steps[last_ev_step:]:
                dm = dead_maps[b]
                if dm is not None:
                    dm[s_pos] |= bit
        if last_at >= start and not (saw_bare_trigger and bare_end > last_at):
            tok_s = last_at + last_at_len
            tok_e = _tok_end(tok_s, enc_level)
            out.append(text[pos:start])
            out.append("[REDACTED]")
            pos = tok_e if (tok_e > tok_s and not _is_valid_bare_host(text[tok_s:tok_e])) else last_at
        elif saw_bare_trigger and bare_end > start:
            out.append(text[pos:start])
            out.append("[REDACTED]")
            pos = bare_end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _plain_bare_repl(m: re.Match[str]) -> str:
    cand = m.group(1)
    if not cand or cand == "[REDACTED]" or ":" not in cand:
        return m.group(0)
    low_cand = cand.lower()
    if low_cand.startswith("mailto:") and cand.count(":") == 1:
        return m.group(0)
    if "://" in low_cand:
        return m.group(0)
    return "[REDACTED]@"


def _is_bracketed_ipv6_host(tok: str) -> bool:
    if not tok.startswith("["):
        return False
    close_b = tok.find("]")
    if close_b <= 1:
        return False
    after = tok[close_b + 1:]
    if after and not (after.startswith(":") and after[1:].isdigit()):
        return False
    try:
        ipaddress.IPv6Address(tok[1:close_b])
        return True
    except ValueError:
        return False


def _is_valid_bare_host(tok: str) -> bool:
    tok = tok.rstrip(".,)")
    if not tok:
        return False
    if _is_bracketed_ipv6_host(tok):
        return True
    host_part = tok.rsplit(":", 1)[0] if (":" in tok and tok.rsplit(":", 1)[1].isdigit()) else tok
    if host_part.lower() == "localhost":
        return True
    return "." in host_part and bool(_BARE_HOST_RE.fullmatch(host_part))


def _is_cli_flag_tok(core: str) -> bool:
    return core.startswith("--") or (
        core.startswith("-")
        and (
            len(core) == 2
            or (
                all("a" <= ch <= "z" or ch in "-_" for ch in core[1:])
                and any("a" <= ch <= "z" for ch in core[1:])
            )
        )
    )


def _is_non_secret_kv(core: str) -> bool:
    no_pad = core.rstrip("=")
    if "=" not in no_pad:
        return False
    lhs = no_pad.split("=", 1)[0]
    return not (lhs and _IS_SECRET_KEY_RE.fullmatch(lhs))


def _is_chained_stop_tok(tok: str) -> bool:
    if not tok:
        return True
    no_punct = tok.rstrip(".,;")
    if not no_punct:
        return True
    if no_punct.endswith(":"):
        return True
    core = no_punct.rstrip(":")
    if not core:
        return True
    core_low = core.lower()
    if core_low.startswith(("http://", "https://")):
        return True
    if core_low in _AUTH_PROSE_STOPWORDS:
        return True
    if _is_cli_flag_tok(core):
        return True
    if _is_non_secret_kv(core):
        return True
    return False


def _is_chained_stop_tok_enc(tok: str) -> bool:
    if _is_chained_stop_tok(tok):
        return True
    low = tok.rstrip(".,;").lower()
    if low.startswith(("http%3a%2f%2f", "https%3a%2f%2f", "http%253a%252f%252f", "https%253a%252f%252f")):
        return True
    if low.endswith(("%3a", "%253a")):
        return True
    for eq_tok in ("%253d", "%3d"):
        if eq_tok in low:
            stripped = low
            while stripped.endswith(eq_tok):
                stripped = stripped[:-len(eq_tok)]
            if eq_tok in stripped:
                lhs = stripped.split(eq_tok, 1)[0]
                if not (lhs and _IS_SECRET_KEY_RE.fullmatch(lhs)):
                    return True
    return False


def _looks_like_smuggled_secret(tok: str) -> bool:
    if not tok:
        return False
    pre_strip = tok.rstrip(".,;")
    if pre_strip.endswith(":") or pre_strip.lower().endswith(("%3a", "%253a")):
        return False
    core = pre_strip.rstrip(":")
    if not core or len(core) < 5:
        return False
    core_low = core.lower()
    if core_low.startswith(("[redacted", "http://", "https://")):
        return False
    if _is_cli_flag_tok(core):
        return False
    if core_low in _AUTH_PROSE_STOPWORDS or core_low in _NON_SECRET_ALNUM_TOKENS:
        return False
    no_pad = core.rstrip("=")
    if "=" in no_pad:
        return False
    upper_count = 0
    lower_count = 0
    digit_count = 0
    for ch in core:
        if "A" <= ch <= "Z":
            upper_count += 1
        elif "a" <= ch <= "z":
            lower_count += 1
        elif "0" <= ch <= "9":
            digit_count += 1
    has_upper = upper_count > 0
    has_lower = lower_count > 0
    has_digit = digit_count > 0
    if "/" in core:
        if not (
            len(core) >= 16
            and "." not in core
            and has_upper
            and has_lower
            and has_digit
            and _B64_TOK_RE.fullmatch(core)
        ):
            return False
    if not has_digit and core.endswith(("Error", "Exception", "Warning")):
        return False
    if has_upper and has_lower and has_digit and not ("." in core and ":" in core):
        return True
    if (
        len(core) >= 6
        and has_digit
        and (has_upper or has_lower)
        and "." not in core
        and ":" not in core
        and "/" not in core
    ):
        return True
    if (
        len(core) >= 8
        and upper_count >= 2
        and lower_count >= 2
        and not any(c in core for c in "./:_")
    ):
        return True
    if (
        len(core) >= 8
        and core.isascii()
        and core.isalpha()
        and core.islower()
        and any(stem in core for stem in _SECRET_LOWER_STEMS)
    ):
        return True
    if (
        len(core) >= 8
        and core.endswith("=")
        and bool(no_pad)
        and _B64_TOK_RE.fullmatch(core)
    ):
        return True
    if core.count(".") == 2:
        parts = core.split(".")
        if all(len(p) >= 6 and _JWT_SEG_RE.fullmatch(p) for p in parts):
            return True
    return False


def _is_single_bare_red_prefix(red_prefix: str) -> bool:
    low = red_prefix.lower()
    end = len(low)
    while end > 0:
        if low[end - 1] in " \t":
            end -= 1
        elif end >= 3 and low[end - 3:end] == "%20":
            end -= 3
        elif end >= 5 and low[end - 5:end] == "%2520":
            end -= 5
        else:
            break
    if end == len(low):
        return False
    return low[:end] in ("[redacted]", "%5bredacted%5d", "%255bredacted%255d")


def _is_non_numeric_bare_host(tok: str) -> bool:
    tok = tok.rstrip(".,)")
    if not tok:
        return False
    if _is_bracketed_ipv6_host(tok):
        return True
    host_part = tok.rsplit(":", 1)[0] if (":" in tok and tok.rsplit(":", 1)[1].isdigit()) else tok
    if host_part.lower() == "localhost":
        return True
    if "." not in host_part or not _BARE_HOST_RE.fullmatch(host_part):
        return False
    labels = host_part.split(".")
    if labels[-1].isdigit():
        return len(labels) == 4 and all(p.isdigit() for p in labels)
    return True


def _has_secret_pw_shape(pw: str) -> tuple[bool, bool, bool, bool]:
    has_lower = False
    has_upper = False
    has_digit = False
    has_sym = False
    for ch in pw:
        if "a" <= ch <= "z":
            has_lower = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "0" <= ch <= "9":
            has_digit = True
        elif ch in "_~!$+=*":
            has_sym = True
    return has_lower, has_upper, has_digit, has_sym


def _walk_seg_start(
    text: str,
    low_text: str,
    end: int,
    pos: int,
    has_pct: bool,
    stop_before: frozenset[str],
) -> int:
    s = end
    while s > pos:
        ch = text[s - 1]
        if ch in stop_before or ch in "/:@":
            break
        if has_pct:
            if s - 3 >= pos and low_text[s - 3:s] in ("%20", "%3f", "%26", "%3b", "%3d", "%2f", "%3a", "%40"):
                break
            if s - 5 >= pos and low_text[s - 5:s] in ("%2520", "%253f", "%2526", "%253b", "%253d", "%252f", "%253a", "%2540"):
                break
        s -= 1
    return s


def _is_secret_prefix_seg(seg: str) -> bool:
    seg_low = seg.lower()
    if (
        not seg
        or seg_low in _SLASH_BENIGN_USER_PWS
        or seg_low.strip("[]") == "redacted"
        or seg_low in ("%5bredacted%5d", "%255bredacted%255d")
    ):
        return False
    hl, hu, hd, hs = _has_secret_pw_shape(seg)
    return hd or (hl and hu) or hs or _looks_like_smuggled_secret(seg)


def _slash_only_bare_start(
    text: str,
    low_text: str,
    slash_start: int,
    pw_start: int,
    at_pos: int,
    at_end: int,
    pos: int,
    n: int,
    enc_level: int,
    has_pct: bool,
    stop_before: frozenset[str],
) -> int:
    """Return start index of a bare `user/<pw>@host/p` segment, or -1 (strictly O(N))."""
    pw = text[pw_start:at_pos]
    if not pw or slash_start <= pos:
        return -1
    s = _walk_seg_start(text, low_text, slash_start, pos, has_pct, stop_before)
    if s >= slash_start:
        return -1
    preceded_by_sep = False
    if s > pos:
        pch = text[s - 1]
        if pch in "/:":
            preceded_by_sep = True
        elif has_pct:
            if s - 3 >= pos and low_text[s - 3:s] in ("%2f", "%3a"):
                preceded_by_sep = True
            elif s - 5 >= pos and low_text[s - 5:s] in ("%252f", "%253a"):
                preceded_by_sep = True
    prefix = text[s:slash_start]
    prefix_low = prefix.lower()
    if prefix.startswith("[") or prefix_low in ("http", "https", "ftp", "mailto") or _is_valid_bare_host(prefix):
        return -1
    host_end = _consume_token_end(text, at_end, n, enc_level, has_pct, low_text)
    if host_end <= at_end or not _is_non_numeric_bare_host(text[at_end:host_end]):
        return -1
    has_trailing_slash = host_end < n and (
        text[host_end] == "/"
        or (has_pct and (low_text.startswith("%2f", host_end) or low_text.startswith("%252f", host_end)))
    )
    has_lower, has_upper, has_digit, has_sym = _has_secret_pw_shape(pw)
    pw_low = pw.lower()
    is_red_pw = pw_low.strip("[]") == "redacted" or pw_low in ("%5bredacted%5d", "%255bredacted%255d")
    if preceded_by_sep and _is_secret_prefix_seg(prefix):
        sep_len = 0
        if s > pos and text[s - 1] == "/":
            sep_len = 1
        elif has_pct and s - 3 >= pos and low_text[s - 3:s] == "%2f":
            sep_len = 3
        elif has_pct and s - 5 >= pos and low_text[s - 5:s] == "%252f":
            sep_len = 5
        if sep_len:
            outer_end = s - sep_len
            outer_s = _walk_seg_start(text, low_text, outer_end, pos, has_pct, stop_before)
            outer_low = text[outer_s:outer_end].lower()
            if outer_low in ("u", "user"):
                return outer_s
            if is_red_pw and outer_low in _SLASH_BENIGN_DIR_PREFIXES:
                return s
    if is_red_pw:
        return -1
    is_benign_pw = pw_low in _SLASH_BENIGN_USER_PWS
    has_secret_shape = (has_digit or (has_lower and has_upper) or has_sym) and not is_benign_pw
    if preceded_by_sep and not (prefix_low in ("u", "user") and has_secret_shape):
        return -1
    if has_trailing_slash:
        if has_digit or (has_lower and has_upper) or (has_sym and not is_benign_pw):
            return s
        if is_benign_pw:
            return -1
        if len(prefix) == 1 or prefix_low in ("u", "user") or prefix_low not in _SLASH_BENIGN_DIR_PREFIXES:
            return s
        return -1
    if is_benign_pw:
        return -1
    if (
        (has_lower and has_upper and has_digit)
        or (len(prefix) == 1 and (has_digit or (has_lower and has_upper) or has_sym))
        or (has_sym and len(pw) >= 8)
        or prefix_low in ("u", "user")
    ):
        return s
    return -1


def _bare_seg_allows_colon(
    text: str,
    low_text: str,
    limit: int,
    pos: int,
    seg: list[int],
    stop_before: frozenset[str],
    has_pct: bool,
) -> int:
    """Return start index of a bare `user:pass/tail@` segment before `limit`, or -1 (strictly O(N))."""
    if seg[0] < pos:
        seg[0] = pos
        seg[1] = pos
        seg[2] = -1
        seg[3] = -1
        seg[4] = -1
        seg[5] = 0
        seg[6] = 0
    i, word_start, colon_pos, colon_end, first_slash, colon_count, bad = seg
    while i < limit:
        ch = text[i]
        if ch in stop_before:
            i += 1
            word_start = i
            colon_pos = -1
            colon_end = -1
            first_slash = -1
            colon_count = 0
            bad = 0
            continue
        if has_pct and ch == "%":
            low5 = low_text[i:i + 5]
            if low5.startswith(("%20", "%3f", "%23", "%26", "%3b", "%3d")):
                i += 3
                word_start = i
                colon_pos = -1
                colon_end = -1
                first_slash = -1
                colon_count = 0
                bad = 0
                continue
            if low5 in ("%2520", "%253f", "%2523", "%2526", "%253b", "%253d"):
                i += 5
                word_start = i
                colon_pos = -1
                colon_end = -1
                first_slash = -1
                colon_count = 0
                bad = 0
                continue
            if low_text.startswith("%3a%2f%2f", i):
                bad = 1
                i += 9
                continue
            if low_text.startswith("%253a%252f%252f", i):
                bad = 1
                i += 15
                continue
            c_step = 3 if low5.startswith("%3a") else (5 if low5 == "%253a" else 0)
            if c_step:
                if colon_count == 0:
                    colon_pos = i
                    colon_end = i + c_step
                colon_count += 1
                i += c_step
                continue
            s_step = 3 if low5.startswith("%2f") else (5 if low5 == "%252f" else 0)
            if s_step:
                if colon_count == 0:
                    word_start = i + s_step
                elif first_slash < 0:
                    if (
                        colon_count == 1
                        and _is_valid_bare_host(text[word_start:colon_pos])
                        and text[colon_end:i].isdigit()
                    ):
                        word_start = i + s_step
                        colon_pos = -1
                        colon_end = -1
                        first_slash = -1
                        colon_count = 0
                    else:
                        first_slash = i
                i += s_step
                continue
        if ch == ":":
            if text.startswith("://", i):
                bad = 1
                i += 3
                continue
            if colon_count == 0:
                colon_pos = i
                colon_end = i + 1
            colon_count += 1
            i += 1
            continue
        if ch == "/":
            if colon_count == 0:
                word_start = i + 1
            elif first_slash < 0:
                if (
                    colon_count == 1
                    and _is_valid_bare_host(text[word_start:colon_pos])
                    and text[colon_end:i].isdigit()
                ):
                    word_start = i + 1
                    colon_pos = -1
                    colon_end = -1
                    first_slash = -1
                    colon_count = 0
                else:
                    first_slash = i
            i += 1
            continue
        i += 1
    seg[0] = i
    seg[1] = word_start
    seg[2] = colon_pos
    seg[3] = colon_end
    seg[4] = first_slash
    seg[5] = colon_count
    seg[6] = bad
    if bad or colon_count == 0:
        return -1
    if colon_count == 1:
        if low_text[word_start:colon_pos] == "mailto":
            return -1
        if (
            first_slash < 0
            and _is_valid_bare_host(text[word_start:colon_pos])
            and text[colon_end:limit].isdigit()
        ):
            return -1
    return word_start


def _expand_red_sep_left(
    text: str,
    low_text: str,
    sep_pos: int,
    sep_ch: str,
    red_start: int,
    at_pos: int,
    at_end: int,
    pos: int,
    n: int,
    enc_level: int,
    has_pct: bool,
    stop_before: frozenset[str],
) -> int:
    """Expand left across optional ws + `:`/`/` + optional ws before `[REDACTED]@`, or return -1."""
    tok_end = sep_pos
    while tok_end > pos:
        if text[tok_end - 1] in " \t":
            tok_end -= 1
        elif has_pct and tok_end - 3 >= pos and low_text[tok_end - 3:tok_end] == "%20":
            tok_end -= 3
        elif has_pct and tok_end - 5 >= pos and low_text[tok_end - 5:tok_end] == "%2520":
            tok_end -= 5
        else:
            break
    if tok_end <= pos:
        return -1
    seg_s = _walk_seg_start(text, low_text, tok_end, pos, has_pct, stop_before)
    if seg_s >= tok_end:
        return -1
    if sep_ch == "/":
        if tok_end == sep_pos:
            return _slash_only_bare_start(
                text, low_text, sep_pos, red_start, at_pos, at_end, pos, n, enc_level, has_pct, stop_before
            )
        if seg_s > pos:
            sep_len = 0
            if text[seg_s - 1] == "/":
                sep_len = 1
            elif has_pct and seg_s - 3 >= pos and low_text[seg_s - 3:seg_s] == "%2f":
                sep_len = 3
            elif has_pct and seg_s - 5 >= pos and low_text[seg_s - 5:seg_s] == "%252f":
                sep_len = 5
            if sep_len and _is_secret_prefix_seg(text[seg_s:tok_end]):
                host_end = _consume_token_end(text, at_end, n, enc_level, has_pct, low_text)
                if host_end > at_end and _is_non_numeric_bare_host(text[at_end:host_end]):
                    outer_end = seg_s - sep_len
                    outer_s = _walk_seg_start(text, low_text, outer_end, pos, has_pct, stop_before)
                    outer_low = text[outer_s:outer_end].lower()
                    if outer_low in ("u", "user"):
                        return outer_s
                    if outer_low in _SLASH_BENIGN_DIR_PREFIXES:
                        return seg_s
        return -1
    if seg_s > pos and (
        text[seg_s - 1] == ":"
        or (has_pct and seg_s - 3 >= pos and low_text[seg_s - 3:seg_s] == "%3a")
        or (has_pct and seg_s - 5 >= pos and low_text[seg_s - 5:seg_s] == "%253a")
    ):
        wf = seg_s - 1
        while wf > pos and text[wf - 1] not in stop_before:
            wf -= 1
        tmp_seg = [0, 0, -1, -1, -1, 0, 0]
        colon_start = _bare_seg_allows_colon(text, low_text, tok_end, wf, tmp_seg, stop_before, has_pct)
        if colon_start >= 0:
            return colon_start
    if seg_s > pos and text[seg_s - 1] == "/":
        return _slash_only_bare_start(
            text, low_text, seg_s - 1, seg_s, tok_end, at_end, pos, n, enc_level, has_pct, stop_before
        )
    if has_pct and seg_s - 3 >= pos and low_text[seg_s - 3:seg_s] == "%2f":
        return _slash_only_bare_start(
            text, low_text, seg_s - 3, seg_s, tok_end, at_end, pos, n, enc_level, has_pct, stop_before
        )
    if has_pct and seg_s - 5 >= pos and low_text[seg_s - 5:seg_s] == "%252f":
        return _slash_only_bare_start(
            text, low_text, seg_s - 5, seg_s, tok_end, at_end, pos, n, enc_level, has_pct, stop_before
        )
    return -1


def _redact_bare_userinfo(text: str) -> str:
    has_pct = "%" in text
    if not has_pct:
        if "@" not in text:
            return text
        has_red = "REDACTED" in text or (("d" in text or "D" in text) and "redacted" in text.lower())
        if "@/" not in text and not has_red and ":/" not in text.replace("://", "") and "/" not in text:
            if ":" not in text:
                return text
            return _PLAIN_BARE_USERINFO_RE.sub(_plain_bare_repl, text)
    else:
        low_text = text.lower()
        has_enc_at = "%40" in low_text or "%2540" in low_text
        if "@" not in text and not has_enc_at:
            return text
        has_red = "redacted" in low_text
        if (
            not has_enc_at
            and "@/" not in text
            and not has_red
            and ":/" not in text.replace("://", "")
            and "/" not in text
            and "%2f" not in low_text
            and "%3a" not in low_text
            and "%253a" not in low_text
            and "%252f" not in low_text
        ):
            if ":" not in text:
                return text
            return _PLAIN_BARE_USERINFO_RE.sub(_plain_bare_repl, text)
    if not has_pct:
        low_text = text.lower() if (has_red or "mailto:" in text.lower() or "://" in text) else text
    n = len(text)
    stop_before = _BARE_STOP_BEFORE_AT
    stop_chars = _PLAIN_AUTH_STOP_CHARS
    seg = [0, 0, -1, -1, -1, 0, 0]
    out: list[str] = []
    pos = 0
    if not has_pct:
        at_iter_pos = 0
        while True:
            at_pos = text.find("@", at_iter_pos)
            if at_pos < 0:
                break
            at_end = at_pos + 1
            at_iter_pos = at_end
            if at_pos < pos:
                continue
            left = at_pos
            saw_smug_slash = False
            while left > pos:
                ch = text[left - 1]
                if ch in stop_before:
                    if has_red and ch == "]":
                        rs = _try_redacted_before(low_text, left, pos)
                        if rs >= 0:
                            left = rs
                            continue
                    if (ch == " " or ch == "\t") and left - 1 > pos:
                        ws = left - 1
                        while ws > pos and text[ws - 1] in " \t":
                            ws -= 1
                        if ws > pos:
                            pc = text[ws - 1]
                            if pc == "/" and ws - 2 >= pos and text[ws - 2] in ":@":
                                left = ws - 2
                                if text[ws - 2] == "@":
                                    saw_smug_slash = True
                                continue
                            if pc == "/" and has_red:
                                rs = _try_redacted_before(low_text, ws - 1, pos)
                                if rs >= 0:
                                    left = rs
                                    saw_smug_slash = True
                                    continue
                            if has_red and pc in ("]", "d", "D"):
                                rs = _try_redacted_before(low_text, ws, pos)
                                if rs >= 0:
                                    left = rs
                                    saw_smug_slash = True
                                    continue
                            if has_red and pc in (":", "/") and _is_enc_redacted_tok(low_text, left, at_pos):
                                exp = _expand_red_sep_left(
                                    text, low_text, ws - 1, pc, left, at_pos, at_end, pos, n, 0, False, stop_before
                                )
                                if exp >= 0:
                                    left = exp
                                    saw_smug_slash = True
                                    break
                        if (
                            has_red
                            and text[left] == ":"
                            and left + 1 < at_pos
                            and _is_enc_redacted_tok(low_text, left + 1, at_pos)
                        ):
                            exp = _expand_red_sep_left(
                                text, low_text, left, ":", left + 1, at_pos, at_end, pos, n, 0, False, stop_before
                            )
                            if exp >= 0:
                                left = exp
                                saw_smug_slash = True
                                break
                    break
                if ch == "/":
                    k = left - 1
                    while k > pos and text[k - 1] == "/":
                        k -= 1
                    if k > pos and text[k - 1] == ":":
                        left = k - 1
                        continue
                    if k > pos and text[k - 1] == "@":
                        left = k - 1
                        saw_smug_slash = True
                        continue
                    if has_red:
                        red_start = _try_redacted_before(low_text, k, pos)
                        if red_start >= 0:
                            left = red_start
                            saw_smug_slash = True
                            continue
                    if (
                        has_red
                        and k > pos
                        and text[k - 1] in " \t"
                        and _is_enc_redacted_tok(low_text, left, at_pos)
                    ):
                        exp = _expand_red_sep_left(
                            text, low_text, k, "/", left, at_pos, at_end, pos, n, 0, False, stop_before
                        )
                        if exp >= 0:
                            left = exp
                            saw_smug_slash = True
                            break
                    if (
                        left < at_pos
                        and not (has_red and _is_enc_redacted_tok(low_text, left, at_pos))
                        and (k == 0 or text[k - 1] in stop_before)
                    ):
                        left = k
                        saw_smug_slash = True
                        continue
                    colon_start = _bare_seg_allows_colon(text, low_text, k, pos, seg, stop_before, False)
                    if colon_start >= 0:
                        left = colon_start
                        break
                    slash_start = _slash_only_bare_start(
                        text, low_text, k, left, at_pos, at_end, pos, n, 0, False, stop_before
                    )
                    if slash_start >= 0:
                        left = slash_start
                        saw_smug_slash = True
                        break
                    break
                left -= 1
            last_at = at_pos
            scan = at_end
            while scan < n:
                sc = text[scan]
                if sc in stop_chars or sc == "/":
                    break
                if sc == "@":
                    last_at = scan
                    scan += 1
                    continue
                scan += 1
            cand = text[left:last_at]
            cand_lower = cand.lower() if (has_red or (":" in cand)) else ""
            if last_at == at_pos and at_end < n:
                ac = text[at_end]
                if ac == "/":
                    tok_s = at_end + 1
                    tok_m = _PLAIN_TOK_END_RE.search(text, tok_s, n)
                    tok_e = tok_m.start() if tok_m else n
                    if tok_e > tok_s and (tok_e >= n or text[tok_e] != "@"):
                        out.append(text[pos:left])
                        out.append("[REDACTED]")
                        pos = tok_e
                        continue
                if has_red and cand and cand_lower.startswith("[redacted]") and not cand_lower.startswith("[redacted] "):
                    if ac == ":":
                        tok_s = at_end + 1
                        tok_m = _PLAIN_TOK_END_RE.search(text, tok_s, n)
                        tok_e = tok_m.start() if tok_m else n
                        if tok_e > tok_s:
                            out.append(text[pos:left])
                            out.append("[REDACTED]")
                            pos = tok_e
                            continue
                    if ac == " " or ac == "\t":
                        sp_s = at_end
                        while sp_s < n and (text[sp_s] == " " or text[sp_s] == "\t"):
                            sp_s += 1
                        tok_m = _PLAIN_TOK_END_RE.search(text, sp_s, n)
                        tok_e = tok_m.start() if tok_m else n
                        if tok_e > sp_s:
                            out.append(text[pos:left])
                            out.append("[REDACTED]")
                            pos = tok_e
                            continue
                    tok_m = _PLAIN_TOK_END_RE.search(text, at_end, n)
                    tok_e = tok_m.start() if tok_m else n
                    if (
                        tok_e > at_end
                        and (tok_e >= n or text[tok_e] != "@")
                        and not _is_valid_bare_host(text[at_end:tok_e])
                    ):
                        out.append(text[pos:left])
                        out.append("[REDACTED]")
                        pos = tok_e
                        continue
                if has_red and cand and saw_smug_slash and cand_lower.startswith("[redacted]"):
                    tok_m = _PLAIN_TOK_END_RE.search(text, at_end, n)
                    tok_e = tok_m.start() if tok_m else n
                    if tok_e > at_end and (tok_e >= n or text[tok_e] != "@"):
                        out.append(text[pos:left])
                        out.append("[REDACTED]")
                        pos = tok_e
                        continue
            if not cand or cand == "[REDACTED]":
                continue
            if ":" not in cand and not saw_smug_slash and last_at == at_pos:
                continue
            if cand_lower.startswith("mailto:") and cand.count(":") == 1:
                continue
            if "://" in cand_lower:
                continue
            out.append(text[pos:left])
            out.append("[REDACTED]")
            pos = last_at
        if pos == 0:
            return text
        out.append(text[pos:])
        return "".join(out)

    for m in _AT_MARKER_RE.finditer(text):
        at_pos = m.start()
        if at_pos < pos:
            continue
        at_tok = m.group(0)
        enc_level = 0 if at_tok == "@" else (1 if at_tok.lower() == "%40" else 2)
        # Walk backwards to start of candidate authority token (strictly bounded by `pos`).
        left = at_pos
        saw_smug_slash = False
        while left > pos:
            ch = text[left - 1]
            if ch in stop_before:
                if has_red and ch == "]":
                    rs = _try_redacted_before(low_text, left, pos)
                    if rs >= 0:
                        left = rs
                        continue
                if (ch == " " or ch == "\t") and left - 1 > pos:
                    ws = left - 1
                    while ws > pos and text[ws - 1] in " \t":
                        ws -= 1
                    if ws > pos:
                        pc = text[ws - 1]
                        if pc == "/" and ws - 2 >= pos and text[ws - 2] in ":@":
                            left = ws - 2
                            if text[ws - 2] == "@":
                                saw_smug_slash = True
                            continue
                        if pc == "/" and has_red:
                            rs = _try_redacted_before(low_text, ws - 1, pos)
                            if rs >= 0:
                                left = rs
                                saw_smug_slash = True
                                continue
                        if has_red and pc in ("]", "d", "D"):
                            rs = _try_redacted_before(low_text, ws, pos)
                            if rs >= 0:
                                left = rs
                                saw_smug_slash = True
                                continue
                        if has_red:
                            col_len = _match_encoded_colon_before(low_text, ws, pos)
                            sl_len = 0 if col_len else _match_encoded_slash_before(low_text, ws, pos)
                            if (col_len or sl_len) and _is_enc_redacted_tok(low_text, left, at_pos):
                                sep_len = col_len or sl_len
                                sep_ch = ":" if col_len else "/"
                                exp = _expand_red_sep_left(
                                    text, low_text, ws - sep_len, sep_ch, left, at_pos, m.end(), pos, n, enc_level, True, stop_before
                                )
                                if exp >= 0:
                                    left = exp
                                    saw_smug_slash = True
                                    break
                    if (
                        has_red
                        and text[left] == ":"
                        and left + 1 < at_pos
                        and _is_enc_redacted_tok(low_text, left + 1, at_pos)
                    ):
                        exp = _expand_red_sep_left(
                            text, low_text, left, ":", left + 1, at_pos, m.end(), pos, n, enc_level, True, stop_before
                        )
                        if exp >= 0:
                            left = exp
                            saw_smug_slash = True
                            break
                break
            if ch == "/":
                k = left - 1
                while k > pos and text[k - 1] == "/":
                    k -= 1
                if k > pos and text[k - 1] == ":":
                    left = k - 1
                    continue
                if k > pos and text[k - 1] == "@":
                    left = k - 1
                    saw_smug_slash = True
                    continue
                if has_red:
                    red_start = _try_redacted_before(low_text, k, pos)
                    if red_start >= 0:
                        left = red_start
                        saw_smug_slash = True
                        continue
                if (
                    has_red
                    and k > pos
                    and text[k - 1] in " \t"
                    and _is_enc_redacted_tok(low_text, left, at_pos)
                ):
                    exp = _expand_red_sep_left(
                        text, low_text, k, "/", left, at_pos, m.end(), pos, n, enc_level, True, stop_before
                    )
                    if exp >= 0:
                        left = exp
                        saw_smug_slash = True
                        break
                if (
                    left < at_pos
                    and not (has_red and _is_enc_redacted_tok(low_text, left, at_pos))
                    and (k == 0 or text[k - 1] in stop_before)
                ):
                    left = k
                    saw_smug_slash = True
                    continue
                colon_start = _bare_seg_allows_colon(text, low_text, k, pos, seg, stop_before, True)
                if colon_start >= 0:
                    left = colon_start
                    break
                slash_start = _slash_only_bare_start(
                    text, low_text, k, left, at_pos, m.end(), pos, n, enc_level, True, stop_before
                )
                if slash_start >= 0:
                    left = slash_start
                    saw_smug_slash = True
                    break
                break
            if has_pct:
                sl_len = _match_encoded_slash_before(low_text, left, pos)
                if sl_len:
                    k = left - sl_len
                    while True:
                        more = _match_encoded_slash_before(low_text, k, pos)
                        if not more:
                            break
                        k -= more
                    col_len = _match_encoded_colon_before(low_text, k, pos)
                    if col_len:
                        left = k - col_len
                        continue
                    at_b_len = _match_encoded_at_before(low_text, k, pos)
                    if at_b_len:
                        left = k - at_b_len
                        saw_smug_slash = True
                        continue
                    if has_red:
                        red_start = _try_redacted_before(low_text, k, pos)
                        if red_start >= 0:
                            left = red_start
                            saw_smug_slash = True
                            continue
                    if (
                        has_red
                        and k > pos
                        and (
                            text[k - 1] in " \t"
                            or (k - 3 >= pos and low_text[k - 3:k] == "%20")
                            or (k - 5 >= pos and low_text[k - 5:k] == "%2520")
                        )
                        and _is_enc_redacted_tok(low_text, left, at_pos)
                    ):
                        exp = _expand_red_sep_left(
                            text, low_text, k, "/", left, at_pos, m.end(), pos, n, enc_level, True, stop_before
                        )
                        if exp >= 0:
                            left = exp
                            saw_smug_slash = True
                            break
                    if (
                        left < at_pos
                        and not (has_red and _is_enc_redacted_tok(low_text, left, at_pos))
                        and (
                            k == 0
                            or text[k - 1] in stop_before
                            or (k - 3 >= pos and low_text[k - 3:k] in ("%20", "%3f", "%26", "%3b", "%3d"))
                            or (k - 5 >= pos and low_text[k - 5:k] in ("%2520", "%253f", "%2526", "%253b", "%253d"))
                        )
                    ):
                        left = k
                        saw_smug_slash = True
                        continue
                    colon_start = _bare_seg_allows_colon(text, low_text, k, pos, seg, stop_before, True)
                    if colon_start >= 0:
                        left = colon_start
                        break
                    slash_start = _slash_only_bare_start(
                        text, low_text, k, left, at_pos, m.end(), pos, n, enc_level, True, stop_before
                    )
                    if slash_start >= 0:
                        left = slash_start
                        saw_smug_slash = True
                        break
                    break
                if (
                    (left - 3 >= pos and low_text[left - 3:left] in ("%3f", "%23", "%26", "%3b", "%20"))
                    or (left - 5 >= pos and low_text[left - 5:left] in ("%253f", "%2523", "%2526", "%253b", "%2520"))
                ):
                    if has_red and (
                        (left - 3 >= pos and low_text[left - 3:left] == "%20")
                        or (left - 5 >= pos and low_text[left - 5:left] == "%2520")
                    ):
                        clen = 0
                        if text[left] == ":" and left + 1 < at_pos:
                            clen = 1
                        elif left + 3 < at_pos and low_text[left:left + 3] == "%3a":
                            clen = 3
                        elif left + 5 < at_pos and low_text[left:left + 5] == "%253a":
                            clen = 5
                        if clen and _is_enc_redacted_tok(low_text, left + clen, at_pos):
                            exp = _expand_red_sep_left(
                                text, low_text, left, ":", left + clen, at_pos, m.end(), pos, n, enc_level, True, stop_before
                            )
                            if exp >= 0:
                                left = exp
                                saw_smug_slash = True
                                break
                        ws = left
                        while ws > pos:
                            if text[ws - 1] in " \t":
                                ws -= 1
                            elif ws - 3 >= pos and low_text[ws - 3:ws] == "%20":
                                ws -= 3
                            elif ws - 5 >= pos and low_text[ws - 5:ws] == "%2520":
                                ws -= 5
                            else:
                                break
                        if ws < left and _is_enc_redacted_tok(low_text, left, at_pos):
                            col_len = _match_encoded_colon_before(low_text, ws, pos)
                            sl_len = 0 if col_len else _match_encoded_slash_before(low_text, ws, pos)
                            if col_len or sl_len:
                                sep_len = col_len or sl_len
                                sep_ch = ":" if col_len else "/"
                                exp = _expand_red_sep_left(
                                    text, low_text, ws - sep_len, sep_ch, left, at_pos, m.end(), pos, n, enc_level, True, stop_before
                                )
                                if exp >= 0:
                                    left = exp
                                    saw_smug_slash = True
                                    break
                    break
            left -= 1
        # Extend forward across additional `@` signs inside the same authority token (e.g. `u:p@ss@host`).
        last_at = at_pos
        scan = m.end()
        while scan < n:
            sc = text[scan]
            if sc in stop_chars or sc == "/":
                break
            if sc == "@" and enc_level == 0:
                last_at = scan
                scan += 1
                continue
            if has_pct and sc == "%":
                if _match_auth_stop(text, scan, enc_level):
                    break
                a_len = _match_encoded_at(text, scan, enc_level)
                if a_len:
                    last_at = scan
                    scan += a_len
                    continue
            scan += 1
        cand = text[left:last_at]
        cand_lower = cand.lower() if (has_red or (":" in cand) or has_pct) else ""
        # Handle bare `@/<S>`, `user@/<S>`, `[REDACTED]@/<S>`, `[REDACTED]@:<S>`, `[REDACTED] @<S>`, `[REDACTED]@ <S>` with no trailing `@host`.
        if last_at == at_pos:
            after = m.end()
            if after < n:
                ac = text[after]
                if ac == "/" or (has_pct and ac == "%" and (low_text.startswith("%2f", after) or low_text.startswith("%252f", after))):
                    sl_step = 1 if ac == "/" else (3 if low_text.startswith("%2f", after) else 5)
                    tok_s = after + sl_step
                    tok_e = _consume_token_end(text, tok_s, n, enc_level, has_pct, low_text)
                    if tok_e > tok_s and (tok_e >= n or text[tok_e] != "@"):
                        out.append(text[pos:left])
                        out.append("[REDACTED]")
                        pos = tok_e
                        continue
                if has_red and cand and cand_lower.startswith("[redacted]") and not cand_lower.startswith("[redacted] "):
                    if ac == ":" or (has_pct and ac == "%" and (low_text.startswith("%3a", after) or low_text.startswith("%253a", after))):
                        c_step = 1 if ac == ":" else (3 if low_text.startswith("%3a", after) else 5)
                        tok_s = after + c_step
                        tok_e = _consume_token_end(text, tok_s, n, enc_level, has_pct, low_text)
                        if tok_e > tok_s:
                            out.append(text[pos:left])
                            out.append("[REDACTED]")
                            pos = tok_e
                            continue
                    if ac in " \t":
                        sp_s = after
                        while sp_s < n and text[sp_s] in " \t":
                            sp_s += 1
                        tok_e = _consume_token_end(text, sp_s, n, enc_level, has_pct, low_text)
                        if tok_e > sp_s:
                            out.append(text[pos:left])
                            out.append("[REDACTED]")
                            pos = tok_e
                            continue
                    tok_e = _consume_token_end(text, after, n, enc_level, has_pct, low_text)
                    if (
                        tok_e > after
                        and (tok_e >= n or text[tok_e] != "@")
                        and not _is_valid_bare_host(text[after:tok_e])
                    ):
                        out.append(text[pos:left])
                        out.append("[REDACTED]")
                        pos = tok_e
                        continue
                if has_red and cand and saw_smug_slash and cand_lower.startswith("[redacted]"):
                    tok_e = _consume_token_end(text, after, n, enc_level, has_pct, low_text)
                    if tok_e > after and (tok_e >= n or text[tok_e] != "@"):
                        out.append(text[pos:left])
                        out.append("[REDACTED]")
                        pos = tok_e
                        continue
        if not cand or cand == "[REDACTED]":
            continue
        has_colon = (":" in cand) or (has_pct and ("%3a" in cand_lower or "%253a" in cand_lower))
        if not has_colon and not saw_smug_slash and last_at == at_pos:
            continue
        if cand_lower.startswith("mailto:") and cand.count(":") == 1 and "%3a" not in cand_lower and "%253a" not in cand_lower:
            continue
        # Never touch `scheme://` (already processed) or bare `http:` / `https:`.
        if "://" in cand_lower or (has_pct and ("%3a%2f%2f" in cand_lower or "%253a%252f%252f" in cand_lower)):
            continue
        out.append(text[pos:left])
        out.append("[REDACTED]")
        pos = last_at
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _update_delim_bal(text: str, start: int, end: int, bals: list[int]) -> None:
    b, p, c = bals
    for idx in range(start, end):
        ch = text[idx]
        if ch == "[":
            b += 1
        elif ch == "]":
            if b > 0:
                b -= 1
        elif ch == "(":
            p += 1
        elif ch == ")":
            if p > 0:
                p -= 1
        elif ch == "{":
            c += 1
        elif ch == "}":
            if c > 0:
                c -= 1
    bals[0] = b
    bals[1] = p
    bals[2] = c


def _strip_cli_u_trail(val: str, bals: list[int]) -> tuple[str, str]:
    """Strip trailing `,;.` and balanced closing `)]}` from an unquoted CLI `-u` value."""
    b_rem, p_rem, c_rem = bals
    diff_b = (val.count("]") - val.count("[")) if (b_rem > 0 and "]" in val) else 0
    diff_p = (val.count(")") - val.count("(")) if (p_rem > 0 and ")" in val) else 0
    diff_c = (val.count("}") - val.count("{")) if (c_rem > 0 and "}" in val) else 0
    end = len(val)
    while end > 1:
        ch = val[end - 1]
        if ch in ",;.":
            end -= 1
            continue
        if ch == "]" and b_rem > 0 and diff_b > 0:
            end -= 1
            b_rem -= 1
            diff_b -= 1
            continue
        if ch == ")" and p_rem > 0 and diff_p > 0:
            end -= 1
            p_rem -= 1
            diff_p -= 1
            continue
        if ch == "}" and c_rem > 0 and diff_c > 0:
            end -= 1
            c_rem -= 1
            diff_c -= 1
            continue
        break
    return val[:end], val[end:]


def _redact_curl_u_flags(text: str) -> str:
    if "-u" not in text and "-U" not in text:
        return text
    if "curl" not in text.lower():
        return text
    lines = text.split("\n")
    changed = False
    for li, line in enumerate(lines):
        low_line = line.lower()
        if ("-u" not in line and "-U" not in line) or "curl" not in low_line:
            continue
        m = _CURL_CMD_RE.search(line)
        if not m:
            continue
        if (
            '"' not in line
            and "'" not in line
            and ";" not in line
            and "|" not in line
            and "&" not in line
            and "--" not in line
        ):
            tail = line[m.end():]
            if "REDACTED" not in tail:
                s_bals = [0, 0, 0]
                s_bal_pos = 0

                def _simple_u_repl(
                    sm: re.Match[str],
                    _line: str = line,
                    _base: int = m.end(),
                    _bals: list[int] = s_bals,
                ) -> str:
                    nonlocal s_bal_pos
                    head = sm.group(1)
                    val_abs = _base + sm.start() + len(head)
                    val = sm.group(0)[len(head):]
                    if s_bal_pos < val_abs:
                        _update_delim_bal(_line, s_bal_pos, val_abs, _bals)
                        s_bal_pos = val_abs
                    _stripped, trail = _strip_cli_u_trail(val, _bals)
                    return f"{head}[REDACTED]{trail}"

                new_tail = _CURL_SIMPLE_U_RE.sub(_simple_u_repl, tail)
                if new_tail != tail:
                    lines[li] = line[:m.end()] + new_tail
                    changed = True
                continue
        out: list[str] = []
        pos = 0
        i = m.end()
        n = len(line)
        line_changed = False
        bal_pos = 0
        bals = [0, 0, 0]
        while i < n:
            # Skip whitespace.
            while i < n and (line[i] == " " or line[i] == "\t"):
                i += 1
            if i >= n:
                break
            ch = line[i]
            if ch in ";|&":
                m_next = _CURL_CMD_RE.search(line, i + 1)
                if not m_next:
                    break
                i = m_next.end()
                continue
            if ch == '"' or ch == "'":
                q = ch
                i += 1
                while i < n:
                    if line[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if line[i] == q:
                        i += 1
                        break
                    i += 1
                continue
            tm = _CURL_NONSEP_RE.match(line, i)
            j = tm.end() if tm else i + 1
            tok = line[i:j]
            if tok == "--":
                m_next = _CURL_CMD_RE.search(line, j)
                if not m_next:
                    break
                i = m_next.end()
                continue
            if tok == "-u" or tok == "-U":
                k = j
                while k < n and (line[k] == " " or line[k] == "\t"):
                    k += 1
                if k < n and line[k] != "-" and not low_line.startswith(("http://", "https://"), k):
                    if bal_pos < k:
                        _update_delim_bal(line, bal_pos, k, bals)
                        bal_pos = k
                    cur = k
                    raw_val = ""
                    val_end = k
                    matched = False
                    while cur < n:
                        vm = _CURL_SINGLE_U_VAL_RE.match(line, cur)
                        if not vm:
                            break
                        matched = True
                        raw_val = vm.group(1)
                        val_end = vm.end()
                        is_dq = len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"'
                        is_sq = len(raw_val) >= 2 and raw_val[0] == "'" and raw_val[-1] == "'"
                        trail = ""
                        if not is_dq and not is_sq:
                            raw_val, trail = _strip_cli_u_trail(raw_val, bals)
                            if trail:
                                val_end -= len(trail)
                        if not trail and _CURL_REDACTED_TOK_RE.fullmatch(raw_val):
                            nxt = val_end
                            while nxt < n and (line[nxt] == " " or line[nxt] == "\t"):
                                nxt += 1
                            if (
                                nxt > val_end
                                and nxt < n
                                and line[nxt] != "-"
                                and not low_line.startswith(("http://", "https://"), nxt)
                            ):
                                nxt_m = _CURL_SINGLE_U_VAL_RE.match(line, nxt)
                                if nxt_m:
                                    nxt_tok = nxt_m.group(1)
                                    is_nxt_q = len(nxt_tok) >= 2 and (
                                        (nxt_tok[0] == '"' and nxt_tok[-1] == '"')
                                        or (nxt_tok[0] == "'" and nxt_tok[-1] == "'")
                                    )
                                    nxt_core = nxt_tok if is_nxt_q else _strip_cli_u_trail(nxt_tok, bals)[0]
                                    nxt_check = nxt_tok[1:-1] if is_nxt_q else nxt_core
                                    if _CURL_REDACTED_TOK_RE.fullmatch(nxt_tok) or _looks_like_smuggled_secret(nxt_check):
                                        cur = nxt
                                        continue
                        break
                    if matched:
                        is_dq = len(raw_val) >= 2 and raw_val[0] == '"' and raw_val[-1] == '"'
                        is_sq = len(raw_val) >= 2 and raw_val[0] == "'" and raw_val[-1] == "'"
                        if is_dq:
                            repl = '"[REDACTED]"'
                        elif is_sq:
                            repl = "'[REDACTED]'"
                        else:
                            repl = "[REDACTED]"
                        if line[k:val_end] != repl:
                            out.append(line[pos:k])
                            out.append(repl)
                            pos = val_end
                            line_changed = True
                        i = val_end
                        continue
            i = j
        if line_changed:
            out.append(line[pos:])
            lines[li] = "".join(out)
            changed = True
    return "\n".join(lines) if changed else text


def _try_redacted_balanced_len(low: str, pos: int, n: int) -> int:
    if pos >= n or low[pos] != "[":
        return 0
    j = pos
    while j < n and low[j] == "[":
        j += 1
    ob = j - pos
    if not low.startswith("redacted", j):
        return 0
    k = j + 8
    end = k
    while end < n and low[end] == "]":
        end += 1
    cb = end - k
    if cb >= ob:
        return ob + 8 + ob
    return 0


def _skip_aws4_ws(text: str, low: str, pos: int, n: int) -> int:
    while pos < n:
        ch = text[pos]
        if ch in " \t":
            pos += 1
        elif low.startswith("%09", pos):
            pos += 3
        else:
            break
    return pos


def _redact_aws4(text: str, low: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _AWS4_HEAD_RE.finditer(text):
        if m.start() < pos:
            continue
        val_start = m.end()
        scan = val_start
        saw_kv = False
        last_end = val_start
        while scan < n:
            km = _AWS4_KV_RE.match(text, scan)
            if km:
                v_start = km.end()
                val_is_red = False
                val_is_bare = False
                v_end = v_start
                if v_start < n and text[v_start] == "[":
                    rlen = _try_redacted_balanced_len(low, v_start, n)
                    if rlen > 0 and (
                        v_start + rlen >= n
                        or text[v_start + rlen] in " \t,\"';\n])}"
                        or low.startswith("%09", v_start + rlen)
                    ):
                        v_end = v_start + rlen
                        val_is_red = True
                        val_is_bare = low[v_start:v_end] == "[redacted]"
                if not val_is_red:
                    vm = _AWS4_VAL_RE.match(text, v_start)
                    if not vm:
                        break
                    v_end = vm.end()
                saw_kv = True
                last_end = v_end
                scan = v_end
                if val_is_red:
                    red_count = 1
                    had_smug = False
                    while scan < n:
                        sp = _skip_aws4_ws(text, low, scan, n)
                        if sp == scan or sp >= n or text[sp] in ",\"';\n])}":
                            break
                        if text[sp] == "[":
                            rlen2 = _try_redacted_balanced_len(low, sp, n)
                            if rlen2 > 0 and (
                                sp + rlen2 >= n
                                or text[sp + rlen2] in " \t,\"';\n])}"
                                or low.startswith("%09", sp + rlen2)
                            ):
                                red_count += 1
                                scan = sp + rlen2
                                last_end = scan
                                continue
                        if _AWS4_KV_RE.match(text, sp):
                            scan = sp
                            break
                        tm = _AWS4_PLAIN_TOK_RE.match(text, sp)
                        if not tm:
                            break
                        nxt_raw = tm.group(0)
                        if red_count == 1 and val_is_bare and not had_smug:
                            if not _looks_like_smuggled_secret(nxt_raw):
                                break
                        elif _is_chained_stop_tok(nxt_raw):
                            break
                        had_smug = True
                        scan = tm.end()
                        last_end = scan
                sp = _skip_aws4_ws(text, low, scan, n)
                if sp < n and text[sp] == ",":
                    sp2 = _skip_aws4_ws(text, low, sp + 1, n)
                    if _AWS4_KV_RE.match(text, sp2) or (sp2 < n and text[sp2] == "[" and _try_redacted_balanced_len(low, sp2, n) > 0):
                        scan = sp2
                        continue
                    break
                if sp > scan and _AWS4_KV_RE.match(text, sp):
                    scan = sp
                    continue
                break
            if scan < n and text[scan] == "[":
                rlen = _try_redacted_balanced_len(low, scan, n)
                if rlen > 0:
                    r_end = scan + rlen
                    sp = _skip_aws4_ws(text, low, r_end, n)
                    if sp < n and text[sp] == ",":
                        sp2 = _skip_aws4_ws(text, low, sp + 1, n)
                        if sp2 > r_end:
                            scan = sp2
                            continue
                    if sp > r_end and _AWS4_KV_RE.match(text, sp):
                        scan = sp
                        continue
                    if saw_kv:
                        last_end = r_end
                    break
            if not saw_kv:
                om = _AWS4_PLAIN_TOK_RE.match(text, scan)
                if (
                    om
                    and "=" not in om.group(0).rstrip("=")
                    and not _AWS4_KV_RE.fullmatch(om.group(0))
                ):
                    sp = _skip_aws4_ws(text, low, om.end(), n)
                    if sp < n and text[sp] == ",":
                        sp2 = _skip_aws4_ws(text, low, sp + 1, n)
                        if _AWS4_KV_RE.match(text, sp2):
                            scan = sp2
                            continue
            break
        if saw_kv and text[val_start:last_end] != "[REDACTED]":
            out.append(text[pos:val_start])
            out.append("[REDACTED]")
            pos = last_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _auth_scheme_repl(m: re.Match[str]) -> str:
    scheme, sep, val = m.group(1), m.group(2), m.group(3)
    if val.lower() in _AUTH_PROSE_STOPWORDS:
        return m.group(0)
    return f"{scheme}{sep}[REDACTED]"


def _peek_raw_auth_tok(text: str, pos: int, n: int) -> tuple[str, int]:
    if pos >= n:
        return "", pos
    opened = text[pos] == "("
    tok_s = pos + 1 if opened else pos
    tm = _AUTH_SCHEME_RAW_TOK_RE.match(text, tok_s)
    if not tm:
        return "", pos
    tok = tm.group(0)
    tok_end = tm.end()
    if opened and tok_end < n and text[tok_end] == ")":
        tok_end += 1
    return tok, tok_end


def _redact_auth_scheme_raw(text: str, low: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _AUTH_SCHEME_HEAD_RE.finditer(text):
        if m.start() < pos:
            continue
        scan = m.end()
        if scan >= n or text[scan] != "[":
            continue
        rlen, _ = _try_redacted_prefix_len(low, scan, n)
        if not rlen:
            continue
        first_low = low[scan:scan + rlen]
        is_bare = first_low == "[redacted]"
        red_count = 1
        saw_multi = not is_bare
        saw_slash = False
        had_smuggled = False
        needs_replace = saw_multi
        last_end = scan + rlen
        while last_end < n:
            sp = last_end
            while sp < n and text[sp] in " \t":
                sp += 1
            sl_s = sp
            while sl_s < n and text[sl_s] == "/":
                sl_s += 1
            saw_sl_here = sl_s > sp
            if saw_sl_here:
                sp = sl_s
                while sp < n and text[sp] in " \t":
                    sp += 1
            if sp >= n:
                break
            if text[sp] == "[":
                rlen2, _ = _try_redacted_prefix_len(low, sp, n)
                if rlen2 > 0:
                    red_count += 1
                    if saw_sl_here:
                        saw_slash = True
                    needs_replace = True
                    last_end = sp + rlen2
                    continue
            if sp == last_end and not saw_sl_here:
                if text[sp] in "\r\n\"'<>;,]}()":
                    break
                glued, g_end = _peek_raw_auth_tok(text, sp, n)
                if not glued:
                    break
                glued_core = glued.lower().rstrip(".,;:")
                if not glued_core or glued_core in _AUTH_PROSE_STOPWORDS:
                    break
                needs_replace = True
                had_smuggled = True
                last_end = g_end
                continue
            tok, tok_end = _peek_raw_auth_tok(text, sp, n)
            if not tok:
                break
            tok_low = tok.lower()
            if tok_low in _AUTH_SCHEME_KEYWORDS:
                v_start = tok_end
                while v_start < n and text[v_start] in " \t":
                    v_start += 1
                if v_start > tok_end and v_start < n:
                    if text[v_start] == "[":
                        vrlen, _ = _try_redacted_prefix_len(low, v_start, n)
                        if vrlen > 0:
                            red_count += 1
                            needs_replace = True
                            last_end = v_start + vrlen
                            continue
                    v_tok, v_end = _peek_raw_auth_tok(text, v_start, n)
                    if v_tok and not _is_chained_stop_tok(v_tok):
                        needs_replace = True
                        had_smuggled = True
                        last_end = v_end
                        continue
                break
            if had_smuggled:
                if _is_chained_stop_tok(tok) or not _looks_like_smuggled_secret(tok):
                    break
                needs_replace = True
                last_end = tok_end
                continue
            if red_count == 1 and is_bare and not saw_multi and not saw_slash and not saw_sl_here:
                if not _looks_like_smuggled_secret(tok):
                    break
                needs_replace = True
                had_smuggled = True
                last_end = tok_end
                continue
            if _is_chained_stop_tok(tok):
                break
            needs_replace = True
            had_smuggled = True
            last_end = tok_end
        if needs_replace:
            out.append(text[pos:scan])
            out.append("[REDACTED]")
            pos = last_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _is_enc_auth_left_ok(low: str, start: int) -> bool:
    if start == 0:
        return True
    prev = low[start - 1]
    if not (prev.isalnum() or prev in "_-"):
        return True
    if start >= 3 and low[start - 3] == "%" and low[start - 2:start] in (
        "20", "22", "23", "26", "27", "3b", "3d", "3f", "0a", "0d",
    ):
        return True
    if start >= 5 and low[start - 5:start - 2] == "%25" and low[start - 2:start] in (
        "20", "22", "23", "26", "27", "3b", "3d", "3f", "0a", "0d",
    ):
        return True
    return False


def _skip_enc_ws(text: str, low: str, pos: int, n: int) -> int:
    while pos < n:
        ch = text[pos]
        if ch in " \t":
            pos += 1
        elif low.startswith("%20", pos):
            pos += 3
        elif low.startswith("%2520", pos):
            pos += 5
        else:
            break
    return pos


def _skip_enc_opt_slash(text: str, low: str, pos: int, n: int) -> tuple[int, bool]:
    saw = False
    while pos < n:
        if text[pos] == "/":
            saw = True
            pos += 1
        elif low.startswith("%2f", pos):
            saw = True
            pos += 3
        elif low.startswith("%252f", pos):
            saw = True
            pos += 5
        else:
            break
    if saw:
        pos = _skip_enc_ws(text, low, pos, n)
    return pos, saw


def _peek_enc_tok(text: str, low: str, pos: int, n: int, end_re: re.Pattern[str]) -> int:
    scan = pos
    while scan < n:
        tm = end_re.search(text, scan, n)
        if not tm:
            return n
        scan = tm.start()
        if text[scan] != "%":
            return scan
        l5 = low[scan:scan + 5]
        if l5.startswith(("%20", "%26", "%3b", "%23", "%3f", "%22", "%27", "%0a", "%0d")):
            return scan
        if l5 in ("%2520", "%2526", "%253b", "%2523", "%253f", "%2522", "%2527", "%250a", "%250d"):
            return scan
        scan += 1
    return scan


def _redact_auth_scheme_enc(text: str, low: str, enc_level: int) -> str:
    head_re = _AUTH_SCHEME_ENC1_HEAD_RE if enc_level == 1 else _AUTH_SCHEME_ENC2_HEAD_RE
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in head_re.finditer(text):
        if m.start() < pos or not _is_enc_auth_left_ok(low, m.start()):
            continue
        scan = m.end()
        if scan >= n:
            break
        rlen, _ = _try_redacted_prefix_len(low, scan, n)
        red_count = 0
        is_bare = False
        saw_multi = False
        saw_slash = False
        had_smuggled = False
        needs_replace = False
        last_end = scan
        if rlen > 0:
            first_low = low[scan:scan + rlen]
            is_bare = first_low in ("[redacted]", "%5bredacted%5d", "%255bredacted%255d")
            red_count = 1
            saw_multi = not is_bare
            needs_replace = saw_multi
            last_end = scan + rlen
        else:
            tok_end = _peek_enc_tok(text, low, scan, n, _ENC_AUTH_TOK_END_RE)
            if tok_end == scan:
                continue
            tok_low = low[scan:tok_end]
            if tok_low in _AUTH_PROSE_STOPWORDS:
                continue
            if tok_low in _AUTH_SCHEME_KEYWORDS:
                v_start = _skip_enc_ws(text, low, tok_end, n)
                v_end = _peek_enc_tok(text, low, v_start, n, _ENC_AUTH_TOK_END_RE)
                if v_start > tok_end and v_end > v_start and not _is_chained_stop_tok_enc(text[v_start:v_end]):
                    last_end = v_end
                    needs_replace = True
                    had_smuggled = True
                else:
                    continue
            else:
                last_end = tok_end
                needs_replace = True
                had_smuggled = True
        while last_end < n:
            sp = _skip_enc_ws(text, low, last_end, n)
            if sp == last_end:
                rlen2, _ = _try_redacted_prefix_len(low, sp, n)
                if rlen2 > 0:
                    red_count += 1
                    needs_replace = True
                    last_end = sp + rlen2
                    continue
                break
            sp_sl, saw_sl_here = _skip_enc_opt_slash(text, low, sp, n)
            if sp_sl >= n:
                break
            rlen2, _ = _try_redacted_prefix_len(low, sp_sl, n)
            if rlen2 > 0:
                red_count += 1
                if saw_sl_here:
                    saw_slash = True
                needs_replace = True
                last_end = sp_sl + rlen2
                continue
            nxt_end = _peek_enc_tok(text, low, sp_sl, n, _ENC_AUTH_TOK_END_RE)
            if nxt_end == sp_sl:
                break
            nxt_raw = text[sp_sl:nxt_end]
            nxt_low = low[sp_sl:nxt_end]
            if nxt_low in _AUTH_SCHEME_KEYWORDS:
                v_start = _skip_enc_ws(text, low, nxt_end, n)
                if v_start > nxt_end and v_start < n:
                    v_end = _peek_enc_tok(text, low, v_start, n, _ENC_AUTH_TOK_END_RE)
                    if v_end > v_start:
                        if _try_redacted_prefix_len(low, v_start, n)[0] == v_end - v_start:
                            red_count += 1
                            needs_replace = True
                            last_end = v_end
                            continue
                        if not _is_chained_stop_tok_enc(text[v_start:v_end]):
                            needs_replace = True
                            had_smuggled = True
                            last_end = v_end
                            continue
                break
            if had_smuggled:
                if _is_chained_stop_tok_enc(nxt_raw) or not _looks_like_smuggled_secret(nxt_raw):
                    break
                needs_replace = True
                last_end = nxt_end
                continue
            if red_count == 1 and is_bare and not saw_multi and not saw_slash and not saw_sl_here:
                if _is_chained_stop_tok_enc(nxt_raw) or not _looks_like_smuggled_secret(nxt_raw):
                    break
                needs_replace = True
                had_smuggled = True
                last_end = nxt_end
                continue
            if _is_chained_stop_tok_enc(nxt_raw):
                break
            needs_replace = True
            had_smuggled = True
            last_end = nxt_end
        if needs_replace:
            out.append(text[pos:scan])
            out.append("[REDACTED]")
            pos = last_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _hdr_unquoted_repl(m: re.Match[str]) -> str:
    head, ws, rest = m.group(1), m.group(2), m.group(3)
    scan_r = rest
    if not scan_r.startswith("["):
        sm = _AUTH_SCHEME_HEAD_RE.match(scan_r)
        if sm and sm.end() < len(scan_r) and scan_r[sm.end()] == "[":
            scan_r = scan_r[sm.end():]
    if scan_r.startswith("["):
        low_r = scan_r.lower()
        n = len(scan_r)
        rlen, _ = _try_redacted_prefix_len(low_r, 0, n)
        if rlen > 0:
            end = rlen
            while end < n:
                sp = end
                while sp < n and scan_r[sp] in " \t":
                    sp += 1
                if sp >= n:
                    end = n
                    break
                rlen2, _ = _try_redacted_prefix_len(low_r, sp, n)
                if rlen2 > 0:
                    end = sp + rlen2
                    continue
                if sp > end:
                    trailing = scan_r[sp:]
                    parts = trailing.split()
                    if parts and all(
                        (
                            t.lower().rstrip(".,;:") in _AUTH_PROSE_STOPWORDS
                            or _is_cli_flag_tok(t.rstrip(".,;:"))
                            or t.lower().startswith(("http://", "https://"))
                            or _is_non_secret_kv(t.rstrip(".,;:"))
                        )
                        for t in parts
                    ):
                        gap = scan_r[end:sp]
                        return f"{head}{ws}[REDACTED]{gap}{trailing}"
                break
    return f"{head}{ws}[REDACTED]"


def _nocolon_unquoted_repl(m: re.Match[str]) -> str:
    head = m.group(1)
    red_chain = m.group(2)
    if red_chain is None:
        return f"{head}[REDACTED]"
    gap = m.group(3)
    after_red = m.group(4)
    if gap is None or after_red is None:
        return f"{head}[REDACTED]"
    if after_red.lower().startswith("[redacted]") and not _CURL_REDACTED_TOK_RE.fullmatch(after_red):
        return f"{head}[REDACTED]"
    if _is_single_bare_red_prefix(red_chain + gap):
        if not _looks_like_smuggled_secret(after_red):
            return f"{head}[REDACTED]{gap}{after_red}"
        return f"{head}[REDACTED]"
    if _is_chained_stop_tok(after_red):
        return f"{head}[REDACTED]{gap}{after_red}"
    return f"{head}[REDACTED]"


def _skip_param_ws(text: str, low: str, pos: int, n: int, *, allow_pct: bool) -> int:
    while pos < n:
        ch = text[pos]
        if ch in " \t":
            pos += 1
        elif allow_pct and low.startswith("%20", pos):
            pos += 3
        elif allow_pct and low.startswith("%2520", pos):
            pos += 5
        else:
            break
    return pos


def _is_eq_before_val(
    text: str,
    low: str,
    nxt_raw: str,
    nxt_low: str,
    nxt_end: int,
    n: int,
    *,
    allow_pct: bool,
) -> bool:
    if nxt_end >= n:
        return False
    if not (nxt_raw.endswith("=") or (allow_pct and nxt_low.endswith(("%3d", "%253d")))):
        return False
    if _try_redacted_prefix_len(low, nxt_end, n)[0] > 0:
        return True
    ch = text[nxt_end]
    if ch in ('"', "'"):
        return _match_quoted_value_end(text, nxt_end, n) > nxt_end
    if allow_pct and (low.startswith(("%22", "%27"), nxt_end) or low.startswith(("%2522", "%2527"), nxt_end)):
        return True
    return False


def _consume_secret_red_chain(
    text: str,
    low: str,
    scan: int,
    n: int,
    *,
    allow_pct: bool,
    saw_lead_slash: bool,
    stop_chars: str,
    end_re: re.Pattern[str] | None,
) -> int:
    red_count = 0
    first_low = ""
    saw_multi = False
    saw_slash = saw_lead_slash
    had_smuggled = False
    last_end = scan
    while scan < n:
        rlen, _ = _try_redacted_prefix_len(low, scan, n)
        if not rlen:
            break
        rtok_low = low[scan:scan + rlen]
        red_count += 1
        if red_count == 1:
            first_low = rtok_low
        if rtok_low not in ("[redacted]", "%5bredacted%5d", "%255bredacted%255d"):
            saw_multi = True
        last_end = scan + rlen
        while last_end < n:
            sp = _skip_param_ws(text, low, last_end, n, allow_pct=allow_pct)
            had_ws = sp > last_end
            if allow_pct:
                sp_sl, saw_sl_here = _skip_enc_opt_slash(text, low, sp, n)
            else:
                sl_s = sp
                while sl_s < n and text[sl_s] == "/":
                    sl_s += 1
                saw_sl_here = sl_s > sp
                sp_sl = sl_s
                if saw_sl_here:
                    while sp_sl < n and text[sp_sl] in " \t":
                        sp_sl += 1
            if sp_sl >= n:
                break
            if not had_ws and not saw_sl_here:
                if text[sp_sl] in stop_chars:
                    break
                rlen2, _ = _try_redacted_prefix_len(low, sp_sl, n)
                if rlen2 > 0:
                    scan = sp_sl
                    break
                nxt_end = _peek_enc_tok(text, low, sp_sl, n, end_re) if (allow_pct and end_re is not None) else sp_sl
                if not allow_pct or end_re is None:
                    while nxt_end < n and text[nxt_end] not in stop_chars:
                        nxt_end += 1
                if nxt_end > sp_sl:
                    last_end = nxt_end
                break
            if text[sp_sl] in stop_chars:
                break
            rlen2, _ = _try_redacted_prefix_len(low, sp_sl, n)
            if rlen2 > 0:
                if saw_sl_here:
                    saw_slash = True
                scan = sp_sl
                break
            if allow_pct and end_re is not None:
                nxt_end = _peek_enc_tok(text, low, sp_sl, n, end_re)
            else:
                nxt_end = sp_sl
                while nxt_end < n and text[nxt_end] not in stop_chars:
                    nxt_end += 1
            if nxt_end == sp_sl:
                break
            nxt_raw = text[sp_sl:nxt_end]
            nxt_low = low[sp_sl:nxt_end]
            stop_fn = _is_chained_stop_tok_enc if allow_pct else _is_chained_stop_tok
            if nxt_low in _AUTH_SCHEME_KEYWORDS:
                v_start = _skip_param_ws(text, low, nxt_end, n, allow_pct=allow_pct)
                if v_start > nxt_end and v_start < n and text[v_start] not in stop_chars:
                    vrlen = _try_redacted_balanced_len(low, v_start, n) if text[v_start] == "[" else 0
                    if not vrlen:
                        vrlen, _ = _try_redacted_prefix_len(low, v_start, n)
                    if vrlen > 0:
                        red_count += 1
                        if saw_sl_here:
                            saw_slash = True
                        last_end = v_start + vrlen
                        continue
                    if allow_pct and end_re is not None:
                        v_end = _peek_enc_tok(text, low, v_start, n, end_re)
                    else:
                        v_end = v_start
                        while v_end < n and text[v_end] not in stop_chars:
                            v_end += 1
                    if v_end > v_start:
                        if not stop_fn(text[v_start:v_end]):
                            had_smuggled = True
                            last_end = v_end
                            continue
                break
            if _is_eq_before_val(text, low, nxt_raw, nxt_low, nxt_end, n, allow_pct=allow_pct):
                break
            if had_smuggled:
                if stop_fn(nxt_raw) or not _looks_like_smuggled_secret(nxt_raw):
                    break
                last_end = nxt_end
                continue
            is_single_bare = (
                red_count == 1
                and not saw_multi
                and not saw_slash
                and not saw_sl_here
                and first_low in ("[redacted]", "%5bredacted%5d", "%255bredacted%255d")
            )
            if is_single_bare:
                if stop_fn(nxt_raw) or not _looks_like_smuggled_secret(nxt_raw):
                    break
                had_smuggled = True
                last_end = nxt_end
                continue
            if stop_fn(nxt_raw):
                break
            had_smuggled = True
            last_end = nxt_end
        else:
            break
        if scan < last_end:
            break
    return last_end


def _match_quoted_value_end(text: str, start: int, n: int) -> int:
    q = text[start]
    i = start + 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            return -1
        if ch == "\\" and i + 1 < n:
            if text[i + 1] == "\n":
                return -1
            i += 2
            continue
        if ch == q:
            return i + 1
        i += 1
    return -1


def _redact_secret_param_raw(text: str, low: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    stop_chars = " \t\r\n\"'<>&#;"
    for m in _SECRET_PARAM_RAW_HEAD_RE.finditer(text):
        if m.start() < pos:
            continue
        val_start = m.end()
        scan = _skip_param_ws(text, low, val_start, n, allow_pct=True)
        scan, saw_lead_slash = _skip_enc_opt_slash(text, low, scan, n)
        if scan < n and text[scan] in ('"', "'"):
            q_end = _match_quoted_value_end(text, scan, n)
            if q_end > scan:
                repl = '"[REDACTED]"' if text[scan] == '"' else "'[REDACTED]'"
                if text[val_start:q_end] != repl:
                    out.append(text[pos:val_start])
                    out.append(repl)
                    pos = q_end
                continue
        if scan < n and _try_redacted_prefix_len(low, scan, n)[0] > 0:
            last_end = _consume_secret_red_chain(
                text,
                low,
                scan,
                n,
                allow_pct=True,
                saw_lead_slash=saw_lead_slash,
                stop_chars=stop_chars,
                end_re=_PARAM_RAW_TOK_END_RE,
            )
            if text[val_start:last_end] != "[REDACTED]":
                out.append(text[pos:val_start])
                out.append("[REDACTED]")
                pos = last_end
            continue
        tok_end = scan
        while tok_end < n and text[tok_end] not in stop_chars:
            tok_end += 1
        if tok_end > val_start and text[val_start:tok_end] != "[REDACTED]":
            out.append(text[pos:val_start])
            out.append("[REDACTED]")
            pos = tok_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_secret_param_enc(text: str, low: str, enc_level: int) -> str:
    head_re = _SECRET_PARAM_ENC1_HEAD_RE if enc_level == 1 else _SECRET_PARAM_ENC2_HEAD_RE
    n = len(text)
    out: list[str] = []
    pos = 0
    stop_chars = " \t\r\n\"'<>&#;"
    for m in head_re.finditer(text):
        if m.start() < pos:
            continue
        val_start = m.end()
        scan = _skip_param_ws(text, low, val_start, n, allow_pct=True)
        scan, saw_lead_slash = _skip_enc_opt_slash(text, low, scan, n)
        if scan < n and _try_redacted_prefix_len(low, scan, n)[0] > 0:
            last_end = _consume_secret_red_chain(
                text,
                low,
                scan,
                n,
                allow_pct=True,
                saw_lead_slash=saw_lead_slash,
                stop_chars=stop_chars,
                end_re=_PARAM_RAW_TOK_END_RE,
            )
            if text[val_start:last_end] != "[REDACTED]":
                out.append(text[pos:val_start])
                out.append("[REDACTED]")
                pos = last_end
            continue
        tok_end = _peek_enc_tok(text, low, scan, n, _PARAM_RAW_TOK_END_RE)
        if tok_end > val_start and text[val_start:tok_end] != "[REDACTED]":
            out.append(text[pos:val_start])
            out.append("[REDACTED]")
            pos = tok_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_yaml_secret(text: str, low: str) -> str:
    n = len(text)
    out: list[str] = []
    pos = 0
    stop_chars = " \t\r\n\"',;}]"
    for m in _YAML_SECRET_HEAD_RE.finditer(text):
        if m.start() < pos:
            continue
        val_start = m.end()
        if val_start >= n:
            break
        if text[val_start] in ('"', "'"):
            q_end = _match_quoted_value_end(text, val_start, n)
            if q_end > val_start:
                repl = '"[REDACTED]"' if text[val_start] == '"' else "'[REDACTED]'"
                if text[val_start:q_end] != repl:
                    out.append(text[pos:val_start])
                    out.append(repl)
                    pos = q_end
                continue
        scan = val_start
        sl_s = scan
        while sl_s < n and text[sl_s] == "/":
            sl_s += 1
        saw_lead_slash = sl_s > scan
        scan = sl_s
        if saw_lead_slash:
            while scan < n and text[scan] in " \t":
                scan += 1
        if scan < n:
            sm = _YAML_AUTH_SCHEME_HEAD_RE.match(text, scan)
            if sm and sm.end() < n and _try_redacted_prefix_len(low, sm.end(), n)[0] > 0:
                scan = sm.end()
        if scan < n and _try_redacted_prefix_len(low, scan, n)[0] > 0:
            last_end = _consume_secret_red_chain(
                text,
                low,
                scan,
                n,
                allow_pct=False,
                saw_lead_slash=saw_lead_slash,
                stop_chars=stop_chars,
                end_re=None,
            )
            if text[val_start:last_end] != "[REDACTED]":
                out.append(text[pos:val_start])
                out.append("[REDACTED]")
                pos = last_end
            continue
        tok_end = scan
        while tok_end < n and text[tok_end] not in stop_chars:
            tok_end += 1
        if tok_end > val_start and text[val_start:tok_end] != "[REDACTED]":
            out.append(text[pos:val_start])
            out.append("[REDACTED]")
            pos = tok_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _is_enc_hdr_left_ok(low: str, start: int) -> bool:
    if start == 0:
        return True
    prev = low[start - 1]
    if not (prev.isalnum() or prev in "_-"):
        return True
    if start >= 3 and low[start - 3] == "%" and low[start - 2:start] in (
        "20", "22", "23", "26", "27", "3b", "3d", "3f", "0a", "0d",
    ):
        return True
    if start >= 5 and low[start - 5:start - 2] == "%25" and low[start - 2:start] in (
        "20", "22", "23", "26", "27", "3b", "3d", "3f", "0a", "0d",
    ):
        return True
    return False


def _is_enc_redacted_tok(low: str, start: int, end: int) -> bool:
    if end <= start:
        return False
    rlen, _ = _try_redacted_prefix_len(low, start, end)
    return rlen > 0 and rlen == end - start


def _peek_enc_hdr_tok(text: str, low: str, pos: int, n: int) -> int:
    scan = pos
    while scan < n:
        tm = _ENC_HDR_TOK_END_RE.search(text, scan, n)
        if not tm:
            return n
        scan = tm.start()
        if text[scan] != "%":
            return scan
        l5 = low[scan:scan + 5]
        if l5.startswith(("%20", "%26", "%23", "%3f", "%0a", "%0d", "%22", "%27")):
            return scan
        if l5 in ("%2520", "%2526", "%2523", "%253f", "%250a", "%250d", "%2522", "%2527"):
            return scan
        scan += 1
    return scan


def _redact_encoded_headers(text: str, low: str) -> str:
    """Redact 1x (`%3A`) and 2x (`%253A`) percent-encoded secret header values in O(N) time."""
    n = len(text)
    out: list[str] = []
    pos = 0
    bal_pos = 0
    bals = [0, 0, 0]
    for m in _ENC_HDR_START_RE.finditer(text):
        start = m.start()
        if start < pos or not _is_enc_hdr_left_ok(low, start):
            continue
        is_auth_hdr = low[start:m.start(2)] in ("authorization", "proxy-authorization")
        val_start = m.end()
        while val_start < n:
            ch = text[val_start]
            if ch in " \t+":
                val_start += 1
            elif low.startswith("%20", val_start):
                val_start += 3
            elif low.startswith("%2520", val_start):
                val_start += 5
            else:
                break
        if val_start >= n:
            break
        q_tok = ""
        if low.startswith("%2522", val_start):
            q_tok = "%2522"
        elif low.startswith("%2527", val_start):
            q_tok = "%2527"
        elif low.startswith("%22", val_start):
            q_tok = "%22"
        elif low.startswith("%27", val_start):
            q_tok = "%27"
        if q_tok:
            val_start += len(q_tok)
        is_digest = not q_tok and low.startswith("digest", val_start)
        scan = val_start
        seg_start = val_start
        saw_auth_scheme = False
        saw_red_after_scheme = False
        saw_multi_or_slash = False
        red_count = 0
        consumed_smug = False
        close_q_end = 0
        while scan < n:
            ch = text[scan]
            if ch in "\r\n\"'<>&#":
                break
            ws_kind = 0
            ws_step = 1
            if ch == " " or ch == "\t":
                ws_kind = 1
            elif ch == "%":
                l5 = low[scan:scan + 5]
                if q_tok and low.startswith(q_tok, scan):
                    close_q_end = scan + len(q_tok)
                    break
                if l5.startswith(("%26", "%23", "%3f", "%0a", "%0d")):
                    break
                if l5 in ("%2526", "%2523", "%253f", "%250a", "%250d"):
                    break
                if not q_tok and not is_digest:
                    if l5.startswith(("%22", "%27")) or l5 in ("%2522", "%2527"):
                        break
                    if l5.startswith("%20"):
                        ws_kind = 2
                        ws_step = 3
                    elif l5 == "%2520":
                        ws_kind = 2
                        ws_step = 5
            if ws_kind:
                if is_digest:
                    if ws_kind == 1:
                        break
                    scan += ws_step
                    continue
                if q_tok:
                    if ws_kind == 1:
                        if low[val_start:scan] in ("bearer", "basic", "token", "digest"):
                            while scan < n and text[scan] in " \t":
                                scan += 1
                            continue
                        break
                    scan += ws_step
                    continue
                seg_low = low[seg_start:scan]
                seg_is_scheme = seg_start == val_start and seg_low in _AUTH_SCHEME_KEYWORDS
                seg_is_red = scan > seg_start and _is_enc_redacted_tok(low, seg_start, scan)
                seg_is_slash = saw_red_after_scheme and seg_low in ("/", "//")
                if seg_is_scheme:
                    saw_auth_scheme = True
                    sp_end = _skip_enc_ws(text, low, scan, n)
                    scan = sp_end
                    seg_start = sp_end
                    continue
                if seg_is_red or seg_is_slash:
                    if seg_is_red:
                        red_count += 1
                        if seg_low not in ("[redacted]", "%5bredacted%5d", "%255bredacted%255d"):
                            saw_multi_or_slash = True
                    else:
                        saw_multi_or_slash = True
                    saw_red_after_scheme = True
                    sp_end = _skip_enc_ws(text, low, scan, n)
                    if sp_end >= n:
                        break
                    nxt_end = _peek_enc_hdr_tok(text, low, sp_end, n)
                    if nxt_end == sp_end:
                        break
                    nxt_raw = text[sp_end:nxt_end]
                    nxt_low = low[sp_end:nxt_end]
                    if _is_chained_stop_tok_enc(nxt_raw):
                        break
                    if _is_enc_redacted_tok(low, sp_end, nxt_end) or nxt_low in ("/", "//"):
                        scan = nxt_end
                        seg_start = sp_end
                        continue
                    if nxt_low in _AUTH_SCHEME_KEYWORDS:
                        v_start = _skip_enc_ws(text, low, nxt_end, n)
                        if v_start > nxt_end and v_start < n:
                            v_end = _peek_enc_hdr_tok(text, low, v_start, n)
                            if v_end > v_start:
                                if _is_enc_redacted_tok(low, v_start, v_end):
                                    red_count += 1
                                    scan = v_end
                                    seg_start = v_start
                                    continue
                                if not _is_chained_stop_tok_enc(text[v_start:v_end]):
                                    scan = v_end
                                    seg_start = v_start
                                    consumed_smug = True
                                    continue
                        break
                    is_single_bare = (
                        seg_is_red
                        and not seg_is_slash
                        and not saw_multi_or_slash
                        and red_count == 1
                        and seg_low in ("[redacted]", "%5bredacted%5d", "%255bredacted%255d")
                    )
                    if is_single_bare and not _looks_like_smuggled_secret(nxt_raw):
                        break
                    scan = nxt_end
                    seg_start = sp_end
                    consumed_smug = True
                    continue
                if consumed_smug:
                    sp_end = _skip_enc_ws(text, low, scan, n)
                    if sp_end >= n:
                        break
                    nxt_end = _peek_enc_hdr_tok(text, low, sp_end, n)
                    if nxt_end == sp_end:
                        break
                    nxt_raw = text[sp_end:nxt_end]
                    nxt_low = low[sp_end:nxt_end]
                    if _is_enc_redacted_tok(low, sp_end, nxt_end) or nxt_low in ("/", "//"):
                        scan = nxt_end
                        seg_start = sp_end
                        continue
                    if nxt_low in _AUTH_SCHEME_KEYWORDS:
                        v_start = _skip_enc_ws(text, low, nxt_end, n)
                        if v_start > nxt_end and v_start < n:
                            v_end = _peek_enc_hdr_tok(text, low, v_start, n)
                            if v_end > v_start:
                                if _is_enc_redacted_tok(low, v_start, v_end):
                                    red_count += 1
                                    scan = v_end
                                    seg_start = v_start
                                    continue
                                if not _is_chained_stop_tok_enc(text[v_start:v_end]):
                                    scan = v_end
                                    seg_start = v_start
                                    continue
                        break
                    if not _is_chained_stop_tok_enc(nxt_raw) and _looks_like_smuggled_secret(nxt_raw):
                        scan = nxt_end
                        seg_start = sp_end
                        continue
                    break
                if ws_kind == 1:
                    break
                sp_end = scan
                while sp_end < n:
                    if low.startswith("%20", sp_end):
                        sp_end += 3
                    elif low.startswith("%2520", sp_end):
                        sp_end += 5
                    else:
                        break
                if is_auth_hdr and saw_auth_scheme:
                    if sp_end >= n:
                        break
                    nxt_end = _peek_enc_hdr_tok(text, low, sp_end, n)
                    if nxt_end == sp_end:
                        break
                    nxt_raw = text[sp_end:nxt_end]
                    nxt_low = low[sp_end:nxt_end]
                    if nxt_low in _AUTH_SCHEME_KEYWORDS:
                        v_start = _skip_enc_ws(text, low, nxt_end, n)
                        if v_start > nxt_end and v_start < n:
                            v_end = _peek_enc_hdr_tok(text, low, v_start, n)
                            if v_end > v_start and (
                                _is_enc_redacted_tok(low, v_start, v_end)
                                or not _is_chained_stop_tok_enc(text[v_start:v_end])
                            ):
                                scan = v_end
                                seg_start = v_start
                                consumed_smug = True
                                continue
                        break
                    if not (
                        _is_enc_redacted_tok(low, sp_end, nxt_end)
                        or nxt_low in ("/", "//")
                        or _looks_like_smuggled_secret(nxt_raw)
                    ):
                        break
                scan = sp_end
                seg_start = sp_end
                continue
            scan += 1
        if scan == val_start and not close_q_end:
            continue
        if not q_tok and not is_digest:
            if bal_pos < val_start:
                _update_delim_bal(text, bal_pos, val_start, bals)
                bal_pos = val_start
            raw_val = text[val_start:scan]
            b_rem, p_rem, c_rem = bals
            diff_b = (raw_val.count("]") - raw_val.count("[")) if (b_rem > 0 and "]" in raw_val) else 0
            diff_p = (raw_val.count(")") - raw_val.count("(")) if (p_rem > 0 and ")" in raw_val) else 0
            diff_c = (raw_val.count("}") - raw_val.count("{")) if (c_rem > 0 and "}" in raw_val) else 0
            while scan > val_start + 1:
                tc = text[scan - 1]
                if tc == "]" and b_rem > 0 and diff_b > 0:
                    scan -= 1
                    b_rem -= 1
                    diff_b -= 1
                    continue
                if tc == ")" and p_rem > 0 and diff_p > 0:
                    scan -= 1
                    p_rem -= 1
                    diff_p -= 1
                    continue
                if tc == "}" and c_rem > 0 and diff_c > 0:
                    scan -= 1
                    c_rem -= 1
                    diff_c -= 1
                    continue
                break
        val = text[val_start:scan]
        if not q_tok and val in (
            "[REDACTED]",
            "%5BREDACTED%5D",
            "%5bredacted%5d",
            "%255BREDACTED%255D",
            "%255bredacted%255d",
        ):
            continue
        if q_tok and close_q_end and val == "[REDACTED]":
            continue
        out.append(text[pos:val_start])
        out.append("[REDACTED]")
        if close_q_end:
            out.append(text[scan:close_q_end])
            pos = close_q_end
        else:
            pos = scan
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_json_esc_kv(text: str) -> str:
    if '\\"' not in text and "\\'" not in text:
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    for m in _JSON_ESC_SECRET_START_RE.finditer(text):
        if m.start() < pos:
            continue
        if not _IS_SECRET_KEY_RE.fullmatch(m.group("key")):
            continue
        bs = m.group("bs")
        q_ch = m.group("q")
        bs_len = len(bs)
        val_start = m.end()
        line_end = text.find("\n", val_start)
        if line_end < 0:
            line_end = n
        scan = val_start
        close_q = -1
        while scan < line_end:
            q_pos = text.find(q_ch, scan, line_end)
            if q_pos < 0:
                break
            b_start = q_pos
            while b_start > val_start and text[b_start - 1] == "\\":
                b_start -= 1
            bcount = q_pos - b_start
            is_close = (
                (bcount == 1 or (bcount > 1 and (bcount - 1) % 4 == 0))
                if bs_len == 1
                else (bcount == bs_len or (bcount > bs_len and (bcount - bs_len) % (2 * bs_len) == 0))
            )
            if is_close:
                close_q = q_pos
                break
            scan = q_pos + 1
        out.append(text[pos:val_start])
        out.append("[REDACTED]")
        if close_q >= 0:
            out.append(bs)
            out.append(q_ch)
            pos = close_q + 1
        else:
            pos = line_end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _secret_param_raw_repl(m: re.Match[str]) -> str:
    after_eq = m.group(0)[m.end(3) - m.start(0):].lstrip(" \t")
    if len(after_eq) >= 2 and after_eq[0] == '"' and after_eq[-1] == '"':
        return f'{m.group(1)}{m.group(2)}{m.group(3)}"[REDACTED]"'
    if len(after_eq) >= 2 and after_eq[0] == "'" and after_eq[-1] == "'":
        return f"{m.group(1)}{m.group(2)}{m.group(3)}'[REDACTED]'"
    return f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED]"


def _sanitize_single_line_passes(text: str, *, depth: int) -> str:
    s = text
    has_colon = ":" in s
    low_s = s.lower()
    if "/webhooks/" in low_s:
        s = _DISCORD_WEBHOOK_RE.sub(r"\1[REDACTED]", s)
    if "hooks.slack" in low_s:
        s = _SLACK_WEBHOOK_RE.sub(r"\1[REDACTED]", s)

    if s is not text:
        low_s = s.lower()
        has_colon = ":" in s
    has_dquote = '"' in s
    has_squote = "'" in s

    # Headers (colon forms, 1x/2x pct-encoded colon forms, then no-colon API-key forms).
    if has_colon and _HAS_HDR_WORD_RE.search(low_s):
        if has_dquote:
            s = _HDR_DQ_NAME_RE.sub(r'\1[REDACTED]"', s)
        if has_squote:
            s = _HDR_SQ_NAME_RE.sub(r"\1[REDACTED]'", s)
        if has_dquote:
            s = _HDR_IN_DQ_RE.sub(r'\1[REDACTED]"', s)
        if has_squote:
            s = _HDR_IN_SQ_RE.sub(r"\1[REDACTED]'", s)
        s = _HDR_UNQUOTED_RE.sub(_hdr_unquoted_repl, s)
        low_s = s.lower()
    if "%" in s and ("%3a" in low_s or "%253a" in low_s) and _HAS_HDR_WORD_RE.search(low_s):
        s_enc_hdr = _redact_encoded_headers(s, low_s)
        if s_enc_hdr is not s:
            s = s_enc_hdr
            low_s = s.lower()
    if _HAS_NOCOLON_WORD_RE.search(low_s):
        if has_dquote:
            s = _NOCOLON_DQ_RE.sub(r'\1[REDACTED]"', s)
        if has_squote:
            s = _NOCOLON_SQ_RE.sub(r"\1[REDACTED]'", s)
        s = _NOCOLON_UNQUOTED_RE.sub(_nocolon_unquoted_repl, s)

    # CLI secret flags (preserving trailing URLs after curl -u / -U / --oauth2-bearer).
    if "--" in s:
        def _cli_long_repl(m: re.Match[str]) -> str:
            flag, raw_sep, red_prefix, val = m.group(1), m.group(2), m.group(3), m.group(4)
            sep = "=" if raw_sep.startswith("=") else " "
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                return f'{flag}{sep}"[REDACTED]"'
            if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
                return f"{flag}{sep}'[REDACTED]'"
            stripped = val.rstrip(",;.")
            trail = val[len(stripped):] if (stripped and len(stripped) < len(val)) else ""
            if red_prefix and val[0] != "[":
                gap = red_prefix[len(red_prefix.rstrip(" \t")):]
                if gap:
                    target = stripped or val
                    is_single_bare = "/" not in raw_sep and red_prefix.rstrip(" \t").lower() == "[redacted]"
                    if is_single_bare:
                        if not _looks_like_smuggled_secret(target):
                            return f"{flag}{sep}[REDACTED]{gap}{val}"
                    elif _is_chained_stop_tok(target):
                        return f"{flag}{sep}[REDACTED]{gap}{val}"
            return f"{flag}{sep}[REDACTED]{trail}"

        s = _CLI_LONG_FLAG_RE.sub(_cli_long_repl, s)
    if "-u" in s or "-U" in s:
        if has_colon:
            def _make_cli_u_repl(src: str) -> Callable[[re.Match[str]], str]:
                bals = [0, 0, 0]
                bal_pos = 0

                def _cli_u_repl(m: re.Match[str]) -> str:
                    nonlocal bal_pos
                    head = m.group(1) if len(m.groups()) == 2 else f"{m.group(1)}{m.group(2)}"
                    val = m.group(len(m.groups()))
                    val_start = m.start(len(m.groups()))
                    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                        return f'{head}"[REDACTED]"'
                    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
                        return f"{head}'[REDACTED]'"
                    if bal_pos < val_start:
                        _update_delim_bal(src, bal_pos, val_start, bals)
                        bal_pos = val_start
                    _stripped, trail = _strip_cli_u_trail(val, bals)
                    return f"{head}[REDACTED]{trail}"

                return _cli_u_repl

            s = _CLI_U_ATTACHED_RE.sub(_make_cli_u_repl(s), s)
            s = _CLI_U_COLON_RE.sub(_make_cli_u_repl(s), s)
        s = _redact_curl_u_flags(s)

    # RFC 7616 Digest, AWS4, and Bearer/Basic/Token (raw, smuggled tails, and 1x/2x pct-encoded).
    low_s = s.lower()
    if "digest" in low_s and "=" in s:
        s = _DIGEST_RE.sub(r"\1\2[REDACTED]", s)
    if "aws4-hmac-sha256" in low_s and "=" in s:
        s_aws4 = _redact_aws4(s, low_s)
        if s_aws4 is not s:
            s = s_aws4
            low_s = s.lower()
    if _HAS_AUTH_SCHEME_RE.search(low_s):
        s_auth = _AUTH_SCHEME_RE.sub(_auth_scheme_repl, s)
        if s_auth is not s:
            s = s_auth
            low_s = s.lower()
        if "redacted" in low_s:
            s_auth2 = _redact_auth_scheme_raw(s, low_s)
            if s_auth2 is not s:
                s = s_auth2
                low_s = s.lower()
    if "%" in s and _HAS_AUTH_SCHEME_ENC_RE.search(low_s):
        if "%20" in low_s:
            s_e1 = _redact_auth_scheme_enc(s, low_s, 1)
            if s_e1 is not s:
                s = s_e1
                low_s = s.lower()
        if "%2520" in low_s:
            s_e2 = _redact_auth_scheme_enc(s, low_s, 2)
            if s_e2 is not s:
                s = s_e2
                low_s = s.lower()

    # URI userinfo (raw, 1x, 2x pct-encoded, bare @/, slash-only pw, spaced/slashed [REDACTED] <S>@host) & bare userinfo.
    s = _redact_uri_userinfo(s)
    s = _redact_bare_userinfo(s)

    # Nested url=/redirect=/href= query values (bounded depth for 1x/2x pct-encoded inner queries).
    if depth < MAX_NESTED_URL_DEPTH and "%" in s and "=" in s:
        low_s = s.lower()
        if _HAS_NESTED_KEY_RE.search(low_s):
            def _nested_repl(m: re.Match[str]) -> str:
                pre, name, eq, val = m.group(1), m.group(2), m.group(3), m.group(4)
                if not _ENC_URL_INTERESTING_RE.search(val):
                    return m.group(0)
                decoded = unquote(val)
                if decoded == val:
                    return m.group(0)
                if ":" not in decoded and "?" not in decoded and "=" not in decoded and "@" not in decoded and "%" not in decoded:
                    return m.group(0)
                cleaned = _sanitize_single_line_passes(decoded, depth=depth + 1)
                if cleaned == decoded:
                    return m.group(0)
                return f"{pre}{name}{eq}{cleaned}"

            s = _NESTED_URL_PARAM_RE.sub(_nested_repl, s)

    # Query/param secrets (raw, 1x, 2x), JSON/escaped-JSON key/value secrets, and YAML secrets (never bare `key=val`).
    low_s = s.lower()
    has_param_word = bool(_HAS_PARAM_WORD_RE.search(low_s))
    has_red = "redacted" in low_s
    if has_param_word or "cookie" in low_s:
        if ":" in s:
            s = _redact_json_esc_kv(s)
            if has_param_word and ('"' in s):
                s = _JSON_SECRET_DQ_RE.sub(r'\1[REDACTED]"', s)
            if has_param_word and ("'" in s):
                s = _JSON_SECRET_SQ_RE.sub(r"\1[REDACTED]'", s)
    if has_param_word:
        if "=" in s:
            if has_red or "=/" in s or "= " in s or "=\t" in s:
                s_pr = _redact_secret_param_raw(s, low_s)
                if s_pr is not s:
                    s = s_pr
                    low_s = s.lower()
                    has_red = "redacted" in low_s
            else:
                s = _SECRET_PARAM_RAW_NORED_RE.sub(_secret_param_raw_repl, s)
                low_s = s.lower()
                has_red = "redacted" in low_s
        if "%" in s:
            if "%3d" in low_s:
                s_pe1 = _redact_secret_param_enc(s, low_s, 1)
                if s_pe1 is not s:
                    s = s_pe1
                    low_s = s.lower()
                    has_red = "redacted" in low_s
            if "%253d" in low_s:
                s_pe2 = _redact_secret_param_enc(s, low_s, 2)
                if s_pe2 is not s:
                    s = s_pe2
                    low_s = s.lower()
                    has_red = "redacted" in low_s
        if ":" in s:
            if has_red:
                s = _redact_yaml_secret(s, low_s)
            else:
                s = _YAML_SECRET_NORED_RE.sub(
                    lambda m: (
                        f'{m.group(1)}"[REDACTED]"'
                        if m.group(2) is not None
                        else (f"{m.group(1)}'[REDACTED]'" if m.group(3) is not None else f"{m.group(1)}[REDACTED]")
                    ),
                    s,
                )

    # Standalone smuggled `// [REDACTED] <S>`, `// [REDACTED]/<S>`, and `//=[REDACTED] <S>` tails (never `scheme://[REDACTED]/path`).
    if "//" in s and "redacted" in s.lower():
        def _smug_slash_repl(m: re.Match[str]) -> str:
            if m.start() > 0 and s[m.start() - 1] == ":":
                return m.group(0)
            return f"{m.group(1)}[REDACTED]"

        s = _SMUGGLED_SLASH_RE.sub(_smug_slash_repl, s)

    # Known token prefixes and base64 DER private keys (last-line defense).
    if any(tok in s for tok in ("_", "-", "AIza", "AKIA", "ASIA", "AROA", "AIDA", "AGPA", "ANPA", "ANVA", "AIPA", "ya29.", "eyJ")):
        s = _TOKEN_PREFIX_RE.sub("[REDACTED]", s)
    if any(pfx in s for pfx in ("MII", "MIG", "MIH", "MC4CAQ", "MEcCAQ", "MEYCAQ", "MHcCAQ", "MHQCAQ", "MHgCAQ")):
        s = _der_b64_sub_preserving_public_pem(s)
    return s


def sanitize_diagnostic(text: str) -> str:
    """Sanitize diagnostic/stderr/error text in O(N) time without leaking secrets or ANSI escapes."""
    raw = text if isinstance(text, str) else str(text)
    if not raw:
        return ""
    s = _strip_ansi_and_controls(raw)
    s = _redact_pem_and_ppk(s)
    return _sanitize_single_line_passes(s, depth=0)


def _format_diag_detail(raw: str, fallback: str) -> str:
    bounded = raw[:MAX_DIAG_PRE_SANITIZE_CHARS] if len(raw) > MAX_DIAG_PRE_SANITIZE_CHARS else raw
    cleaned = sanitize_diagnostic(bounded).replace("\n", " ").replace("\t", " ").strip()
    if not cleaned:
        return sanitize_diagnostic(fallback)[:MAX_DIAG_CHARS]
    return cleaned[:MAX_DIAG_CHARS]


def resolve_cache_dir(
    cache_dir: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    if cache_dir is not None:
        return _validate_path_str(str(cache_dir), "cache directory")
    src = os.environ if env is None else env
    raw = src.get(ENV_CACHE_DIR) or ""
    if raw and _has_ctrl_or_nul(raw):
        raise GhCacheError(f"invalid {ENV_CACHE_DIR}")
    raw_stripped = raw.strip()
    if raw_stripped:
        return _validate_path_str(raw_stripped, ENV_CACHE_DIR)
    home_raw = src.get("HOME") or str(Path.home())
    if _has_ctrl_or_nul(home_raw):
        raise GhCacheError("invalid HOME directory")
    home = Path(home_raw).expanduser()
    return home / ".local" / "state" / "djbclark-ade" / "gh-cache"


def _resolve_host(host: str | None, env: Mapping[str, str]) -> str:
    raw_val = host if host is not None else (env.get("GH_HOST") or "github.com")
    if not isinstance(raw_val, str) or _has_ctrl_or_nul(raw_val):
        raise GhCacheError("invalid GitHub host")
    raw = raw_val.strip().lower()
    if not raw:
        return "github.com"
    if len(raw) > 253 or not _HOST_SAFE_RE.fullmatch(raw):
        raise GhCacheError(f"invalid GitHub host: {sanitize_diagnostic(raw)[:64]!r}")
    return raw


def _open_safe_dir_fd(path: Path, *, root: Path | None = None, create: bool = False) -> int | None:
    """Open `path` as a non-symlink directory fd owned by the current user; optionally create (0700)."""
    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    if _has_ctrl_or_nul(str(path)) or (root is not None and _has_ctrl_or_nul(str(root))):
        return None
    use_dir_fd = os.open in os.supports_dir_fd
    try:
        if root is not None:
            try:
                rel = path.relative_to(root)
            except ValueError:
                rel = None
            if rel is not None:
                if root.is_symlink():
                    return None
                if create and not root.exists():
                    root.mkdir(parents=True, exist_ok=True, mode=0o700)
                try:
                    cur_fd = os.open(str(root), dir_flags)
                except OSError:
                    return None
                try:
                    st_root = os.fstat(cur_fd)
                    if not stat.S_ISDIR(st_root.st_mode) or not _check_owner(st_root):
                        os.close(cur_fd)
                        return None
                    if (st_root.st_mode & 0o777) != 0o700:
                        try:
                            os.fchmod(cur_fd, 0o700)
                        except OSError:
                            pass
                    for idx, part in enumerate(rel.parts):
                        if part in ("", ".", ".."):
                            os.close(cur_fd)
                            return None
                        if use_dir_fd:
                            if create:
                                try:
                                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                                except FileExistsError:
                                    pass
                            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                        else:
                            sub_path = root.joinpath(*rel.parts[: idx + 1])
                            if sub_path.is_symlink():
                                os.close(cur_fd)
                                return None
                            if create:
                                sub_path.mkdir(exist_ok=True, mode=0o700)
                            next_fd = os.open(str(sub_path), dir_flags)
                        os.close(cur_fd)
                        cur_fd = next_fd
                        st_sub = os.fstat(cur_fd)
                        if not stat.S_ISDIR(st_sub.st_mode) or not _check_owner(st_sub):
                            os.close(cur_fd)
                            return None
                        if (st_sub.st_mode & 0o777) != 0o700:
                            try:
                                os.fchmod(cur_fd, 0o700)
                            except OSError:
                                pass
                    return cur_fd
                except OSError:
                    try:
                        os.close(cur_fd)
                    except OSError:
                        pass
                    return None

        if path.is_symlink():
            return None
        if create and not path.exists():
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(str(path), dir_flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode) or not _check_owner(st):
                os.close(fd)
                return None
            if (st.st_mode & 0o777) != 0o700:
                try:
                    os.fchmod(fd, 0o700)
                except OSError:
                    pass
            return fd
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            return None
    except OSError:
        return None


def _ensure_safe_dir(path: Path, *, root: Path | None = None) -> bool:
    """Create `path` (0700) and verify neither `root` nor any component from `root` to `path` is a symlink."""
    fd = _open_safe_dir_fd(path, root=root, create=True)
    if fd is None:
        return False
    try:
        os.close(fd)
    except OSError:
        pass
    return True


def _read_bytes_safe(
    path: Path,
    max_bytes: int,
    *,
    root: Path | None = None,
    require_single_link: bool = True,
    check_owner: bool = False,
) -> bytes | None:
    """Read a regular non-symlink file with bounded size; return None on any error."""
    if max_bytes < 0 or _has_ctrl_or_nul(str(path)):
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd: int | None = None
    try:
        if root is not None and os.open in os.supports_dir_fd:
            dir_fd = _open_safe_dir_fd(path.parent, root=root, create=False)
            if dir_fd is None:
                return None
            fd = os.open(path.name, flags, dir_fd=dir_fd)
        else:
            if root is not None and (root.is_symlink() or path.parent.is_symlink()):
                return None
            fd = os.open(str(path), flags)
    except OSError:
        return None
    finally:
        if dir_fd is not None:
            try:
                os.close(dir_fd)
            except OSError:
                pass
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        if require_single_link and st.st_nlink != 1:
            return None
        if check_owner and not _check_owner(st):
            return None
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, max_bytes + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                return None
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Monotonic O(N) JSON nesting-depth pre-check before calling `json.loads`."""
    depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{" or ch == "[":
            depth += 1
            if depth > max_depth:
                return False
        elif ch == "}" or ch == "]":
            depth -= 1
            if depth < 0:
                return False
    return not in_str and depth == 0


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"non-finite JSON constant rejected: {val}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError("duplicate JSON object key rejected")
        out[key] = val
    return out


def _parse_json_int(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError("JSON integer exceeds maximum digit limit")
    return int(raw)


def _validate_json_obj(obj: Any, max_nodes: int = MAX_JSON_NODES) -> bool:
    """Iterative check rejecting lone surrogates, non-finite floats, and huge node counts."""
    stack: list[Any] = [obj]
    seen = 0
    while stack:
        cur = stack.pop()
        seen += 1
        if seen > max_nodes:
            return False
        if isinstance(cur, str):
            if _LONE_SURROGATE_RE.search(cur):
                return False
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                return False
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if not isinstance(k, str) or _LONE_SURROGATE_RE.search(k):
                    return False
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)
    return True


def _read_json_safe(path: Path, max_bytes: int = MAX_CACHE_FILE_BYTES, *, root: Path | None = None) -> dict[str, Any] | None:
    """Read a regular non-symlink single-link JSON object with bounded size, depth, int length, and unique keys."""
    raw = _read_bytes_safe(path, max_bytes, root=root, require_single_link=True, check_owner=True)
    if raw is None:
        return None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if not _check_json_depth(text, MAX_JSON_DEPTH):
        return None
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_int=_parse_json_int,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(obj, dict) or not _validate_json_obj(obj):
        return None
    return obj


def _is_safe_existing_target(name: str, *, dir_fd: int | None, full_path: Path) -> bool:
    """Return True if target does not exist, or is an owned single-link regular non-symlink file."""
    try:
        st = os.lstat(name, dir_fd=dir_fd) if (dir_fd is not None and os.lstat in os.supports_dir_fd) else os.lstat(full_path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_nlink == 1 and _check_owner(st)


def _write_json_atomic(path: Path, payload: dict[str, Any], *, root: Path | None = None) -> bool:
    """Atomically write a 0600 JSON object beside `path` with fsync; fail-open returning False on errors."""
    try:
        data = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError, OverflowError, UnicodeEncodeError):
        return False
    if len(data) > MAX_CACHE_FILE_BYTES:
        return False
    dir_fd = _open_safe_dir_fd(path.parent, root=root, create=True)
    if dir_fd is None:
        return False
    tmp_name: str | None = None
    fd_owned: int | None = None
    try:
        if not _is_safe_existing_target(path.name, dir_fd=dir_fd, full_path=path):
            return False
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=str(path.parent))
        fd_owned = fd
        st_tmp = os.fstat(fd)
        if not stat.S_ISREG(st_tmp.st_mode) or st_tmp.st_nlink != 1 or not _check_owner(st_tmp):
            return False
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd_owned = None
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if not _is_safe_existing_target(path.name, dir_fd=dir_fd, full_path=path):
            return False
        if os.replace in os.supports_dir_fd:
            os.replace(os.path.basename(tmp_name), path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        else:
            os.replace(tmp_name, path)
        tmp_name = None
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        return True
    except (OSError, TypeError, ValueError):
        return False
    finally:
        if fd_owned is not None:
            try:
                os.close(fd_owned)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                if os.unlink in os.supports_dir_fd:
                    os.unlink(os.path.basename(tmp_name), dir_fd=dir_fd)
                else:
                    os.unlink(tmp_name)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _unlink_safe(path: Path, *, root: Path | None = None) -> bool:
    """Unlink an owned single-link regular non-symlink file via dir_fd; return True if removed."""
    dir_fd = _open_safe_dir_fd(path.parent, root=root, create=False)
    if dir_fd is None:
        return False
    try:
        try:
            st = os.lstat(path.name, dir_fd=dir_fd) if os.lstat in os.supports_dir_fd else os.lstat(path)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_nlink != 1 or not _check_owner(st):
            return False
        if os.unlink in os.supports_dir_fd:
            os.unlink(path.name, dir_fd=dir_fd)
        else:
            os.unlink(path)
        return True
    except OSError:
        return False
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _auth_fingerprint(env: Mapping[str, str]) -> str:
    """Hash current `gh` auth context (`hosts.yml` + token env vars + config dir) without storing secrets."""
    cfg_dir_raw = env.get("GH_CONFIG_DIR") or ""
    xdg_raw = env.get("XDG_CONFIG_HOME") or ""
    home_raw = env.get("HOME") or ""
    cfg_invalid = False
    if cfg_dir_raw.strip():
        if _has_ctrl_or_nul(cfg_dir_raw):
            cfg_dir = Path("invalid")
            cfg_invalid = True
        else:
            cfg_dir = Path(cfg_dir_raw.strip()).expanduser()
    elif xdg_raw.strip():
        if _has_ctrl_or_nul(xdg_raw):
            cfg_dir = Path("invalid")
            cfg_invalid = True
        else:
            cfg_dir = Path(xdg_raw.strip()).expanduser() / "gh"
    else:
        if _has_ctrl_or_nul(home_raw):
            cfg_dir = Path("invalid")
            cfg_invalid = True
        else:
            home = Path(home_raw or str(Path.home())).expanduser()
            cfg_dir = home / ".config" / "gh"

    hosts_sig = "invalid" if cfg_invalid else "missing"
    if not cfg_invalid:
        hosts_path = cfg_dir / "hosts.yml"
        try:
            st = os.lstat(hosts_path)
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                raw = _read_bytes_safe(hosts_path, MAX_HOSTS_YML_BYTES, require_single_link=False, check_owner=False)
                content_hash = hashlib.sha256(raw).hexdigest()[:16] if raw is not None else "oversized"
                hosts_sig = f"{st.st_ino}:{st.st_mtime_ns}:{st.st_size}:{content_hash}"
        except OSError:
            pass

    token_material = "\0".join(
        (
            env.get("GH_TOKEN") or "",
            env.get("GITHUB_TOKEN") or "",
            env.get("GH_ENTERPRISE_TOKEN") or "",
            env.get("GITHUB_ENTERPRISE_TOKEN") or "",
        )
    )
    tok_hash = hashlib.sha256(token_material.encode("utf-8", errors="replace")).hexdigest()[:16]
    return hashlib.sha256(f"{cfg_dir}\0{hosts_sig}\0{tok_hash}".encode("utf-8", errors="replace")).hexdigest()[:16]


def parse_http_response(raw: str) -> tuple[int | None, dict[str, str], str]:
    """Parse `gh api ... -i` HTTP header block(s) and body into `(status, lower_headers, body)`.

    Only unwraps chained HTTP header blocks on 1xx informational or 3xx redirect (excluding 304)
    responses so a `200 OK` body starting with `HTTP/...` can never spoof status or headers.
    When `raw` does not begin with an HTTP status line, returns `(None, {}, raw)`.
    """
    text = raw if isinstance(raw, str) else ""
    n = len(text)
    pos = 0
    status_code: int | None = None
    headers: dict[str, str] = {}
    for _ in range(MAX_HTTP_CHAINS):
        while pos < n and text[pos] in "\r\n":
            pos += 1
        first_nl = text.find("\n", pos)
        first_line = text[pos:] if first_nl < 0 else text[pos:first_nl]
        m = _HTTP_STATUS_RE.match(first_line)
        if not m:
            if status_code is None:
                return None, {}, text
            return status_code, headers, text[pos:]
        sep_idx = text.find("\r\n\r\n", pos)
        sep_len = 4
        nl_idx = text.find("\n\n", pos)
        if nl_idx >= 0 and (sep_idx < 0 or nl_idx < sep_idx):
            sep_idx = nl_idx
            sep_len = 2
        status_code = int(m.group(1))
        header_block = text[pos:] if sep_idx < 0 else text[pos:sep_idx]
        cur_headers: dict[str, str] = {}
        hdr_count = 0
        for line in header_block.split("\n")[1:]:
            if hdr_count >= MAX_HTTP_HEADERS:
                break
            if line.endswith("\r"):
                line = line[:-1]
            if ":" in line:
                k, v = line.split(":", 1)
                cur_headers[k.strip().lower()] = v.strip()
                hdr_count += 1
        headers = cur_headers
        if sep_idx < 0:
            return status_code, headers, ""
        pos = sep_idx + sep_len
        # Only unwrap subsequent header blocks for 1xx or redirect 3xx (never 200 or 304).
        can_chain = (100 <= status_code < 200) or (300 <= status_code < 400 and status_code != 304)
        if not can_chain:
            return status_code, headers, text[pos:]
        next_pos = pos
        while next_pos < n and text[next_pos] in "\r\n":
            next_pos += 1
        next_nl = text.find("\n", next_pos)
        next_line = text[next_pos:] if next_nl < 0 else text[next_pos:next_nl]
        if not _HTTP_STATUS_RE.match(next_line):
            return status_code, headers, text[pos:]
    return status_code, headers, text[pos:]


def _rate_limit_path(
    cache_dir: Path | str | None = None,
    *,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, Path]:
    proc_env = os.environ if env is None else env
    root = resolve_cache_dir(cache_dir, env=proc_env)
    h = _resolve_host(host, proc_env)
    auth_fp = _auth_fingerprint(proc_env)
    digest = hashlib.sha256(f"{h}\0{auth_fp}".encode("utf-8")).hexdigest()[:16]
    return root, root / f"rate-limit-{digest}.json"


def _parse_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int) and val >= 0:
        return val
    if isinstance(val, str):
        s = val.strip()
        if s and len(s) <= MAX_INT_STR_LEN and s.isascii() and s.isdigit():
            return int(s)
    return None


def _acquire_flock_bounded(lock_fd: int, timeout_s: float = LOCK_TIMEOUT_S) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(LOCK_POLL_INTERVAL_S)
        except OSError:
            return False


def record_rate_limit(
    headers: Mapping[str, str],
    *,
    cache_dir: Path | str | None = None,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> bool:
    """Passively record REST `core` rate-limit headers from an HTTP response. Returns True if written."""
    if not isinstance(headers, Mapping):
        return False
    low: dict[str, str] = {}
    wanted = ("x-ratelimit-resource", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset")
    for k, v in headers.items():
        if not isinstance(k, str):
            continue
        kl = k.lower()
        if kl in wanted and isinstance(v, (str, int)) and not isinstance(v, bool):
            low[kl] = str(v).strip()
    resource = (low.get("x-ratelimit-resource") or "core").lower()
    if resource != "core":
        return False
    limit = _parse_nonneg_int(low.get("x-ratelimit-limit"))
    remaining = _parse_nonneg_int(low.get("x-ratelimit-remaining"))
    reset = _parse_nonneg_int(low.get("x-ratelimit-reset"))
    if limit is None or limit <= 0 or remaining is None or reset is None:
        return False
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        return False
    root, path = _rate_limit_path(cache_dir, host=host, env=env)
    dir_fd = _open_safe_dir_fd(root, root=root, create=True)
    if dir_fd is None:
        return False
    lock_path = path.with_suffix(".lock")
    lock_flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    lock_fd: int | None = None
    locked = False
    try:
        if os.open in os.supports_dir_fd:
            lock_fd = os.open(lock_path.name, lock_flags, 0o600, dir_fd=dir_fd)
        else:
            if lock_path.is_symlink():
                return False
            lock_fd = os.open(str(lock_path), lock_flags, 0o600)
        st_lock = os.fstat(lock_fd)
        if not stat.S_ISREG(st_lock.st_mode) or st_lock.st_nlink != 1 or not _check_owner(st_lock):
            return False
        if (st_lock.st_mode & 0o777) != 0o600:
            try:
                os.fchmod(lock_fd, 0o600)
            except OSError:
                pass
        if not _acquire_flock_bounded(lock_fd):
            return False
        locked = True
        existing = _read_json_safe(path, root=root)
        if existing is not None:
            ex_reset = _parse_nonneg_int(existing.get("reset"))
            ex_rem = _parse_nonneg_int(existing.get("remaining"))
            ex_lim = _parse_nonneg_int(existing.get("limit"))
            # Never let a response from an older window overwrite a newer reset window.
            if ex_reset is not None and reset < ex_reset:
                return False
            # Within the same reset window and limit, never let a stale higher remaining roll back a lower one.
            if ex_reset == reset and ex_lim == limit and ex_rem is not None and remaining > ex_rem:
                return False
        return _write_json_atomic(
            path,
            {
                "resource": "core",
                "limit": limit,
                "remaining": remaining,
                "reset": reset,
                "updated_at": ts,
            },
            root=root,
        )
    except OSError:
        return False
    finally:
        if lock_fd is not None:
            if locked:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lock_fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def read_rate_limit(
    *,
    cache_dir: Path | str | None = None,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    root, path = _rate_limit_path(cache_dir, host=host, env=env)
    obj = _read_json_safe(path, root=root)
    if obj is None:
        return None
    limit = _parse_nonneg_int(obj.get("limit"))
    remaining = _parse_nonneg_int(obj.get("remaining"))
    reset = _parse_nonneg_int(obj.get("reset"))
    updated = obj.get("updated_at")
    if limit is None or limit <= 0 or remaining is None or reset is None or not _is_finite_real(updated):
        return None
    return {
        "limit": limit,
        "remaining": remaining,
        "reset": reset,
        "updated_at": float(updated),
    }


def _fmt_utc(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def check_rest_reserve(
    *,
    min_ratio: float = DEFAULT_RESERVE_RATIO,
    min_abs: int | None = None,
    cache_dir: Path | str | None = None,
    host: str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> ReserveDecision:
    """Check whether passive local REST-core telemetry stays above `min_ratio` (default 20%)."""
    if not _is_finite_real(min_ratio) or min_ratio < 0.0 or min_ratio > 1.0:
        raise GhCacheError("invalid min_ratio")
    if min_abs is not None and (isinstance(min_abs, bool) or not isinstance(min_abs, int) or min_abs < 0):
        raise GhCacheError("invalid min_abs")
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        raise GhCacheError("invalid now timestamp")
    ledger = read_rate_limit(cache_dir=cache_dir, host=host, env=env)
    if ledger is None:
        return ReserveDecision(ok=True)
    reset = ledger["reset"]
    elapsed = ts - ledger["updated_at"]
    if ts >= reset or elapsed < 0 or elapsed > MAX_LEDGER_AGE_S:
        return ReserveDecision(
            ok=True,
            remaining=ledger["remaining"],
            limit=ledger["limit"],
            reset_epoch=reset,
        )
    limit = ledger["limit"]
    remaining = ledger["remaining"]
    floor = max(int(limit * min_ratio), int(min_abs or 0))
    if remaining == 0 or remaining < floor:
        return ReserveDecision(
            ok=False,
            remaining=remaining,
            limit=limit,
            reset_epoch=reset,
            reason=(
                f"GitHub REST core reserve low ({remaining}/{limit}, floor {floor}, "
                f"resets {_fmt_utc(reset)})"
            ),
        )
    return ReserveDecision(
        ok=True,
        remaining=remaining,
        limit=limit,
        reset_epoch=reset,
    )


def _validate_rest_path(path: str) -> str:
    if not isinstance(path, str):
        raise GhCacheError("REST path must be a string")
    if _has_ctrl_or_nul(path) or len(path) > MAX_PATH_LEN:
        raise GhCacheError(f"invalid GitHub REST path: {_format_diag_detail(path, 'invalid path')!r}")
    cleaned = path.strip()
    if (
        not cleaned
        or cleaned.startswith(("-", "/"))
        or "://" in cleaned
        or "#" in cleaned
        or "\\" in cleaned
        or any(ch.isspace() for ch in cleaned)
    ):
        raise GhCacheError(f"invalid GitHub REST path: {_format_diag_detail(path, 'invalid path')!r}")
    decoded_full = unquote(unquote(cleaned))
    if _has_ctrl_or_nul(decoded_full):
        raise GhCacheError(f"invalid GitHub REST path: {_format_diag_detail(path, 'invalid path')!r}")
    base_part = cleaned.split("?", 1)[0]
    decoded_base = unquote(unquote(base_part))
    if (
        "\\" in decoded_base
        or ".." in base_part.split("/")
        or ".." in decoded_base.split("/")
        or "." in decoded_base.split("/")
    ):
        raise GhCacheError(f"path traversal refused in GitHub REST path: {_format_diag_detail(path, 'traversal')!r}")
    return cleaned


def _normalize_extra_headers(extra_headers: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(extra_headers, (tuple, list)) or len(extra_headers) > MAX_HEADER_COUNT:
        raise GhCacheError("extra_headers must be a bounded tuple or list")
    norm: list[str] = []
    for hdr in extra_headers:
        if not isinstance(hdr, str) or len(hdr) > MAX_HEADER_LEN or _has_ctrl_or_nul(hdr) or ":" not in hdr:
            raise GhCacheError(f"invalid HTTP header: {_format_diag_detail(str(hdr), 'invalid header')!r}")
        name, val = hdr.split(":", 1)
        clean_name = name.strip()
        if not clean_name or not _HEADER_NAME_RE.fullmatch(clean_name):
            raise GhCacheError(f"invalid HTTP header name: {_format_diag_detail(clean_name, 'invalid header')!r}")
        if clean_name.lower() == "if-none-match":
            raise GhCacheError("caller must not supply If-None-Match in extra_headers")
        norm.append(f"{clean_name.lower()}:{val.strip()}")
    norm.sort()
    return tuple(norm)


def _etag_entry_path(
    host: str,
    path: str,
    *,
    extra_headers_norm: tuple[str, ...],
    auth_fp: str,
    cache_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, Path]:
    root = resolve_cache_dir(cache_dir, env=env)
    hdr_key = "\n".join(extra_headers_norm)
    key = hashlib.sha256(f"{host.lower()}\0{auth_fp}\0{path}\0{hdr_key}".encode("utf-8")).hexdigest()
    return root, root / "etag" / f"{key}.json"


def _reap_process_group(proc: subprocess.Popen[str]) -> None:
    """Terminate a child process group created with `start_new_session=True` and close pipes safely."""
    try:
        killed_group = False
        if (
            hasattr(os, "killpg")
            and hasattr(os, "getpgid")
            and hasattr(os, "getpgrp")
            and isinstance(proc.pid, int)
            and proc.pid > 0
        ):
            try:
                pgid = os.getpgid(proc.pid)
                if pgid > 0 and pgid != os.getpgrp():
                    os.killpg(pgid, signal.SIGKILL)
                    killed_group = True
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if not killed_group:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.communicate(timeout=5.0)
        except (subprocess.TimeoutExpired, OSError, ValueError):
            try:
                proc.wait(timeout=1.0)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                pass
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


def _default_gh_runner(
    gh_bin: str = "gh",
    timeout: float = 30.0,
    env: Mapping[str, str] | None = None,
) -> GhRawRunner:
    clean_bin = _validate_gh_bin(gh_bin)
    clean_timeout = _validate_timeout(timeout)
    clean_env = _validate_env(env)

    def _run(argv: list[str]) -> tuple[int, str, str]:
        if not isinstance(argv, (list, tuple)):
            raise GhCacheError("gh argv must be a sequence")
        cmd: list[str] = [clean_bin]
        for arg in argv:
            if not isinstance(arg, str) or _has_ctrl_or_nul(arg):
                raise GhCacheError("invalid gh command argument")
            cmd.append(arg)
        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                env=clean_env,
                start_new_session=True,
            )
            stdout, stderr = proc.communicate(timeout=clean_timeout)
        except subprocess.TimeoutExpired as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise RestGetError(-1, None, f"gh command timed out after {clean_timeout:g}s") from exc
        except OSError as exc:
            if proc is not None:
                _reap_process_group(proc)
            err_msg = _format_diag_detail(exc.strerror or "", type(exc).__name__)
            raise RestGetError(-1, None, f"gh execution failed ({type(exc).__name__}): {err_msg}") from exc
        except subprocess.SubprocessError as exc:
            if proc is not None:
                _reap_process_group(proc)
            raise RestGetError(-1, None, f"gh subprocess error ({type(exc).__name__})") from exc
        except BaseException:
            if proc is not None:
                _reap_process_group(proc)
            raise
        return proc.returncode, stdout or "", stderr or ""

    return _run


def _validate_runner_result(res: Any) -> tuple[int, str, str]:
    if (
        not isinstance(res, tuple)
        or len(res) != 3
        or type(res[0]) is not int
        or not isinstance(res[1], str)
        or not isinstance(res[2], str)
    ):
        raise RestGetError(-1, None, "malformed gh runner output")
    return res[0], res[1], res[2]


def cached_rest_get(
    path: str,
    runner: GhRawRunner | None = None,
    *,
    gh_bin: str = "gh",
    timeout: float = 30.0,
    host: str | None = None,
    extra_headers: tuple[str, ...] = (),
    cache_404_ttl_s: float = 0.0,
    reserve_min_ratio: float | None = None,
    cache_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> RestGetResult:
    """Perform a conditional GET via `gh api <path> -i` with ETag/`If-None-Match` caching.

    - HTTP 304 Not Modified returns the cached body without spending GitHub REST quota.
    - Requires `rc == 0` for HTTP 200 so truncated mid-stream errors never poison the ETag cache.
    - Passively records `X-RateLimit-*` core headers on every HTTP response.
    - When `reserve_min_ratio` is set and local REST core is below the floor (without a
      cached ETag, or when remaining == 0), raises `RestReserveLowError` without hitting GitHub.
    """
    proc_env = os.environ if env is None else env
    clean_path = _validate_rest_path(path)
    eff_host = _resolve_host(host, proc_env)
    norm_hdrs = _normalize_extra_headers(extra_headers)
    if runner is None:
        _validate_gh_bin(gh_bin)
        _validate_timeout(timeout)
        _validate_env(env)
    if not _is_finite_real(cache_404_ttl_s) or cache_404_ttl_s < 0:
        raise GhCacheError("invalid cache_404_ttl_s")
    if reserve_min_ratio is not None and (not _is_finite_real(reserve_min_ratio) or reserve_min_ratio < 0.0 or reserve_min_ratio > 1.0):
        raise GhCacheError("invalid reserve_min_ratio")
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        raise GhCacheError("invalid now timestamp")
    auth_fp = _auth_fingerprint(proc_env)
    root, entry_path = _etag_entry_path(
        eff_host,
        clean_path,
        extra_headers_norm=norm_hdrs,
        auth_fp=auth_fp,
        cache_dir=cache_dir,
        env=proc_env,
    )
    cached = _read_json_safe(entry_path, root=root)

    if (
        cache_404_ttl_s > 0
        and cached is not None
        and cached.get("status") == 404
        and _is_finite_real(cached.get("validated_at"))
        and 0 <= (ts - float(cached["validated_at"])) < cache_404_ttl_s
    ):
        return RestGetResult(status=404, body="", from_cache=True, not_modified=False, etag="")

    cached_etag = ""
    if (
        cached is not None
        and cached.get("status") == 200
        and isinstance(cached.get("body"), str)
        and isinstance(cached.get("etag"), str)
        and _ETAG_SAFE_RE.fullmatch(cached["etag"])
    ):
        cached_etag = cached["etag"]

    if reserve_min_ratio is not None:
        dec = check_rest_reserve(
            min_ratio=reserve_min_ratio,
            cache_dir=cache_dir,
            host=eff_host,
            env=proc_env,
            now=ts,
        )
        # An unconditional request (no ETag) or a fully depleted 0-remaining core window cannot proceed.
        if not dec.ok and (not cached_etag or dec.remaining == 0):
            raise RestReserveLowError(dec)

    # Keep `clean_path` immediately after `api` (no `--`) so existing `gh api <endpoint>`
    # callers and fake `gh` stubs match; `_validate_rest_path` rejects leading `-`.
    argv: list[str] = ["api", clean_path, "-i"]
    if eff_host != "github.com":
        argv.extend(["--hostname", eff_host])
    for hdr in extra_headers:
        argv.extend(["-H", hdr])
    if cached_etag:
        argv.extend(["-H", f"If-None-Match: {cached_etag}"])

    call = runner or _default_gh_runner(gh_bin=gh_bin, timeout=timeout, env=env)
    rc, stdout, stderr = _validate_runner_result(call(argv))
    status, headers, body = parse_http_response(stdout)
    if headers:
        record_rate_limit(headers, cache_dir=cache_dir, host=eff_host, env=proc_env, now=ts)

    stderr_first = stderr[:256].strip()
    is_304 = status == 304 or (
        status is None and rc != 0 and bool(re.fullmatch(r"gh:\s+HTTP 304(?:\b[^\r\n]*)?", stderr_first))
    )
    if is_304 and cached is not None and cached.get("status") == 200 and isinstance(cached.get("body"), str):
        new_etag = headers.get("etag") or cached_etag
        if _ETAG_SAFE_RE.fullmatch(new_etag):
            _write_json_atomic(
                entry_path,
                {
                    "status": 200,
                    "etag": new_etag,
                    "body": cached["body"],
                    "validated_at": ts,
                },
                root=root,
            )
        return RestGetResult(
            status=200,
            body=cached["body"],
            from_cache=True,
            not_modified=True,
            etag=new_etag,
        )

    # Require rc == 0 on HTTP 200 so mid-stream network drops never return or cache truncated JSON.
    if rc == 0 and (status == 200 or status is None):
        resp_etag = (headers.get("etag") or "").strip()
        if (
            status == 200
            and _ETAG_SAFE_RE.fullmatch(resp_etag)
            and not _LONE_SURROGATE_RE.search(body)
            and len(body.encode("utf-8")) <= MAX_BODY_BYTES
        ):
            _write_json_atomic(
                entry_path,
                {
                    "status": 200,
                    "etag": resp_etag,
                    "body": body,
                    "validated_at": ts,
                },
                root=root,
            )
        return RestGetResult(
            status=200,
            body=body,
            from_cache=False,
            not_modified=False,
            etag=resp_etag,
        )

    # Only fall back to string matching when HTTP status was unparsed (never override a real 403/500/502).
    if status == 404 or (status is None and rc != 0 and ("HTTP 404" in stderr or "HTTP 404" in stdout)):
        if cache_404_ttl_s > 0 and status == 404:
            _write_json_atomic(entry_path, {"status": 404, "validated_at": ts}, root=root)
        elif status == 404:
            _unlink_safe(entry_path, root=root)
        return RestGetResult(status=404, body=body, from_cache=False, not_modified=False, etag="")

    detail = _format_diag_detail(stderr or stdout, f"gh api {clean_path} failed (rc={rc})")
    raise RestGetError(rc, status, detail)


def _gh_identity_key(gh_bin: str, env: Mapping[str, str]) -> str:
    resolved = gh_bin
    try:
        if os.sep in gh_bin:
            resolved = os.path.realpath(gh_bin)
        else:
            for d in (env.get("PATH") or "").split(os.pathsep):
                cand = os.path.join(d, gh_bin) if d and not _has_ctrl_or_nul(d) else ""
                if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
                    resolved = os.path.realpath(cand)
                    break
        st = os.stat(resolved)
        bin_sig = f"{resolved}:{st.st_mtime_ns}:{st.st_size}"
    except OSError:
        bin_sig = resolved
    try:
        host = _resolve_host(None, env)
    except GhCacheError:
        host = "invalid"
    auth_fp = _auth_fingerprint(env)
    return hashlib.sha256(f"{bin_sig}\0{host}\0{auth_fp}".encode("utf-8", errors="replace")).hexdigest()[:24]


def cached_gh_login(
    gh_bin: str = "gh",
    runner: GhRawRunner | None = None,
    *,
    ttl_s: float = DEFAULT_LOGIN_TTL_S,
    cache_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    now: float | None = None,
) -> str:
    """Return the authenticated GitHub login, caching for `ttl_s` (24h) per `gh` + auth identity."""
    proc_env = os.environ if env is None else env
    _validate_gh_bin(gh_bin)
    if runner is None:
        _validate_env(env)
    if not _is_finite_real(ttl_s) or ttl_s < 0:
        raise GhCacheError("invalid ttl_s")
    ts = float(time.time() if now is None else now)
    if not _is_finite_real(ts):
        raise GhCacheError("invalid now timestamp")
    root = resolve_cache_dir(cache_dir, env=proc_env)
    key = _gh_identity_key(gh_bin, proc_env)
    path = root / f"login-{key}.json"
    cached = _read_json_safe(path, root=root)
    if (
        cached is not None
        and isinstance(cached.get("login"), str)
        and _LOGIN_SAFE_RE.fullmatch(cached["login"])
        and _is_finite_real(cached.get("updated_at"))
        and 0 <= (ts - float(cached["updated_at"])) < ttl_s
    ):
        return cached["login"]

    call = runner or _default_gh_runner(gh_bin=gh_bin, timeout=30.0, env=env)
    rc, stdout, stderr = _validate_runner_result(call(["api", "user", "-q", ".login"]))
    if rc != 0:
        detail = _format_diag_detail(stderr or stdout, f"rc={rc}")
        raise RuntimeError(f"gh api user failed: {detail}")
    login = (stdout or "").strip()
    if not login:
        raise RuntimeError("gh api user returned empty login")
    if _LOGIN_SAFE_RE.fullmatch(login):
        _write_json_atomic(path, {"login": login, "updated_at": ts}, root=root)
    return login


def _is_safe_api_endpoint(endpoint: str) -> bool:
    ep = endpoint.strip().lower().lstrip("/")
    if not ep:
        return False
    # Handle full URLs like https://api.github.com/rate_limit or https://ghe.example.com/api/graphql.
    if "://" in ep:
        after_scheme = ep.split("://", 1)[1]
        ep = after_scheme.split("/", 1)[1] if "/" in after_scheme else ""
    ep_no_query = ep.split("?", 1)[0].rstrip("/")
    return ep_no_query in ("graphql", "rate_limit") or ep_no_query.endswith(("/graphql", "/rate_limit"))


def classify_gh_rest_risk(argv: list[str]) -> str:
    """Classify a `gh` command's REST-core quota risk for `bin/ade-gh-guard`.

    Returns one of:
      - `"poll_watch"`: blocking REST polling loop (`gh run watch`)
      - `"conditional_read"`: GET `gh api` with `If-None-Match` (0 quota on HTTP 304)
      - `"rest_read"`: read-only REST-core-heavy command (`gh run list|view|download`,
        `gh release list|view`, non-GraphQL/non-`rate_limit` unconditional GET `gh api`)
      - `"safe"`: GraphQL (including `gh pr checks` / `gh pr checks --watch`, which call GraphQL
        `populateStatusChecks`), `rate_limit`, `gh event`, `gh auth`, `--help`, writes/mutations, or unknown
    """
    if not argv:
        return "safe"
    # Help / version invocations never call GitHub APIs.
    for tok in argv:
        if tok == "--":
            break
        if tok in ("-h", "--help", "--version"):
            return "safe"

    # Extract first two non-flag positionals (group, sub) across Cobra-style flags before `--`.
    pos: list[tuple[int, str]] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok.startswith("-"):
            if tok in _GLOBAL_VALUE_FLAGS and i + 1 < len(argv):
                i += 2
                continue
            if len(pos) == 1 and pos[0][1] == "api":
                # Stop scanning `sub` once we know group is `api`; parsed below.
                break
            # Any other value-taking flag between group and verb (`-R o/r`, `--repo o/r`, etc.):
            if "=" not in tok and tok in ("-R", "--repo", "--hostname") and i + 1 < len(argv):
                i += 2
                continue
            i += 1
            continue
        pos.append((i, tok.lower()))
        if len(pos) == 2 or pos[0][1] == "api":
            break
        i += 1

    if not pos:
        return "safe"
    group_idx, group = pos[0]
    sub = pos[1][1] if len(pos) >= 2 else ""

    if group in ("auth", "event", "browse", "config", "completion", "extension", "ext", "ssh-key", "gpg-key"):
        return "safe"

    if group == "pr" and sub == "checks":
        # `gh pr checks` (including `--watch`) queries GraphQL (`populateStatusChecks`), not REST core;
        # excluding it from REST-core shedding keeps CI inspection and ade-merge-ready's >=100-entry
        # fallback working when REST core is low but GraphQL quota is healthy.
        return "safe"

    if group == "run":
        if sub == "watch":
            return "poll_watch"
        if sub in ("list", "ls", "view", "download"):
            return "rest_read"
        return "safe"

    if group == "release":
        if sub in ("list", "ls", "view"):
            return "rest_read"
        return "safe"

    if group == "api":
        has_body_field = False
        explicit_method = ""
        has_if_none_match = False
        endpoint = ""
        j = group_idx + 1
        after_dd = False
        while j < len(argv):
            tok = argv[j]
            if not after_dd and tok == "--":
                after_dd = True
                j += 1
                continue
            if not after_dd and tok.startswith("-"):
                if tok in ("-X", "--method") and j + 1 < len(argv):
                    explicit_method = argv[j + 1].upper()
                    j += 2
                    continue
                if tok.startswith("--method="):
                    explicit_method = tok.split("=", 1)[1].upper()
                    j += 1
                    continue
                if tok.startswith("-X") and len(tok) > 2:
                    explicit_method = tok[2:].upper()
                    j += 1
                    continue
                if tok == "--input" or tok.startswith("--input="):
                    return "safe"
                if tok in ("-H", "--header") and j + 1 < len(argv):
                    if argv[j + 1].strip().lower().startswith("if-none-match:"):
                        has_if_none_match = True
                    j += 2
                    continue
                if tok.startswith("--header="):
                    if tok.split("=", 1)[1].strip().lower().startswith("if-none-match:"):
                        has_if_none_match = True
                    j += 1
                    continue
                if tok.startswith("-H") and len(tok) > 2:
                    if tok[2:].strip().lower().startswith("if-none-match:"):
                        has_if_none_match = True
                    j += 1
                    continue
                if tok in ("-f", "-F", "--field", "--raw-field") or tok.startswith(("--field=", "--raw-field=")) or (
                    tok.startswith(("-f", "-F")) and len(tok) > 2 and not tok.startswith("--")
                ):
                    has_body_field = True
                    j += 2 if tok in ("-f", "-F", "--field", "--raw-field") else 1
                    continue
                if tok in _API_VALUE_FLAGS and j + 1 < len(argv):
                    j += 2
                    continue
                j += 1
                continue
            if not endpoint:
                endpoint = tok
            j += 1

        if explicit_method in _MUTATING_METHODS:
            return "safe"
        if _is_safe_api_endpoint(endpoint):
            return "safe"
        if has_body_field and explicit_method != "GET":
            return "safe"
        return "conditional_read" if has_if_none_match else "rest_read"

    return "safe"


def extract_gh_hostname(argv: list[str], env: Mapping[str, str] | None = None) -> str:
    """Extract target GitHub hostname (last `--hostname` or `-R HOST/OWNER/REPO` before `--`, else `GH_HOST`)."""
    proc_env = os.environ if env is None else env
    host = (proc_env.get("GH_HOST") or "github.com").strip().lower() or "github.com"
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            break
        if tok == "--hostname" and i + 1 < len(argv):
            cand = argv[i + 1].strip().lower()
            if cand:
                host = cand
            i += 2
            continue
        if tok.startswith("--hostname="):
            cand = tok.split("=", 1)[1].strip().lower()
            if cand:
                host = cand
            i += 1
            continue
        if tok in ("-R", "--repo") and i + 1 < len(argv):
            parts = argv[i + 1].strip().split("/")
            if len(parts) == 3 and parts[0]:
                host = parts[0].lower()
            i += 2
            continue
        if tok.startswith("--repo="):
            parts = tok.split("=", 1)[1].strip().split("/")
            if len(parts) == 3 and parts[0]:
                host = parts[0].lower()
            i += 1
            continue
        i += 1
    return host
