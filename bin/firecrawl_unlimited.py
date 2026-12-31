"""firecrawl_unlimited — the "unlimited-only" search selector for bin/firecrawl-router.

Operator ruling 2026-12-04: djbclark-ade owns a way for an agent to ask for ONLY providers that are
neither rate-limited nor count-limited, enforced here BEFORE the router dispatches anything. The
classification below is the one in the search design report (firecrawl-hyades docs/search-design.md,
"Provider policy"); it is not a second one. A figure that is missing or an access that is unverified
means "excluded from unlimited mode".

Contract (first reversible release):
  * Selector: header `X-Firecrawl-Providers: unlimited` or body field `"providers": "unlimited"` on a
    search route, or the ADE-owned route POST /ade/v1/search/unlimited. Any selector the router cannot
    serve here (other value, duplicate header, other route, unsupported field) is a 4xx. Nothing that
    carries a selector, and nothing under /ade/, is ever forwarded upstream.
  * Strict mode answers only from an authorized local SQLite FTS5 corpus (FIRECRAWL_ROUTER_UNLIMITED_CORPUS).
    No corpus, an unauthorized corpus or an unreadable one: 503 "no unlimited route", never a fallback.
    A genuine local miss is HTTP 200 with `data.web: []` and a coverage notice.
  * Query text is local search input only: each whitespace token is a quoted FTS5 phrase, so bangs and
    FTS operators are literal. No refresh, embedding, rerank or scrape runs.
  * Counters per provider (attempts, strict refusals) live in memory and never hold query text.

Corpus file contract (read-only open, never written, never refreshed by a lookup):
  CREATE VIRTUAL TABLE corpus USING fts5(url UNINDEXED, title, body);
  CREATE TABLE corpus_meta(key TEXT PRIMARY KEY, value TEXT);
  corpus_meta must carry `provenance` (non-empty text) and `reuse_authorized` = 'yes'; otherwise the
  corpus is ineligible. The file must be a regular file owned by this user and not group/other writable.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import sqlite3
import stat
import threading
import time
import unicodedata
import urllib.parse
from collections.abc import Mapping

SELECTOR_HEADER = "X-Firecrawl-Providers"
SELECTOR_VALUE = "unlimited"
POLICY_HEADER = "X-Firecrawl-Provider-Policy"
UNLIMITED_ROUTE = "/ade/v1/search/unlimited"
COUNTERS_ROUTE = "/ade/v1/counters"
LOCAL_PROVIDER = "local-corpus"
BACKEND_NAME = "local-unlimited"

DEFAULT_LIMIT = 5
MAX_LIMIT = 20
MAX_QUERY_CHARS = 512
MAX_TOKENS = 32
MAX_MATCH_CHARS = MAX_QUERY_CHARS * 4 + MAX_TOKENS * 4
DEADLINE_S = 5.0
SNIPPET_CHARS = 400
MAX_BODY_BYTES = 65536
MAX_INSPECT_BODY_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 65536
MAX_JSON_INT_DIGITS = 4300
MAX_PATH_CHARS = 8192
MAX_META_ROWS = 128
MAX_PROVENANCE_CHARS = 512
MAX_DIAG_CHARS = 512
SQLITE_HEADER_BYTES = 100
SQLITE_MAGIC = b"SQLite format 3\x00"
ALLOWED_FIELDS = frozenset({"query", "limit", "providers"})
SEARCH_ROUTES = ("/v1/search", "/v2/search")

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

UNLIMITED = "unlimited"
RATE = "rate-limited"
COUNT = "count-limited"
BOTH = "rate-and-count-limited"
UNVERIFIED = "unverified"

# provider id -> (classification, why). Only UNLIMITED entries may ever be served by strict mode.
PROVIDER_POLICY: dict[str, tuple[str, str]] = {
    "local-corpus": (UNLIMITED, "authorized local SQLite FTS5 corpus; no upstream call on a hit or a miss"),
    "local-snapshot": (UNLIMITED, "authorized same-host snapshot; lookup never triggers a refresh"),
    "live-publisher-fetch": (UNVERIFIED, "no search-provider charge, but publishers can throttle; exact limits vary"),
    "searxng-web": (RATE, "engines inherit upstream throttles; CAPTCHA, 403 and 429 observed"),
    "google-cse-widget": (RATE, "observed 429 on the server-side widget endpoint, threshold unpublished"),
    "wikimedia": (RATE, "10/min unidentified, 200/min with a compliant User-Agent"),
    "developer-bangs": (RATE, "per-endpoint quotas, several unpublished"),
    "research-engines": (RATE, "OpenAlex, Crossref and Marginalia throttles"),
    "github-search": (RATE, "REST search 30/min authenticated, 10/min unauthenticated, code about 9-10/min"),
    "brave-api": (BOTH, "50 QPS, USD 5 per 1000, monthly credit, ledger cap"),
    "parallel": (BOTH, "600 search POSTs/min, per-1000 pricing"),
    "exa": (BOTH, "per-plan QPS and per-1000 pricing"),
    "firecrawl-cloud": (BOTH, "credit-metered plans with rate limits"),
    "alexandria": (UNVERIFIED, "per-capability units and a separate upstream; figures unverified"),
}
UNLIMITED_PROVIDERS = frozenset(p for p, (cls, _) in PROVIDER_POLICY.items() if cls == UNLIMITED)

# Router backend name -> the provider its default route reaches (for default-mode attempt counters).
BACKEND_PROVIDER = {"primary": "searxng-web", "fallback": "firecrawl-cloud"}

_REDACTED = "[REDACTED]"
_UNSAFE_UNICODE_CATS = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
_SAFE_QUERY_WHITESPACE = frozenset(("\t", "\n", "\r"))

# Strictly disjoint linear-time ANSI/terminal escape sequence stripper:
# CSI (7/8-bit), OSC (7/8-bit, terminated or unterminated), DCS/SOS/PM/APC (7/8-bit, terminated or unterminated),
# 2-byte/intermediate ESC sequences, and bare trailing ESC.
_ANSI_RE = re.compile(
    r"(?:\x1b\[|\x9b)[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?"
    r"|(?:\x1b\]|\x9d)[^\x07\x1b\x9c\x18\x1a\r\n]*(?:\x07|\x1b\\|\x9c|\x18|\x1a)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c\x18\x1a\r\n]*(?:\x1b\\|\x9c|\x07|\x18|\x1a)?"
    r"|\x1b[\x20-\x2f]*[\x30-\x7e]"
    r"|\x1b"
)
_LINE_SEP_RE = re.compile(r"[\t\n]+")
_ASCII_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]+")

_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE)
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE)

_URI_MARKER_RE = re.compile(
    r"(?:[A-Za-z][A-Za-z0-9+.-]{0,31}|\[REDACTED\]\]?)(?::/|%3[Aa]%2[Ff]|%253[Aa]%252[Ff])(?:/|%2[Ff]|%252[Ff])"
    r"|\[REDACTED\]\]?(?://|%2[Ff]%2[Ff]|%252[Ff]%252[Ff])"
    r"|(?:=|%3[Dd]|%253[Dd])(?:/|%2[Ff]|%252[Ff]){2}"
    r"|(?<=[\s,;(\"'<])(?:/|%2[Ff]|%252[Ff]){2}"
    r"|^(?:/|%2[Ff]|%252[Ff]){2}",
    re.IGNORECASE,
)
_URI_SCHEME_TAIL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}$")
_HARD_URI_STOP_CHARS = frozenset(" \t\r\n?#\"'<>)}")
_BARE_STOP_CHARS = frozenset(" \t\r\n?#\"'<>)}&,;\\")
_URI_D0_JUMP_RE = re.compile(r"[:/@ \t\r\n?#\"'<>)}&]|%40", re.IGNORECASE)
_URI_D0_AFTER_SLASH_RE = re.compile(r"[@ \t\r\n?#\"'<>)}&]|://|%40", re.IGNORECASE)
_URI_ENC_JUMP_RE = re.compile(
    r"[:/@ \t\r\n?#\"'<>)}&,]|%25(?:40|3[Aa]|2[Ff]|26|3[Ff]|23|3[Bb])|%(?:40|3[Aa]|2[Ff]|26|3[Ff]|23|3[Bb])",
    re.IGNORECASE,
)
_BARE_COLON_RE = re.compile(r":|%3[Aa]|%253[Aa]", re.IGNORECASE)
_BARE_D0_JUMP_RE = re.compile(r"[:/@ \t\r\n?#\"'<>)}&,;\\]|%40", re.IGNORECASE)
_BARE_D0_AFTER_SLASH_RE = re.compile(r"[@ \t\r\n?#\"'<>)}&,;\\]|://|%40", re.IGNORECASE)
_IPV6_BODY_RE = re.compile(r"^[0-9A-Fa-f:.]+$")
_ANSI_HINT_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
_URL_PARAM_NAMES = frozenset((
    "next", "redirect", "redirect_uri", "redirect_url", "return", "return_to",
    "url", "uri", "target", "continue", "to", "dest", "destination", "callback",
    "goto", "proxy", "endpoint", "dsn", "auth", "location", "ref", "from",
    "origin", "host", "server", "backend", "upstream",
))
_NON_CRED_SCHEMES = frozenset((
    "mailto", "xmpp", "sip", "sips", "tel", "urn", "tag", "data",
    "javascript", "vbscript", "news", "acct", "http", "https", "ftp", "ws", "wss",
))
_PARAM_PAIR_RE = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,32})(=|%3[Dd]|%253[Dd])([^&\s#\"'<>]+)")
_PARAM_SEP_SPLIT_RE = re.compile(r"(?:%2526|%253[Ff]|%2523|%253[Bb]|%26|%3[Ff]|%23|%3[Bb])", re.IGNORECASE)

_AUTH_KEY_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<kq>\\[\"']|[\"'])?(?P<hdr>(?:Proxy-)?Authorization)(?(kq)(?P=kq)|)[ \t]*:[ \t]*"
)
_STANDALONE_AUTH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?P<scheme>Bearer|Basic)(?P<sp>[ \t]+)"
)
_QUOTE_SCAN_DQ_RE = re.compile(r'[\\"]')
_QUOTE_SCAN_SQ_RE = re.compile(r"[\\']")
_SCHEME_WORD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,31}$")
_AUTH_KV_START_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}=")
_AUTH_UNQUOTED_END_RE = re.compile(r"""[ \t\r\n,;<>}\]'"]|\\(?=['"])""")
_REDACTED_ONLY_RE = re.compile(r"^\[+REDACTED\]+$", re.IGNORECASE)
_SENSITIVE_HEADER_RE = re.compile(
    r"(?i)((?:X-API-Key|X-Auth-Token|X-Access-Token|X-Secret-Token|X-Session-Token"
    r"|X-CSRF-Token|X-Amz-Security-Token|X-Amz-Signature|Private-Token|Api-Key)\s*:\s*)([^\s,;\"'<>]+)"
)
_COOKIE_HEADER_RE = re.compile(
    r"(?i)((?:Set-)?Cookie\s*:\s*)([^\r\n]+)"
)
_COOKIE_PAIR_RE = re.compile(r"([A-Za-z0-9!#$%&'*+.^_`|~-]+=)([^;\s,]+)")
_SIGV4_HEADER_RE = re.compile(
    r"(?i)(AWS4-HMAC-SHA256\s+)([^;]+)"
)
_SIGV4_KV_RE = re.compile(r"(?i)\b(Credential|Signature)=([^,\s;\"'<>]+)")
_DIGEST_HEADER_RE = re.compile(
    r"(?i)((?:(?:Proxy-)?Authorization|WWW-Authenticate)\s*:\s*)?(\bDigest\s+)"
    r"([A-Za-z0-9_-]+=(?:\"[^\"]*(?:\"|$)|[^,\s;]+)(?:\s*,\s*[A-Za-z0-9_-]+=(?:\"[^\"]*(?:\"|$)|[^,\s;]+))*)"
)
_DIGEST_FIELD_RE = re.compile(
    r"(?i)\b(username|response|cnonce|opaque|nonce)=(\"[^\"]*(?:\"|$)|[^,\s;]+)"
)
_REDACTED_PREFIX_RE = re.compile(r"^\[REDACTED\]")
_TOKEN_SHAPE_RE = re.compile(r"[0-9._~+/=-]")
_ALL_UPPER_TOKEN_RE = re.compile(r"^[A-Z]{6,}$")
_BASIC_CHARS_RE = re.compile(r"^[A-Za-z0-9+/=_-]{8,}$")
_BASIC_SIGNAL_RE = re.compile(r"[A-Z0-9+/=]")

# Disjoint well-known token / key prefixes, left-bounded so prefixes cannot slide across matches.
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|sk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]{16,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|fc-[A-Za-z0-9]{20,}"
    r"|gsk_[A-Za-z0-9]{20,}"
    r"|xai-[A-Za-z0-9]{20,}"
    r"|pplx-[A-Za-z0-9]{20,}"
    r"|csk-[A-Za-z0-9_-]{20,}"
    r"|tvly-[A-Za-z0-9_-]{20,}"
    r"|r8_[A-Za-z0-9]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|ya29\.[0-9A-Za-z_-]{20,}"
    r"|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|xapp-[0-9A-Za-z-]{10,}"
    r"|hooks\.slack\.com/services/[A-Za-z0-9/_-]+"
    r"|(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|whsec_[0-9A-Za-z]{16,}"
    r"|SG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}"
    r"|key-[0-9a-fA-F]{32}"
    r"|(?:SK|AC)[0-9a-f]{32}(?![A-Za-z0-9])"
    r"|npm_[A-Za-z0-9]{30,}"
    r"|pypi-[A-Za-z0-9_-]{30,}"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|ATATT3x[A-Za-z0-9_-]{20,}"
    r"|do[por]_v1_[0-9a-f]{64}"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|vercel_[A-Za-z0-9_-]{20,}"
    r"|sbp_[0-9a-f]{32,}"
    r"|sb_secret_[A-Za-z0-9_-]{20,}"
    r"|secret_[A-Za-z0-9]{24,}"
    r"|ntn_[A-Za-z0-9]{24,}"
    r"|PMAK-[0-9a-f]{24}-[0-9a-f]{32,}"
    r"|dp\.pt\.[A-Za-z0-9]{20,}"
    r"|cf(?:ut|o)_[A-Za-z0-9_-]{20,}"
    r"|sq0(?:atp|csp)-[0-9A-Za-z_-]{20,}"
    r"|shp(?:ss|at|ca|pa)_[0-9a-fA-F]{32}"
    r"|pscale_tkn_[A-Za-z0-9_-]{20,}"
    r"|dapi[0-9a-f]{32}"
    r"|AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{20,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"
    r"|\d{8,10}:AA[A-Za-z0-9_-]{30,}"
    r"|[MN][A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}"
    r"|MII[EBCJKLPQRST][A-Za-z0-9+/]{60,}={0,2}"
    r")"
)

_SECRET_KEYS_RAW = (
    r"aws_secret_access_key|aws_access_key_id|aws_session_token|firecrawl_api_key"
    r"|x-amz-security-token|x-amz-credential|x-amz-signature|awsaccesskeyid"
    r"|client_secret|client-secret|signing_secret|signing-secret"
    r"|webhook_secret|webhook-secret|encryption_key|encryption-key"
    r"|master_key|master-key|private_key|private-key|signing_key|signing-key"
    r"|access_token|access-token|refresh_token|refresh-token"
    r"|session_token|session-token|bearer_token|bearer-token"
    r"|auth_token|auth-token|csrf_token|csrf-token|id_token|id-token"
    r"|api_secret|api-secret|api_key|api-key|apikey"
    r"|jsessionid|phpsessid|aspsessionid|sessionid"
    r"|password|passwd|pwd|secret|token|credential|signature"
    r"|x-api-key|x-auth-token|private-token"
)
_SECRET_KEYS = (
    _SECRET_KEYS_RAW
    .replace("_", "(?:_|%5[Ff]|%255[Ff])")
    .replace("-", "(?:-|_|%2[Dd]|%252[Dd])")
)
_KV_SECRET_RE = re.compile(
    rf"(?i)(?:(?<![A-Za-z0-9_-])"
    r"|(?<=%3[Ff])|(?<=%26)|(?<=%23)|(?<=%3[Bb])|(?<=%2[Ff])|(?<=%20)|(?<=%2[Cc])|(?<=%3[Dd])"
    r"|(?<=%253[Ff])|(?<=%2526)|(?<=%2523)|(?<=%253[Bb])|(?<=%252[Ff])|(?<=%2520)|(?<=%252[Cc])|(?<=%253[Dd]))"
    rf"(?P<kq>[\"']?)(?P<key>{_SECRET_KEYS})(?P=kq)"
    r"(?P<sep>\s*(?:=|:|%3[Dd]|%253[Dd])\s*)"
    r"(?:(?P<dq>\")(?P<dval>[^\"]*)(?:\"|(?=$))"
    r"|(?P<sq>')(?P<sval>[^']*)(?:'|(?=$))"
    r"|(?P<uval>(?:\[REDACTED\]|[^\s&;,\"'<>}\])\[]|\[(?!REDACTED\]))+))"
)
_KV_KEY_HINT_RE = re.compile(r"(?i)pass|pwd|secret|token|key|cred|sig|sess")
_SENSITIVE_HDR_HINT_RE = re.compile(r"(?i)(?:api[-_]?key|auth-token|access-token|secret-token|session-token|csrf-token|amz-|private-token)")
_SAFE_CODE_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
_TOKEN_RE = re.compile(r"\S+")


def _has_unsafe_path_chars(value: object) -> bool:
    if type(value) is not str:
        return True
    for ch in value:
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATS:
            return True
    return False


def _has_unsafe_query_chars(value: str) -> bool:
    for ch in value:
        if ch in _SAFE_QUERY_WHITESPACE:
            continue
        if unicodedata.category(ch) in _UNSAFE_UNICODE_CATS:
            return True
    return False


def _redact_pem_blocks(text: str) -> str:
    if "-----" not in text:
        return text
    out: list[str] = []
    pos = 0
    length = len(text)
    while pos < length:
        m = _PEM_BEGIN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos:m.start()])
        out.append(_REDACTED)
        end_m = _PEM_END_RE.search(text, m.end())
        if end_m is None:
            pos = length
            break
        pos = end_m.end()
    return "".join(out)


def _match_uri_token(text: str, pos: int, depth: int) -> tuple[str, int] | None:
    ch = text[pos]
    if ch == "@":
        return "@", 1
    if ch == ":":
        return ":", 1
    if ch == "/":
        return "/", 1
    if ch == "%" and pos + 2 < len(text):
        seg3 = text[pos:pos + 3].lower()
        if seg3 == "%40":
            return "@", 3
        if depth >= 1:
            if seg3 == "%3a":
                return ":", 3
            if seg3 == "%2f":
                return "/", 3
        if depth >= 2 and pos + 4 < len(text):
            seg5 = text[pos:pos + 5].lower()
            if seg5 == "%2540":
                return "@", 5
            if seg5 == "%253a":
                return ":", 5
            if seg5 == "%252f":
                return "/", 5
    return None


def _is_uri_stop(text: str, pos: int, depth: int, in_query_param: bool) -> bool:
    ch = text[pos]
    if ch in _HARD_URI_STOP_CHARS:
        return True
    if ch == "&" and (in_query_param or depth >= 1):
        return True
    if ch == "," and depth >= 1:
        return True
    if ch == "%" and depth >= 1 and pos + 2 < len(text):
        seg3 = text[pos:pos + 3].lower()
        if seg3 in ("%26", "%3f", "%23"):
            return True
        if depth >= 2 and pos + 4 < len(text):
            seg5 = text[pos:pos + 5].lower()
            if seg5 in ("%2526", "%253f", "%2523"):
                return True
    return False


def _nested_scheme_start(text: str, pos: int, min_pos: int) -> int | None:
    tail = text[pos:pos + 15].lower()
    if tail.startswith("://") or tail.startswith("%3a%2f%2f") or tail.startswith("%253a%252f%252f"):
        look = text[max(min_pos, pos - 32):pos]
        sm = _URI_SCHEME_TAIL_RE.search(look)
        if sm is not None:
            return max(min_pos, pos - 32) + sm.start()
    return None


def _marker_depth(marker: str) -> int:
    low = marker.lower()
    if low.endswith("%252f%252f"):
        return 2
    if low.endswith("%2f%2f"):
        return 1
    return 0


def _skip_ipv6_bracket(text: str, start: int) -> int:
    close_i = text.find("]", start + 1, min(len(text), start + 64))
    if close_i <= start + 1:
        return -1
    body = text[start + 1:close_i]
    if ":" in body and _IPV6_BODY_RE.match(body) is not None:
        return close_i + 1
    return -1


def _is_redacted_before_slash(text: str, auth_start: int, slash_pos: int, depth: int) -> bool:
    if _REDACTED_ONLY_RE.match(text[auth_start:slash_pos]) is None:
        return False
    if depth == 0:
        return text[slash_pos:slash_pos + 2] != "/@"
    tail = text[slash_pos:slash_pos + 10].lower()
    if depth == 1:
        return not (tail.startswith("%2f%40") or tail.startswith("%2f@"))
    return not (tail.startswith("%252f%2540") or tail.startswith("%252f%40"))


def _redact_uri_credentials(text: str) -> str:
    low = text.lower()
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text
    if "://" not in text and "//" not in text and "%2f%2f" not in low and "%252f%252f" not in low:
        return text
    out: list[str] = []
    prev_out = 0
    pos = 0
    length = len(text)
    uri_marker_search = _URI_MARKER_RE.search
    d0_jump_search = _URI_D0_JUMP_RE.search
    d0_slash_search = _URI_D0_AFTER_SLASH_RE.search
    enc_jump_search = _URI_ENC_JUMP_RE.search
    hard_stops = _HARD_URI_STOP_CHARS
    while pos < length:
        m = uri_marker_search(text, pos)
        if m is None:
            break
        marker = m.group(0)
        marker_low = marker.lower()
        depth = _marker_depth(marker)
        in_query_param = (
            marker_low.startswith("=")
            or marker_low.startswith("%3d")
            or marker_low.startswith("%253d")
            or (m.start() > 0 and text[m.start() - 1] == "=")
        )
        auth_start = m.end()
        j = auth_start
        if depth == 0 and j < length and text[j] == "[":
            ipv6_end = _skip_ipv6_bracket(text, j)
            if ipv6_end != -1:
                j = ipv6_end
        saw_colon = False
        after_colon = -1
        first_slash = False
        last_at_pos = -1
        last_at_len = 0
        nested_start: int | None = None

        if depth == 0:
            while j < length:
                jm = d0_slash_search(text, j) if (first_slash and last_at_pos == -1) else d0_jump_search(text, j)
                if jm is None:
                    j = length
                    break
                j = jm.start()
                hit = jm.group(0)
                if hit == "://":
                    if j > auth_start:
                        look = text[max(auth_start, j - 32):j]
                        sm = _URI_SCHEME_TAIL_RE.search(look)
                        if sm is not None:
                            ns = max(auth_start, j - 32) + sm.start()
                            if ns > auth_start:
                                nested_start = ns
                                break
                    j += 3
                    continue
                if hit == "@":
                    last_at_pos = j
                    last_at_len = 1
                    j += 1
                    continue
                if hit == ":":
                    if j > auth_start and text[j:j + 3] == "://":
                        look = text[max(auth_start, j - 32):j]
                        sm = _URI_SCHEME_TAIL_RE.search(look)
                        if sm is not None:
                            ns = max(auth_start, j - 32) + sm.start()
                            if ns > auth_start:
                                nested_start = ns
                                break
                    if not first_slash and not saw_colon:
                        saw_colon = True
                        after_colon = j + 1
                    j += 1
                    continue
                if hit == "/":
                    if last_at_pos != -1:
                        break
                    if not first_slash:
                        if not saw_colon:
                            if _is_redacted_before_slash(text, auth_start, j, 0):
                                while j < length and text[j] == "/":
                                    j += 1
                                continue
                            first_slash = True
                            break
                        first_slash = True
                        port_cand = text[after_colon:j]
                        # Preserve host:port/@handle while catching slash_only_pw (u:/@host) and u:pass/@host.
                        if port_cand and port_cand.isdigit():
                            break
                    j += 1
                    continue
                if hit == "&":
                    if in_query_param:
                        break
                    j += 1
                    continue
                if hit in hard_stops:
                    break
                if hit.lower() == "%40":
                    last_at_pos = j
                    last_at_len = 3
                    j += 3
                    continue
                j += len(hit)
        else:
            while j < length:
                jm = enc_jump_search(text, j)
                if jm is None:
                    j = length
                    break
                j = jm.start()
                hit = jm.group(0)
                if _is_uri_stop(text, j, depth, in_query_param):
                    break
                tok = _match_uri_token(text, j, depth)
                if tok is not None:
                    kind, tlen = tok
                    if kind == ":":
                        if j > auth_start:
                            ns = _nested_scheme_start(text, j, auth_start)
                            if ns is not None and ns > auth_start:
                                nested_start = ns
                                break
                        if not first_slash and not saw_colon:
                            saw_colon = True
                            after_colon = j + tlen
                        j += tlen
                        continue
                    if kind == "@":
                        last_at_pos = j
                        last_at_len = tlen
                        j += tlen
                        continue
                    if kind == "/":
                        if last_at_pos != -1:
                            break
                        if not first_slash:
                            if not saw_colon:
                                if _is_redacted_before_slash(text, auth_start, j, depth):
                                    while j < length:
                                        nt = _match_uri_token(text, j, depth)
                                        if nt is not None and nt[0] == "/":
                                            j += nt[1]
                                        else:
                                            break
                                    continue
                                first_slash = True
                                break
                            first_slash = True
                            port_cand = text[after_colon:j]
                            if port_cand and port_cand.isdigit():
                                break
                        j += tlen
                        continue
                j += len(hit)

        if last_at_pos != -1:
            out.append(text[prev_out:auth_start])
            out.append(_REDACTED)
            prev_out = last_at_pos
            pos = last_at_pos + last_at_len
        elif nested_start is not None:
            pos = nested_start
        else:
            pos = max(j, auth_start)

    if not out:
        return text
    out.append(text[prev_out:])
    return "".join(out)


def _redact_bare_segment(seg: str, key_lower: str) -> str:
    low = seg.lower()
    if "%253a" in low and "%2540" in low:
        colon, slash, at = "%253a", "%252f", "%2540"
    elif "%3a" in low and "%40" in low:
        colon, slash, at = "%3a", "%2f", "%40"
    elif key_lower in _URL_PARAM_NAMES and ":" in seg and "@" in seg:
        colon, slash, at = ":", "/", "@"
    else:
        return seg

    c_idx = low.find(colon)
    if c_idx <= 0:
        return seg
    prefix = low[:c_idx]
    if prefix in _NON_CRED_SCHEMES:
        return seg
    first_slash = low.find(slash)
    if first_slash != -1 and first_slash < c_idx:
        return seg
    after_colon = c_idx + len(colon)
    if first_slash != -1:
        port_cand = seg[after_colon:first_slash]
        if port_cand and port_cand.isdigit():
            return seg
    # Bound scan at first delimiter after the last @ seen before a post-@ slash.
    last_at = -1
    scan = 0
    while scan < len(low):
        nxt_at = low.find(at, scan)
        if nxt_at == -1:
            break
        if first_slash != -1 and last_at != -1:
            post_slash = low.find(slash, last_at + len(at))
            if post_slash != -1 and post_slash < nxt_at:
                break
        last_at = nxt_at
        scan = nxt_at + len(at)
    if last_at <= c_idx:
        return seg
    return _REDACTED + seg[last_at:]


def _redact_bare_param_uri_creds(text: str) -> str:
    low = text.lower()
    if ":" not in text and "%3a" not in low and "%253a" not in low:
        return text
    has_at = "@" in text or "%40" in low or "%2540" in low
    has_eq = "=" in text or "%3d" in low or "%253d" in low
    if not has_at or not has_eq:
        return text

    def _repl(m: re.Match[str]) -> str:
        key, sep, val = m.group(1), m.group(2), m.group(3)
        key_lower = key.lower()
        parts = _PARAM_SEP_SPLIT_RE.split(val)
        if len(parts) == 1:
            new_val = _redact_bare_segment(val, key_lower)
            return m.group(0) if new_val == val else f"{key}{sep}{new_val}"
        seps = _PARAM_SEP_SPLIT_RE.findall(val)
        rebuilt: list[str] = []
        changed = False
        for idx, part in enumerate(parts):
            eq_idx = part.find("=")
            if eq_idx == -1:
                new_part = _redact_bare_segment(part, key_lower)
            else:
                sub_k = part[:eq_idx]
                sub_v = part[eq_idx + 1:]
                new_v = _redact_bare_segment(sub_v, sub_k.lower())
                new_part = f"{sub_k}={new_v}" if new_v != sub_v else part
            if new_part != part:
                changed = True
            rebuilt.append(new_part)
            if idx < len(seps):
                rebuilt.append(seps[idx])
        return f"{key}{sep}{''.join(rebuilt)}" if changed else m.group(0)

    return _PARAM_PAIR_RE.sub(_repl, text)


def _redact_digest(m: re.Match[str]) -> str:
    prefix = (m.group(1) or "") + m.group(2)
    body = m.group(3)
    body_low = body.lower()
    if not any(k in body_low for k in ("username=", "response=", "cnonce=", "opaque=", "nonce=")):
        return m.group(0)

    def _field(fm: re.Match[str]) -> str:
        name, val = fm.group(1), fm.group(2)
        if val.startswith('"'):
            return f'{name}="{_REDACTED}"' if val.endswith('"') else f'{name}="{_REDACTED}'
        return f"{name}={_REDACTED}"

    return prefix + _DIGEST_FIELD_RE.sub(_field, body)


def _redact_cookie_header(m: re.Match[str]) -> str:
    prefix, body = m.group(1), m.group(2)
    if "=" not in body:
        return prefix + _REDACTED
    return prefix + _COOKIE_PAIR_RE.sub(lambda pm: f"{pm.group(1)}{_REDACTED}", body)


def _is_bearer_secret(tok: str) -> bool:
    if _REDACTED_PREFIX_RE.match(tok):
        return True
    if len(tok) >= 24:
        return True
    if len(tok) >= 6:
        has_lower = any("a" <= c <= "z" for c in tok)
        has_upper = any("A" <= c <= "Z" for c in tok)
        if (has_lower and has_upper) or _ALL_UPPER_TOKEN_RE.match(tok):
            return True
        if _TOKEN_SHAPE_RE.search(tok):
            return True
    return False


def _is_basic_secret(tok: str) -> bool:
    if _REDACTED_PREFIX_RE.match(tok):
        return True
    return bool(_BASIC_CHARS_RE.match(tok) and _BASIC_SIGNAL_RE.search(tok))


def _redact_kv_secret(m: re.Match[str]) -> str:
    kq = m.group("kq")
    key = m.group("key")
    sep = m.group("sep")
    if m.group("dq") is not None:
        val = m.group("dval")
        if val == "":
            return m.group(0)
        return f'{kq}{key}{kq}{sep}"{_REDACTED}"' if m.group(0).endswith('"') else f'{kq}{key}{kq}{sep}"{_REDACTED}'
    if m.group("sq") is not None:
        val = m.group("sval")
        if val == "":
            return m.group(0)
        return f"{kq}{key}{kq}{sep}'{_REDACTED}'" if m.group(0).endswith("'") else f"{kq}{key}{kq}{sep}'{_REDACTED}"
    val = m.group("uval")
    if "%3d" in sep.lower() or "%253d" in sep.lower():
        split_m = _PARAM_SEP_SPLIT_RE.search(val)
        if split_m is not None:
            return f"{kq}{key}{kq}{sep}{_REDACTED}{val[split_m.start():]}"
    return f"{kq}{key}{kq}{sep}{_REDACTED}"


_BARE_RAW_BOUND_CHARS = frozenset(" \t\r\n?#\"'<>)}&,;\\/=")
_BARE_ENC_BOUND_RE = re.compile(
    r"%25(?:26|3[Ff]|23|3[Bb]|2[Ff]|3[Dd]|20|2[Cc]|22|27)"
    r"|%(?:26|3[Ff]|23|3[Bb]|2[Ff]|3[Dd]|20|2[Cc]|22|27)",
    re.IGNORECASE,
)


def _find_bare_auth_start(text: str, min_pos: int, c_pos: int, depth: int) -> int:
    bound = _BARE_RAW_BOUND_CHARS
    k = c_pos - 1
    while k >= min_pos:
        if text[k] in bound:
            break
        k -= 1
    start = k + 1
    if depth >= 1 and "%" in text[start:c_pos]:
        for bm in _BARE_ENC_BOUND_RE.finditer(text, start, c_pos):
            start = bm.end()
    return start


def _redact_bare_authorities(text: str) -> str:
    low = text.lower()
    if "@" not in text and "%40" not in low and "%2540" not in low:
        return text
    if ":" not in text and "%3a" not in low and "%253a" not in low:
        return text
    out: list[str] = []
    prev_out = 0
    pos = 0
    length = len(text)
    colon_search = _BARE_COLON_RE.search
    d0_jump = _BARE_D0_JUMP_RE.search
    d0_slash = _BARE_D0_AFTER_SLASH_RE.search
    enc_jump = _URI_ENC_JUMP_RE.search
    bare_stops = _BARE_STOP_CHARS
    while pos < length:
        cm = colon_search(text, pos)
        if cm is None:
            break
        c_pos = cm.start()
        c_tok = cm.group(0)
        c_len = len(c_tok)
        depth = 2 if c_len == 5 else (1 if c_len == 3 else 0)
        auth_start = _find_bare_auth_start(text, pos, c_pos, depth)
        if depth == 0 and auth_start < c_pos and text[auth_start] == "[":
            ipv6_end = _skip_ipv6_bracket(text, auth_start)
            if ipv6_end != -1 and c_pos < ipv6_end:
                pos = ipv6_end
                continue
        prefix = text[auth_start:c_pos].lower()
        if prefix in _NON_CRED_SCHEMES:
            nxt = c_pos + c_len
            if depth == 0 and text[nxt:nxt + 2] == "//":
                nxt += 2
                if nxt < length and text[nxt] == "[":
                    ipv6_end = _skip_ipv6_bracket(text, nxt)
                    if ipv6_end != -1:
                        nxt = ipv6_end
            pos = nxt
            continue
        if prefix == "" and depth == 0 and text[c_pos:c_pos + 3] == "://":
            pos = c_pos + 3
            continue

        j = c_pos + c_len
        after_colon = j
        first_slash = False
        last_at_pos = -1
        last_at_len = 0
        if depth == 0:
            while j < length:
                jm = d0_slash(text, j) if (first_slash and last_at_pos == -1) else d0_jump(text, j)
                if jm is None:
                    j = length
                    break
                j = jm.start()
                hit = jm.group(0)
                if hit == "://":
                    break
                if hit == "@":
                    last_at_pos = j
                    last_at_len = 1
                    j += 1
                    continue
                if hit == ":":
                    if text[j:j + 3] == "://":
                        break
                    j += 1
                    continue
                if hit == "/":
                    if last_at_pos != -1:
                        break
                    if not first_slash:
                        first_slash = True
                        port_cand = text[after_colon:j]
                        if port_cand and port_cand.isdigit():
                            break
                    j += 1
                    continue
                if hit in bare_stops:
                    break
                if hit.lower() == "%40":
                    last_at_pos = j
                    last_at_len = 3
                    j += 3
                    continue
                j += len(hit)
        else:
            while j < length:
                jm = enc_jump(text, j)
                if jm is None:
                    j = length
                    break
                j = jm.start()
                hit = jm.group(0)
                hit_low = hit.lower()
                if hit in bare_stops or hit_low in ("%26", "%3f", "%23", "%3b", "%2526", "%253f", "%2523", "%253b"):
                    break
                tok = _match_uri_token(text, j, depth)
                if tok is not None:
                    kind, tlen = tok
                    if kind == ":":
                        if _nested_scheme_start(text, j, auth_start) is not None:
                            break
                        j += tlen
                        continue
                    if kind == "@":
                        last_at_pos = j
                        last_at_len = tlen
                        j += tlen
                        continue
                    if kind == "/":
                        if last_at_pos != -1:
                            break
                        if not first_slash:
                            first_slash = True
                            port_cand = text[after_colon:j]
                            if port_cand and port_cand.isdigit():
                                break
                        j += tlen
                        continue
                j += len(hit)

        if last_at_pos != -1:
            out.append(text[prev_out:auth_start])
            out.append(_REDACTED)
            prev_out = last_at_pos
            pos = last_at_pos + last_at_len
        else:
            pos = max(j, c_pos + c_len)

    if not out:
        return text
    out.append(text[prev_out:])
    return "".join(out)


def _scan_escaped_quote(text: str, start: int, qch: str, qbs: int) -> tuple[int, bool]:
    length = len(text)
    scanner = _QUOTE_SCAN_DQ_RE.search if qch == '"' else _QUOTE_SCAN_SQ_RE.search
    i = start
    while i < length:
        m = scanner(text, i)
        if m is None:
            return length, False
        idx = m.start()
        if m.group(0) == "\\":
            bs_end = idx
            while bs_end < length and text[bs_end] == "\\":
                bs_end += 1
            n_bs = bs_end - idx
            if bs_end < length and text[bs_end] == qch:
                if qbs == 0:
                    if n_bs % 2 == 0:
                        return bs_end, True
                    i = bs_end + 1
                    continue
                if n_bs == 1:
                    return idx, True
                if n_bs % 2 == 0:
                    return bs_end, False
                i = bs_end + 1
                continue
            i = bs_end + 1 if (n_bs % 2 == 1 and bs_end < length) else bs_end
            continue
        if qbs == 0:
            return idx, True
        return idx, False
    return length, False


def _match_open_quote(text: str, pos: int) -> str:
    if pos >= len(text):
        return ""
    ch = text[pos]
    if ch in ('"', "'"):
        return ch
    if ch == "\\" and pos + 1 < len(text) and text[pos + 1] in ('"', "'"):
        return text[pos:pos + 2]
    return ""


def _skip_hws(text: str, pos: int) -> int:
    length = len(text)
    while pos < length and text[pos] in (" ", "\t"):
        pos += 1
    return pos


def _scan_auth_unit(text: str, pos: int) -> tuple[int, str, bool]:
    """Scan one quoted or unquoted auth token (including key="quoted" params). Returns (end, raw_tok, is_quoted)."""
    length = len(text)
    if pos >= length:
        return pos, "", False
    oq = _match_open_quote(text, pos)
    if oq:
        q_start = pos + len(oq)
        q_end, found = _scan_escaped_quote(text, q_start, oq[-1], len(oq) - 1)
        end = q_end + (len(oq) if found else 0)
        return end, text[q_start:q_end], True
    scan_from = pos
    while scan_from < length:
        em = _AUTH_UNQUOTED_END_RE.search(text, scan_from)
        end = length if em is None else em.start()
        if end < length and text[end] == "]":
            if end >= scan_from + 9 and text[end - 9:end + 1].upper() == "[REDACTED]":
                scan_from = end + 1
                continue
            if end == scan_from and text[pos:end + 1].upper() == "[[REDACTED]]":
                scan_from = end + 1
                continue
        break
    else:
        end = length
    tok = text[pos:end]
    eq_i = tok.find("=")
    if eq_i > 0:
        val_pos = pos + eq_i + 1
        voq = _match_open_quote(text, val_pos)
        if voq:
            q_start = val_pos + len(voq)
            q_end, found = _scan_escaped_quote(text, q_start, voq[-1], len(voq) - 1)
            end = q_end + (len(voq) if found else 0)
            return end, text[pos:end], False
    return end, tok, False


_SMUG_AUTH_SCHEMES = frozenset(("bearer", "basic", "token", "negotiate", "hawk", "digest", "oauth", "dpop"))


def _consume_auth_tail(text: str, pos: int, consume_kv_commas: bool, saw_redacted: bool) -> int:
    length = len(text)
    cur = pos
    while cur < length:
        nxt = _skip_hws(text, cur)
        if nxt >= length:
            break
        ch = text[nxt]
        if ch == ",":
            if not consume_kv_commas:
                break
            after_c = _skip_hws(text, nxt + 1)
            if _AUTH_KV_START_RE.match(text[after_c:after_c + 40]) is None:
                break
            u_end, _, _ = _scan_auth_unit(text, after_c)
            if u_end <= after_c:
                break
            cur = u_end
            continue
        if ch in ";<>}\r\n]":
            if ch == "]" and text[nxt:nxt + 10].upper().startswith("[REDACTED]"):
                pass
            else:
                break
        if nxt == cur and (ch in "\"'" or (ch == "\\" and nxt + 1 < length and text[nxt + 1] in "\"'")):
            break
        if not saw_redacted:
            if not consume_kv_commas:
                break
            if _AUTH_KV_START_RE.match(text[nxt:nxt + 40]) is None:
                break
        u_end, u_tok, u_quoted = _scan_auth_unit(text, nxt)
        if u_end <= nxt:
            break
        if not u_quoted and u_tok.endswith(":") and not u_tok.startswith("["):
            break
        cur = u_end
        if _REDACTED_ONLY_RE.match(u_tok.strip()) is not None:
            saw_redacted = True
        elif "=" in u_tok and not u_quoted:
            consume_kv_commas = True
        elif saw_redacted:
            if not u_quoted and u_tok.lower() in _SMUG_AUTH_SCHEMES:
                continue
            # Consume one trailing smuggled credential token after [REDACTED], keeping loop open if more [REDACTED].
            saw_redacted = False
            continue
    return cur


def _format_quoted_auth_value(inner: str) -> str:
    stripped = inner.strip()
    if not stripped:
        return inner
    sp_m = re.search(r"[ \t]+", stripped)
    if sp_m is not None:
        first = stripped[:sp_m.start()]
        if _SCHEME_WORD_RE.match(first) is not None and _REDACTED_ONLY_RE.match(first) is None:
            return f"{first} {_REDACTED}"
    return _REDACTED


def _redact_auth_headers(text: str) -> str:
    out: list[str] = []
    prev_out = 0
    pos = 0
    length = len(text)
    key_search = _AUTH_KEY_RE.search
    while pos < length:
        m = key_search(text, pos)
        if m is None:
            break
        kq = m.group("kq")
        val_start = m.end()
        if val_start >= length:
            break
        if kq is not None:
            if text.startswith(kq, val_start):
                q_start = val_start + len(kq)
                q_end, found = _scan_escaped_quote(text, q_start, kq[-1], len(kq) - 1)
                inner = text[q_start:q_end]
                if not inner.strip():
                    pos = q_end + (len(kq) if found else 0)
                    continue
                repl = _format_quoted_auth_value(inner)
                out.append(text[prev_out:q_start])
                out.append(repl)
                prev_out = q_end
                pos = q_end + (len(kq) if found else 0)
                continue
            if text[val_start:val_start + 4].lower() in ("null", "none", "true") or text[val_start:val_start + 5].lower() == "false":
                pos = val_start + 4
                continue
            pos = val_start
            continue

        # Unquoted header key (Authorization: ... / Proxy-Authorization: ...).
        low_head = text[val_start:val_start + 24].lower()
        if low_head.startswith("digest ") or low_head.startswith("digest\t"):
            pos = val_start + 7
            continue
        if low_head.startswith("aws4-hmac-sha256 ") or low_head.startswith("aws4-hmac-sha256\t"):
            pos = val_start + 17
            continue

        oq = _match_open_quote(text, val_start)
        if oq:
            q_start = val_start + len(oq)
            q_end, found = _scan_escaped_quote(text, q_start, oq[-1], len(oq) - 1)
            close_pos = q_end + (len(oq) if found else 0)
            inner = text[q_start:q_end]
            stripped = inner.strip()
            after_ws = _skip_hws(text, close_pos)
            has_tail = after_ws < length and text[after_ws] not in ",;<>\r\n}]"
            if has_tail and _REDACTED_ONLY_RE.match(stripped) is not None:
                end_pos = _consume_auth_tail(text, close_pos, consume_kv_commas=True, saw_redacted=True)
                out.append(text[prev_out:val_start])
                out.append(_REDACTED)
                prev_out = end_pos
                pos = end_pos
                continue
            if not stripped:
                pos = close_pos
                continue
            repl = _format_quoted_auth_value(inner)
            if has_tail and repl.endswith(_REDACTED):
                end_pos = _consume_auth_tail(text, close_pos, consume_kv_commas=True, saw_redacted=True)
                out.append(text[prev_out:q_start])
                out.append(repl)
                out.append(oq if found else "")
                prev_out = end_pos
                pos = end_pos
                continue
            out.append(text[prev_out:q_start])
            out.append(repl)
            prev_out = q_end
            pos = close_pos
            continue

        u_end, first_tok, _ = _scan_auth_unit(text, val_start)
        if u_end <= val_start or not first_tok:
            pos = val_start + 1
            continue
        if _REDACTED_ONLY_RE.match(first_tok) is not None:
            end_pos = _consume_auth_tail(text, u_end, consume_kv_commas=True, saw_redacted=True)
            out.append(text[prev_out:val_start])
            out.append(_REDACTED)
            prev_out = end_pos
            pos = end_pos
            continue
        if _SCHEME_WORD_RE.match(first_tok) is not None:
            sp_end = _skip_hws(text, u_end)
            if sp_end > u_end and sp_end < length and text[sp_end] not in ",;<>\r\n}]":
                c_end, c_tok, c_quoted = _scan_auth_unit(text, sp_end)
                if c_end > sp_end and (c_quoted or not c_tok.endswith(":")):
                    is_red = _REDACTED_ONLY_RE.match(c_tok.strip()) is not None
                    is_kv = (not c_quoted) and ("=" in c_tok)
                    end_pos = c_end
                    if is_red or is_kv or first_tok.lower() == "hawk":
                        end_pos = _consume_auth_tail(
                            text, c_end, consume_kv_commas=(is_kv or first_tok.lower() == "hawk"), saw_redacted=is_red
                        )
                    out.append(text[prev_out:sp_end])
                    out.append(_REDACTED)
                    prev_out = end_pos
                    pos = end_pos
                    continue
        if first_tok.endswith(":"):
            pos = u_end
            continue
        out.append(text[prev_out:val_start])
        out.append(_REDACTED)
        prev_out = u_end
        pos = u_end

    if not out:
        return text
    out.append(text[prev_out:])
    return "".join(out)


def _redact_standalone_auth(text: str) -> str:
    out: list[str] = []
    prev_out = 0
    pos = 0
    length = len(text)
    search = _STANDALONE_AUTH_RE.search
    while pos < length:
        m = search(text, pos)
        if m is None:
            break
        scheme_low = m.group("scheme").lower()
        val_start = m.end()
        if val_start >= length:
            break
        u_end, tok, is_quoted = _scan_auth_unit(text, val_start)
        if u_end <= val_start:
            pos = val_start
            continue
        stripped = tok.strip()
        if _REDACTED_ONLY_RE.match(stripped) is not None:
            end_pos = _consume_auth_tail(text, u_end, consume_kv_commas=False, saw_redacted=True)
            out.append(text[prev_out:val_start])
            out.append(_REDACTED)
            prev_out = end_pos
            pos = end_pos
            continue
        if is_quoted:
            if not stripped:
                pos = u_end
                continue
            oq = _match_open_quote(text, val_start)
            out.append(text[prev_out:val_start])
            out.append(f"{oq}{_REDACTED}{oq}" if u_end >= val_start + 2 * len(oq) else f"{oq}{_REDACTED}")
            prev_out = u_end
            pos = u_end
            continue
        is_sec = _is_bearer_secret(tok) if scheme_low == "bearer" else _is_basic_secret(tok)
        if is_sec:
            end_pos = u_end
            if _REDACTED_PREFIX_RE.match(tok) is not None:
                end_pos = _consume_auth_tail(text, u_end, consume_kv_commas=False, saw_redacted=True)
            out.append(text[prev_out:val_start])
            out.append(_REDACTED)
            prev_out = end_pos
            pos = end_pos
        else:
            pos = u_end

    if not out:
        return text
    out.append(text[prev_out:])
    return "".join(out)


def sanitize_diagnostic(raw: object, limit: int | None = None) -> str:
    """Linear-time, idempotent sanitizer for untrusted diagnostic text.

    Strips ANSI/terminal escapes (incl. unterminated OSC/DCS/SOS/PM/APC/CSI), C0/C1 controls
    (incl. CR/VT/FF/NEL), BiDi/format chars, surrogates, and Unicode line separators (Zl/Zp);
    redacts PEM private keys, URI credentials (raw, single/double percent-encoded,
    protocol-relative double slashes, bare `user:secret@host` authorities, bare encoded query
    values, slash-only passwords, and `[REDACTED]` smuggling), HTTP auth headers (incl.
    JSON-quoted/escaped keys and arbitrary auth schemes), SigV4, Digest, well-known API tokens,
    matrix session IDs, and secret key=value pairs (incl. `%5F`/`%255F`/`%23`/`%2523`) while
    preserving benign prose.
    """
    if type(raw) is not str:
        return ""
    if not raw:
        return ""

    text = _ANSI_RE.sub("", raw) if _ANSI_HINT_RE.search(raw) is not None else raw
    text = _LINE_SEP_RE.sub(" ", text)
    text = _ASCII_CTRL_RE.sub("", text)
    if not text.isascii():
        cat = unicodedata.category
        unsafe = _UNSAFE_UNICODE_CATS
        text = "".join(ch for ch in text if cat(ch) not in unsafe)

    text = _redact_pem_blocks(text)
    text = _redact_uri_credentials(text)
    text = _redact_bare_param_uri_creds(text)
    text = _redact_bare_authorities(text)
    low = text.lower()
    if "authorization" in low:
        text = _redact_auth_headers(text)
    if ":" in text and _SENSITIVE_HDR_HINT_RE.search(text) is not None:
        text = _SENSITIVE_HEADER_RE.sub(lambda m: f"{m.group(1)}{_REDACTED}", text)
    if "cookie" in low:
        text = _COOKIE_HEADER_RE.sub(_redact_cookie_header, text)
    if "aws4-hmac-sha256" in low:
        text = _SIGV4_HEADER_RE.sub(
            lambda m: m.group(1) + _SIGV4_KV_RE.sub(lambda km: f"{km.group(1)}={_REDACTED}", m.group(2)),
            text,
        )
    if "digest" in low and any(k in low for k in ("username=", "response=", "cnonce=", "opaque=", "nonce=")):
        text = _DIGEST_HEADER_RE.sub(_redact_digest, text)
    if "bearer" in low or "basic" in low:
        text = _redact_standalone_auth(text)
    text = _TOKEN_PREFIX_RE.sub(_REDACTED, text)
    if ("=" in text or ":" in text or "%3d" in low or "%253d" in low) and _KV_KEY_HINT_RE.search(text) is not None:
        text = _KV_SECRET_RE.sub(_redact_kv_secret, text)

    if type(limit) is int and limit >= 0 and len(text) > limit:
        return text[:limit]
    return text


def _normalize(p: str) -> str:
    segs: list[str] = []
    for seg in p.replace("\\", "/").split("/"):
        seg = seg.split(";", 1)[0].strip()
        if seg in ("", "."):
            continue
        if seg == "..":
            if segs:
                segs.pop()
            continue
        segs.append(seg)
    return "/" + "/".join(segs).lower()


def canonical_routes(path: str) -> list[str]:
    """Every route an upstream might read from a request target: the raw target normalized after 0..5 rounds of
    percent-decoding (a server that decodes once, twice or never must not see something strict mode did not).
    '#' and '?' are split once, on the raw target only; a decoded one is data. The last entry is the deepest."""
    if type(path) is not str:
        return ["/"]
    p = path.split("#", 1)[0].split("?", 1)[0]
    routes = [_normalize(p)]
    for _ in range(5):
        q = urllib.parse.unquote(p).replace("\x00", "")
        if q == p:
            break
        p = q
        r = _normalize(p)
        if r not in routes:
            routes.append(r)
    return routes


def canonical_route(path: str) -> str:
    """The deepest-decoded route, used to SERVE a request that strict mode already owns (forwarding keeps the raw
    target; whether strict mode applies is decided over `canonical_routes`, so a trick can only land a request in
    strict mode, never around it)."""
    return canonical_routes(path)[-1]


def is_ade_route(path: str) -> bool:
    return any((r + "/").startswith("/ade/") for r in canonical_routes(path))


def default_provider(path: str) -> str:
    """The provider the DEFAULT route would use for `path`; strict refusals are booked against it."""
    route = canonical_route(path)
    for cand in canonical_routes(path):  # a content route under ANY decoding counts as one
        if cand.endswith("/search") or any(cand.endswith(x) or f"{x}/" in cand
                                           for x in ("/scrape", "/crawl", "/map", "/extract", "/batch/scrape")):
            route = cand
            break
    if route.endswith("/search/developer"):
        return "github-search"
    if route.endswith("/search"):
        return "searxng-web"
    if any(route.endswith(s) or f"{s}/" in route for s in ("/scrape", "/crawl", "/map", "/extract", "/batch/scrape")):
        return "live-publisher-fetch"
    return "firecrawl-cloud"


_JSON_WS_RE = re.compile(r"[ \t\r\n]+")
_JSON_STR_CTRL_RE = re.compile(r'["\\\x00-\x1f]')
_JSON_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_HEX4_RE = re.compile(r"^[0-9A-Fa-f]{4}$")


class _DuplicateKeyError(ValueError):
    """Raised when a strict JSON payload contains a duplicate key."""


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _validate_json_bytes(raw: bytes, max_bytes: int = MAX_INSPECT_BODY_BYTES) -> str:
    if type(raw) is not bytes:
        raise ValueError("JSON body must be bytes")
    if len(raw) > max_bytes:
        raise ValueError("JSON body exceeds maximum size")
    text = raw.decode("utf-8")
    length = len(text)
    pos = 0
    nodes = 0
    stack: list[str] = []
    saw_root = False
    ws_match = _JSON_WS_RE.match
    str_ctrl_search = _JSON_STR_CTRL_RE.search
    num_match = _JSON_NUM_RE.match
    hex4_match = _HEX4_RE.match

    while pos < length:
        ch = text[pos]
        if ch in " \t\r\n":
            wm = ws_match(text, pos)
            pos = length if wm is None else wm.end()
            if pos >= length:
                break
            ch = text[pos]
        if ch == "{" or ch == "[":
            if not stack and saw_root:
                raise ValueError("trailing JSON data")
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds maximum")
            stack.append("}" if ch == "{" else "]")
            if len(stack) > MAX_JSON_DEPTH:
                raise ValueError("JSON nesting depth exceeds maximum")
            pos += 1
            continue
        if ch == "}" or ch == "]":
            if not stack or stack.pop() != ch:
                raise ValueError("mismatched JSON container")
            if not stack:
                saw_root = True
            pos += 1
            continue
        if ch == ":" or ch == ",":
            if not stack:
                raise ValueError("unexpected JSON punctuation")
            pos += 1
            continue
        if not stack and saw_root:
            raise ValueError("trailing JSON data")
        if ch == '"':
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds maximum")
            pos += 1
            while True:
                sm = str_ctrl_search(text, pos)
                if sm is None:
                    raise ValueError("unterminated JSON string")
                hit = sm.group(0)
                idx = sm.start()
                if hit == '"':
                    pos = idx + 1
                    break
                if hit == "\\":
                    if idx + 1 >= length:
                        raise ValueError("truncated JSON escape")
                    nxt = text[idx + 1]
                    if nxt in '"\\/bfnrt':
                        pos = idx + 2
                    elif nxt == "u":
                        hex4 = text[idx + 2:idx + 6]
                        if len(hex4) != 4 or hex4_match(hex4) is None:
                            raise ValueError("invalid JSON unicode escape")
                        code_pt = int(hex4, 16)
                        if 0xD800 <= code_pt <= 0xDFFF:
                            raise ValueError("JSON surrogate escape rejected")
                        pos = idx + 6
                    else:
                        raise ValueError("invalid JSON escape")
                else:
                    raise ValueError("unescaped control character in JSON string")
            if not stack:
                saw_root = True
            continue
        if ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds maximum")
            nm = num_match(text, pos)
            if nm is None:
                raise ValueError("invalid JSON number")
            tok = nm.group(0)
            start = 1 if ch == "-" else 0
            end_int = len(tok)
            for sep_ch in (".", "e", "E"):
                si = tok.find(sep_ch, start)
                if si != -1 and si < end_int:
                    end_int = si
            if end_int - start > MAX_JSON_INT_DIGITS:
                raise ValueError("JSON integer exceeds maximum digits")
            if ("." in tok or "e" in tok or "E" in tok) and not math.isfinite(float(tok)):
                raise ValueError("non-finite JSON float")
            pos = nm.end()
            if not stack:
                saw_root = True
            continue
        if ch == "t" and text.startswith("true", pos):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds maximum")
            pos += 4
            if not stack:
                saw_root = True
            continue
        if ch == "f" and text.startswith("false", pos):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds maximum")
            pos += 5
            if not stack:
                saw_root = True
            continue
        if ch == "n" and text.startswith("null", pos):
            nodes += 1
            if nodes > MAX_JSON_NODES:
                raise ValueError("JSON node count exceeds maximum")
            pos += 4
            if not stack:
                saw_root = True
            continue
        raise ValueError("invalid JSON token")

    if stack:
        raise ValueError("unclosed JSON container")
    if not saw_root:
        raise ValueError("empty JSON body")
    return text


def _parse_json_strict(
    raw: bytes,
    *,
    reject_all_duplicates: bool = False,
    reject_duplicate_key: str | None = None,
    max_bytes: int = MAX_INSPECT_BODY_BYTES,
) -> object:
    text = _validate_json_bytes(raw, max_bytes=max_bytes)

    def _pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj and (reject_all_duplicates or (reject_duplicate_key is not None and k == reject_duplicate_key)):
                raise _DuplicateKeyError(f"duplicate JSON key: {k}")
            obj[k] = v
        return obj

    return json.loads(
        text,
        parse_float=_parse_finite_float,
        parse_constant=_reject_json_constant,
        object_pairs_hook=_pairs_hook if (reject_all_duplicates or reject_duplicate_key is not None) else None,
    )


def _is_safe_result_url(url: str) -> bool:
    if type(url) is not str or not url or _has_unsafe_path_chars(url):
        return False
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if not scheme:
        return url.startswith("/") and not url.startswith("//")
    if scheme not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False
    if port is not None and not 1 <= port <= 65535:
        return False
    return True


class Counters:
    """Per-provider attempts and strict refusals. In memory only; never keys or text from a request."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._attempts: dict[str, int] = {}
        self._refusals: dict[str, int] = {}
        self._reasons: dict[str, int] = {}
        self.since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def attempt(self, provider: str) -> None:
        if type(provider) is not str or not provider:
            return
        with self._lock:
            self._attempts[provider] = self._attempts.get(provider, 0) + 1

    def refusal(self, provider: str, reason: str) -> None:
        if type(provider) is not str or not provider or type(reason) is not str or not reason:
            return
        with self._lock:
            self._refusals[provider] = self._refusals.get(provider, 0) + 1
            self._reasons[reason] = self._reasons.get(reason, 0) + 1

    def snapshot(self) -> dict:
        with self._lock:
            ids = set(PROVIDER_POLICY) | set(self._attempts) | set(self._refusals)
            providers = {}
            for p in sorted(ids):
                cls = PROVIDER_POLICY.get(p, (UNVERIFIED, ""))[0]
                providers[p] = {"classification": cls, "attempts": self._attempts.get(p, 0),
                                "strict_refusals": self._refusals.get(p, 0)}
            return {"since": self.since, "providers": providers, "refusal_reasons": dict(sorted(self._reasons.items()))}


def _json(status: int, doc: dict, extra: dict | None = None) -> tuple[int, dict, bytes]:
    if type(status) is not int or type(doc) is not dict:
        raise ValueError("status must be int and doc must be dict")
    headers = {"Content-Type": "application/json", POLICY_HEADER: SELECTOR_VALUE, **(extra or {})}
    return status, headers, json.dumps(doc, allow_nan=False).encode("utf-8")


def no_route(code: str, message: str, status: int = 503) -> tuple[int, dict, bytes]:
    safe_code = code if (type(code) is str and _SAFE_CODE_RE.match(code)) else sanitize_diagnostic(code, limit=64)
    safe_msg = sanitize_diagnostic(message, limit=MAX_DIAG_CHARS)
    return _json(status, {"success": False, "code": "no_unlimited_route", "reason": safe_code,
                          "error": f"no unlimited route: {safe_msg}"})


class Ineligible(Exception):
    """The corpus cannot be used for strict mode; `reason` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _read_exact_bound(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        try:
            chunk = os.read(fd, remaining)
        except InterruptedError:
            continue
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class Corpus:
    """A read-only FTS5 corpus. One lookup checks eligibility and searches on ONE connection and never writes."""

    def __init__(self, path: str, uid: int | None = None) -> None:
        self.path = path
        self.uid = os.getuid() if uid is None else uid

    def _open_vetted(self) -> tuple[int, int, str, os.stat_result]:
        if type(self.uid) is not int or type(self.path) is not str:
            raise Ineligible("corpus-untrusted-file")
        if not self.path:
            raise Ineligible("no-corpus-configured")
        if _has_unsafe_path_chars(self.path) or self.path.endswith("/"):
            raise Ineligible("corpus-untrusted-file")
        abs_path = os.path.abspath(self.path)
        parent_path, base_name = os.path.split(abs_path)
        if not parent_path or not base_name or base_name in (".", "..") or "/" in base_name:
            raise Ineligible("corpus-untrusted-file")

        dir_fd = -1
        file_fd = -1
        try:
            try:
                dir_fd = os.open(parent_path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise Ineligible("corpus-untrusted-file") from None
                raise Ineligible("corpus-unreadable") from None

            try:
                parent_st = os.fstat(dir_fd)
            except OSError:
                raise Ineligible("corpus-unreadable") from None
            if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != self.uid or parent_st.st_mode & 0o022:
                raise Ineligible("corpus-untrusted-file")

            try:
                file_fd = os.open(base_name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENXIO):
                    raise Ineligible("corpus-untrusted-file") from None
                raise Ineligible("corpus-unreadable") from None

            try:
                st = os.fstat(file_fd)
            except OSError:
                raise Ineligible("corpus-unreadable") from None
            if not stat.S_ISREG(st.st_mode) or st.st_uid != self.uid or st.st_mode & 0o022:
                raise Ineligible("corpus-untrusted-file")

            out_dir_fd, out_file_fd = dir_fd, file_fd
            dir_fd = -1
            file_fd = -1
            return out_dir_fd, out_file_fd, abs_path, st
        finally:
            if file_fd >= 0:
                os.close(file_fd)
            if dir_fd >= 0:
                os.close(dir_fd)

    def _vet(self) -> os.stat_result:
        dir_fd, file_fd, _, st = self._open_vetted()
        try:
            return st
        finally:
            os.close(file_fd)
            os.close(dir_fd)

    def _check_sidecars(self, dir_fd: int, base_name: str) -> None:
        for suffix in ("-wal", "-shm"):
            try:
                s_st = os.stat(base_name + suffix, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                raise Ineligible("corpus-unreadable") from None
            if not stat.S_ISREG(s_st.st_mode) or s_st.st_uid != self.uid or s_st.st_mode & 0o022:
                raise Ineligible("corpus-untrusted-file")
            if suffix == "-wal":
                raise Ineligible("corpus-not-rollback-journal")

    def search(self, match: str, limit: int) -> tuple[str, list[dict]]:
        """(provenance, results). Raises Ineligible for a corpus that may not be used and sqlite3.Error for a
        backend failure on an eligible one."""
        if type(match) is not str or len(match) > MAX_MATCH_CHARS:
            raise Ineligible("corpus-unreadable")
        if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
            raise Ineligible("corpus-unreadable")
        deadline_s = DEADLINE_S
        if type(deadline_s) not in (int, float) or not math.isfinite(deadline_s) or deadline_s <= 0:
            raise Ineligible("corpus-unreadable")

        dir_fd, file_fd, abs_path, before = self._open_vetted()
        base_name = os.path.basename(abs_path)
        con: sqlite3.Connection | None = None
        try:
            try:
                head = _read_exact_bound(file_fd, SQLITE_HEADER_BYTES)
            except OSError:
                raise Ineligible("corpus-unreadable") from None
            if len(head) < 20 or head[:16] != SQLITE_MAGIC:
                raise Ineligible("corpus-unreadable")
            # SQLite header bytes 18-19 are 2 for WAL: refuse before any open.
            if 2 in (head[18], head[19]):
                raise Ineligible("corpus-not-rollback-journal")
            self._check_sidecars(dir_fd, base_name)

            uri = "file:" + urllib.parse.quote(abs_path) + "?mode=ro"
            try:
                con = sqlite3.connect(uri, uri=True, timeout=2.0)
            except (sqlite3.Error, ValueError, OSError):
                raise Ineligible("corpus-unreadable") from None

            end = time.monotonic() + float(deadline_s)

            def _stop() -> int:
                return 1 if time.monotonic() > end else 0

            con.set_progress_handler(_stop, 10000)
            try:
                after = os.stat(base_name, dir_fd=dir_fd, follow_symlinks=False)
            except OSError:
                raise Ineligible("corpus-unreadable") from None
            if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino) or not stat.S_ISREG(after.st_mode):
                raise Ineligible("corpus-untrusted-file")
            try:
                con.execute("PRAGMA query_only = ON")
                con.execute("PRAGMA trusted_schema = OFF")
                mode_row = con.execute("PRAGMA journal_mode").fetchone()
                meta_rows = con.execute("SELECT key, value FROM corpus_meta").fetchmany(MAX_META_ROWS + 1)
            except sqlite3.Error:
                raise Ineligible("corpus-unreadable") from None
            if mode_row is None or len(mode_row) < 1 or type(mode_row[0]) is not str:
                raise Ineligible("corpus-unreadable")
            if mode_row[0].lower() != "delete":  # WAL can make even a read-only open touch -shm
                raise Ineligible("corpus-not-rollback-journal")
            if len(meta_rows) > MAX_META_ROWS:
                raise Ineligible("corpus-unreadable")
            meta: dict[str, object] = {}
            for entry in meta_rows:
                if len(entry) != 2 or type(entry[0]) is not str:
                    raise Ineligible("corpus-unreadable")
                meta[entry[0]] = entry[1]
            raw_prov = meta.get("provenance")
            raw_auth = meta.get("reuse_authorized")
            if type(raw_prov) is not str or type(raw_auth) is not str:
                raise Ineligible("corpus-not-authorized")
            prov = sanitize_diagnostic(raw_prov.strip(), limit=MAX_PROVENANCE_CHARS)
            if not prov or raw_auth.strip().lower() != "yes":
                raise Ineligible("corpus-not-authorized")
            rows = con.execute(
                "SELECT url, title, snippet(corpus, 2, '', '', ' … ', 48) FROM corpus "
                "WHERE corpus MATCH ? ORDER BY rank LIMIT ?",
                (match, limit),
            ).fetchmany(limit)
        finally:
            if con is not None:
                con.close()
            os.close(file_fd)
            os.close(dir_fd)

        results: list[dict] = []
        for row in rows:
            if len(row) != 3:
                continue
            u, t, d = row
            if type(u) is not str or type(t) is not str or (d is not None and type(d) is not str):
                continue
            if not _is_safe_result_url(u):
                continue
            clean_url = sanitize_diagnostic(u)
            clean_title = sanitize_diagnostic(t)
            clean_desc = sanitize_diagnostic(d or "", limit=SNIPPET_CHARS)
            results.append({"url": clean_url, "title": clean_title, "description": clean_desc, "source": LOCAL_PROVIDER})
        return prov, results


def fts_match(query: str) -> str:
    """Every whitespace token becomes a quoted phrase, so FTS5 syntax, bangs and operators are literal."""
    if type(query) is not str:
        return ""
    toks = _TOKEN_RE.findall(query)[:MAX_TOKENS]
    return " ".join('"' + t.replace('"', '""') + '"' for t in toks)


def selector_state(headers: Mapping, path: str, body: bytes | None) -> tuple[bool, str]:
    """(selected, problem). `problem` is non-empty for a selector that is present but not exactly
    "unlimited"; the caller must refuse it. Header names are matched case-insensitively and the
    handler joins repeated headers with ", ", which can never equal the exact value. A `providers`
    body key counts as the selector on every content route (search, developer search, scrape, crawl,
    map, extract), so it can never ride through to a limited provider."""
    if type(path) is not str or len(path) > MAX_PATH_CHARS or _has_unsafe_path_chars(path):
        return True, "bad-selector-value"
    if not isinstance(headers, Mapping) and not hasattr(headers, "items"):
        return True, "bad-selector-value"
    values: list[object] = []
    enc: list[str] = []
    bad_header = False
    for k, v in headers.items():
        if type(k) is not str:
            bad_header = True
            continue
        kl = k.lower()
        if kl == SELECTOR_HEADER.lower():
            values.append(v)
        elif kl == "content-encoding":
            enc.append(v.strip().lower() if type(v) is str else "__invalid__")
    selected = bool(values)
    problem = ""
    if bad_header:
        selected = True
        problem = "bad-selector-value"
    elif selected and (len(values) != 1 or type(values[0]) is not str or values[0] != SELECTOR_VALUE):
        problem = "bad-selector-value"
    if body:
        if type(body) is not bytes:
            return True, "unparseable-body"
        content = default_provider(path) != "firecrawl-cloud"
        # A content-route body we cannot read as plain JSON could still carry the selector once the upstream
        # decodes it (gzip, or nesting deeper than Python allows): refuse it locally rather than forward it.
        if content and any(e not in ("", "identity") for e in enc):
            return True, "encoded-body"
        if selected and len(body) > MAX_BODY_BYTES:
            return True, problem
        if len(body) > MAX_INSPECT_BODY_BYTES:
            if content or b"providers" in body.lower() or b"\\u" in body.lower():
                return True, "unparseable-body"
            doc: object = None
        else:
            try:
                doc = _parse_json_strict(body, reject_duplicate_key="providers")
            except _DuplicateKeyError:
                return True, "bad-selector-value"
            except (ValueError, RecursionError):
                doc = None
                if content:
                    return True, "unparseable-body"
        # A top-level `providers` key is the selector on EVERY route, so it can never ride to a provider.
        if type(doc) is dict and "providers" in doc:
            selected = True
            if (
                type(doc["providers"]) is not str
                or doc["providers"] != SELECTOR_VALUE
                or (values and (type(values[0]) is not str or values[0] != SELECTOR_VALUE))
            ):
                problem = "bad-selector-value"
    if UNLIMITED_ROUTE in canonical_routes(path):
        selected = True
    return selected, problem


PROBLEM_TEXT = {
    "bad-selector-value": "the selector value must be exactly: unlimited",
    "encoded-body": "a Content-Encoding body cannot be checked for the selector; send plain JSON",
    "unparseable-body": "the body is not JSON this router can check for the selector",
}


class Unlimited:
    def __init__(self, corpus_path: str = "", counters: Counters | None = None, log=None) -> None:
        self.corpus = Corpus(corpus_path)
        self.counters = counters if counters is not None else Counters()
        self.log = log

    def _refuse(self, provider: str, reason: str, message: str, status: int) -> tuple[int, dict, bytes]:
        self.counters.refusal(provider, reason)
        return no_route(reason, message, status)

    def handle(self, method: str, path: str, headers: Mapping, body: bytes | None) -> tuple[int, dict, bytes]:
        """Serve a selector-bearing request or an /ade/ route. Never returns without answering locally."""
        if type(path) is not str or len(path) > MAX_PATH_CHARS or _has_unsafe_path_chars(path):
            return self._refuse("firecrawl-cloud", "unsupported-route", "invalid request path", 400)
        route = canonical_route(path)
        if route == COUNTERS_ROUTE:
            if type(method) is not str or method != "GET":
                return no_route("method-not-allowed", "counters are read with GET", 405)
            return _json(200, {"success": True, **self.counters.snapshot()})
        origin = default_provider(path)
        if is_ade_route(path) and route != UNLIMITED_ROUTE:
            return self._refuse(origin, "unknown-ade-route", "unknown ADE route", 404)
        _, problem = selector_state(headers, path, body)
        if problem:
            return self._refuse(origin, problem, PROBLEM_TEXT.get(problem, PROBLEM_TEXT["bad-selector-value"]), 400)
        if route not in (UNLIMITED_ROUTE,) + SEARCH_ROUTES or type(method) is not str or method != "POST":
            return self._refuse(origin, "unsupported-route",
                                "only authenticated POST /v1/search or /v2/search can be served locally", 400)
        if body is not None and type(body) is not bytes:
            return self._refuse(LOCAL_PROVIDER, "bad-body", "the body must be a JSON object", 400)
        raw_body = body or b""
        if len(raw_body) > MAX_BODY_BYTES:
            return self._refuse(LOCAL_PROVIDER, "bad-body", "the body is too large", 413)
        try:
            doc = _parse_json_strict(raw_body, reject_all_duplicates=True)
        except (ValueError, RecursionError):
            return self._refuse(LOCAL_PROVIDER, "bad-body", "the body must be a JSON object", 400)
        if type(doc) is not dict:
            return self._refuse(LOCAL_PROVIDER, "bad-body", "the body must be a JSON object", 400)
        if "providers" in doc and (type(doc["providers"]) is not str or doc["providers"] != SELECTOR_VALUE):
            return self._refuse(origin, "bad-selector-value", "the selector value must be exactly: unlimited", 400)
        extra = sorted(k for k in doc if type(k) is not str or k not in ALLOWED_FIELDS)
        if extra:
            return self._refuse(
                origin,
                "unsupported-field",
                "unsupported field(s): " + ", ".join(sanitize_diagnostic(k, limit=40) for k in extra),
                400,
            )
        query = doc.get("query")
        limit = doc.get("limit", DEFAULT_LIMIT)
        if (
            type(query) is not str
            or not query.strip()
            or len(query) > MAX_QUERY_CHARS
            or _has_unsafe_query_chars(query)
        ):
            return self._refuse(LOCAL_PROVIDER, "bad-query", "query must be 1-512 characters", 400)
        if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
            return self._refuse(LOCAL_PROVIDER, "bad-limit", f"limit must be an integer 1-{MAX_LIMIT}", 400)
        if LOCAL_PROVIDER not in UNLIMITED_PROVIDERS:
            return self._refuse(LOCAL_PROVIDER, "provider-not-unlimited",
                                "local provider is not classified unlimited", 503)
        try:
            provenance, results = self.corpus.search(fts_match(query), limit)
        except Ineligible as exc:
            return self._refuse(LOCAL_PROVIDER, exc.reason, exc.reason.replace("-", " "), 503)
        except sqlite3.Error as exc:
            self.counters.attempt(LOCAL_PROVIDER)
            return _json(500, {"success": False, "code": "local_error",
                               "error": f"local corpus error: {sanitize_diagnostic(type(exc).__name__, limit=64)}"})
        self.counters.attempt(LOCAL_PROVIDER)
        out = {"success": True, "data": {"web": results}, "providers": SELECTOR_VALUE, "provenance": provenance}
        if not results:
            out["warning"] = "coverage notice: the authorized local corpus has no match; no upstream provider was used"
        return _json(200, out)


def build_unlimited(env) -> Unlimited:
    if not hasattr(env, "get"):
        return Unlimited("")
    raw = env.get("FIRECRAWL_ROUTER_UNLIMITED_CORPUS")
    if raw is None or raw == "":
        return Unlimited("")
    if type(raw) is not str:
        return Unlimited("")
    if _has_unsafe_path_chars(raw):
        return Unlimited(raw)
    return Unlimited(raw.strip())
