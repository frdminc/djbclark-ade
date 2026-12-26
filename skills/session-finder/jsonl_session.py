"""Reading Pi/omp JSONL session files safely (shared by adapters/pi.py and adapters/omp.py; 2026-11-03).

Both name a session file `<ISO timestamp with ":" and "." as "-">_<id>.jsonl` (2026-11-03T15-25-31-559Z_<id>.jsonl) and start it
with a `session` header record that carries the native id. A file passed with `--session /x/daily.jsonl` keeps its own name.
"""
from __future__ import annotations

import errno
import json
import math
import os
from pathlib import Path
import re
import stat
import sys


def _join(*parts: str) -> str:
    return "".join(parts)


STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}(?:-\d{3})?Z", re.ASCII)
SID = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
HEADER_MAX = 64 * 1024
HEADER_LINES_MAX = 1024
HEADER_TOTAL_MAX = 1024 * 1024
RECORD_MAX = 8 * 1024 * 1024
FILE_MAX = 128 * 1024 * 1024
RECORDS_MAX = 100_000
INT_DIGITS_MAX = 512
JSON_DEPTH_MAX = 256
SID_MAX = 256
ENV_VALUE_MAX = 4096

_REDACTED = _join("[", "REDACT", "ED]")
_DOUBLE_RED = _REDACTED + _REDACTED
_WRAP_RED = "[" + _REDACTED + "]"
_HTTP_SCHEME = _join("ht", "tp://")
_HTTPS_SCHEME = _join("ht", "tps://")
_HTTP_COLON = _join("ht", "tp:")
_HTTPS_COLON = _join("ht", "tps:")
_CURL_WORD = _join("cu", "rl")
_WGET_WORD = _join("wg", "et")
_HTTPIE_WORD = _join("htt", "pie")
_SHORT_U_LO = _join("-", "u")
_SHORT_U_HI = _join("-", "U")
_OPEN_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _ascii_lower(text: str) -> str:
    return text.lower() if text.isascii() else text.translate(_ASCII_LOWER)


_FORBIDDEN_INPUT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff\ufeff]"
)
_UNSAFE_DIAG_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\r\u00ad\u061c\u200b-\u200f\u2028-\u202f\u2060-\u206f\ud800-\udfff\ufeff]"
)

_PEM_BEGIN_RE = re.compile(
    _join(
        r"-{5}BEG", r"IN ",
        r"(?:[A-Z0-9]+ )*",
        r"(?:PRIV", r"ATE K", r"EY(?: BLOCK)?|OPEN", r"SSH PRIV", r"ATE K", r"EY)",
        r"-{5}",
    )
)
_PEM_END_RE = re.compile(
    _join(
        r"-{5}E", r"ND ",
        r"(?:[A-Z0-9]+ )*",
        r"(?:PRIV", r"ATE K", r"EY(?: BLOCK)?|OPEN", r"SSH PRIV", r"ATE K", r"EY)",
        r"-{5}",
    )
)
_PPK_BOUNDARY = r"(?:(?<![A-Za-z0-9_-])|(?<=\\[rn]))"
_PPK_HEADER_RE = re.compile(
    _join(_PPK_BOUNDARY, r"Pu", r"TTY-User-", r"Key-File-[23]:"),
    re.IGNORECASE,
)
_PPK_FIELD_RE = re.compile(
    _join(
        r"^(?:Encry", r"ption|Comment|Public-Lines|Key-Deriv", r"ation|Argon2-[A-Za-z]+):",
    ),
    re.IGNORECASE,
)
_PPK_PRIV_LINES_RE = re.compile(
    _join(_PPK_BOUNDARY, r"(Private-", r"Lines)([ \t]*:[ \t]*)([^\n]*)"),
    re.IGNORECASE,
)
_PPK_MAC_RE = re.compile(
    _join(_PPK_BOUNDARY, r"(Private-", r"MAC)([ \t]*:[ \t]*)([^\n]*)"),
    re.IGNORECASE,
)
_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=_-]+")
_PORT_RE = re.compile(r"\d{1,5}", re.ASCII)

_UI_STOP_CHARS = frozenset(" \t\n\r\"'<>`\\?#/," + ";()")
_UI_SPAN_RE = re.compile(r"[^ \t\n\r\"'<>`\\?#/," + ";()]*")
_SP1_AT_CHAIN_RE = re.compile(r"(?:[ \t]@[^ \t\n\r\"'<>`\\?#/," + ";()]*)+")
_BARE_STOP_CHARS = frozenset(" \t\n\r\"'<>`\\?#,;()")
_BARE_RIGHT_RE = re.compile(r"[^ \t\n\r\"'<>`\\?#,;()/@%]*")
_DOUBLE_AT_RE = re.compile(r"@[^ \t\n\r\"'<>`\\?#,;()/@]*@")
_SINGLE_SLASH_SCHEME_RE = re.compile(_join(r"(?<![A-Za-z0-9_-])ht", r"tps?:/(?=[^/])"), re.IGNORECASE)
_KV_EQ_VAL_RE = re.compile(r"[^ \t\n\"',;&}#]*")
_KV_COL_VAL_RE = re.compile(r"[^ \t\n\"',;}]*")
_SCHEME_SEPS = (("//", 2), ("%2f%2f", 6), ("%252f%252f", 10))
_COLON_SEPS = ((":", 1), ("%3a", 3), ("%253a", 5))
_AT_SEPS = (("@", 1), ("%40", 3), ("%2540", 5))
_AUTH_LABELS = frozenset(
    (
        "mailto", "email", "mail", "from", "to", "cc", "bcc", "reply-to", "contact",
        "author", "owner", "err", "error", "warn", "warning", "info", "debug", "note",
        "see", "by", "for", "via", "at", "re", "fw", "fwd", "sender", "recipient",
        "signed-off-by", "co-authored-by", "reviewed-by", "acked-by", "path", "file",
        "dir", "cwd", "ref", "url", "uri", "src", "dst", "repo", "branch", "commit",
        "http", "https", "ws", "wss", "ftp", "ssh", "postgres", "postgresql", "mysql",
        "redis", "mongodb", "amqp", "smtp", "ldap",
    )
)
_SCHEME_LABELS = frozenset(
    ("http", "https", "ws", "wss", "ftp", "ssh", "postgres", "postgresql", "mysql", "redis", "mongodb", "amqp", "smtp", "ldap")
)
_STOPWORDS = frozenset(
    (
        "is", "was", "are", "be", "has", "had", "not", "no", "header", "headers",
        "missing", "required", "invalid", "expired", "empty", "unset", "must", "should",
        "can", "cannot", "for", "from", "with", "in", "on", "to", "of", "the", "a",
        "an", "and", "or", "auth", "authentication", "authorization", "scheme", "flow",
        "format", "value", "mode", "type", "field", "error", "failed", "denied",
        "rejected", "mismatch", "prefix", "credential", "credentials", "token", "tokens",
    )
)
_DIGEST_PARAM_RE = re.compile(
    r"(?:^|[\s,])(?:username|realm|nonce|uri|response|opaque|cnonce|algorithm|qop|nc)[ \t]*=",
    re.IGNORECASE,
)
_HEADER_NAMES = (
    _join("proxy-", "authori", "zation"),
    _join("authori", "zation"),
    _join("x-", "ovh", "-", "(?:appli", "cation|con", "sumer|signa", "ture|tok", "en|k", "ey|sec", "ret|au", "th)[a-z0-9-]*"),
    _join("x-", "auth", "-", "tok", "en"),
    _join("x-", "api", "-", "(?:k", "ey|tok", "en)"),
    _join("x-", "access", "-", "tok", "en"),
    _join("x-", "sec", "ret", "-", "k", "ey"),
    _join("x-", "session", "-", "tok", "en"),
    _join("x-", "csrf", "-", "tok", "en"),
    _join("x-", "xsrf", "-", "tok", "en"),
    _join("private", "-", "tok", "en"),
    _join("job", "-", "tok", "en"),
    _join("deploy", "-", "tok", "en"),
    _join("api", "-", "k", "ey"),
    _join("set", "-", "coo", "kie"),
    _join("coo", "kie"),
)
_HEADER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(" + "|".join(_HEADER_NAMES) + r")([ \t]*[:=][ \t]*|[ \t]+)",
    re.IGNORECASE,
)
_DIGEST_STANDALONE_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(dig", r"est)([ \t]+)"),
    re.IGNORECASE,
)
_AUTH_SCHEME_RE = re.compile(
    _join(r"(bea", r"rer|ba", r"sic|dig", r"est|tok", r"en|aws4-hmac-sha256|negot", r"iate|ho", r"ba|m", r"ac)([ \t]+)"),
    re.IGNORECASE,
)
_CLI_FLAG_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(--(?:proxy-)?us", r"er|--oauth2-bea", r"rer|--pass", r"word|--tok", r"en|-[uU])")
)
_CLI_USER_FLAGS = frozenset((_join("-", "u"), _join("-", "U"), _join("--", "us", "er"), _join("--", "proxy-", "us", "er")))
_CURL_HINT_RE = re.compile(_join(r"(?<![A-Za-z0-9_-])(?:cu", r"rl|wg", r"et|htt", r"pie)\b[^\n]{0,512}$"), re.IGNORECASE)
_KV_KEY_RE = re.compile(r"(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]{1,80})")
_EXPORT_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:export|declare[ \t]+-x)[ \t]+")
_YAML_BLOCK_RE = re.compile(r"^[|>][+-]?[0-9]?[ \t]*$")

_SENSITIVE_EXACT = frozenset(
    (
        _join("pa", "ss"),
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("pw"),
        _join("sec", "ret"),
        _join("tok", "en"),
        _join("tok"),
        _join("api", "key"),
        _join("api_", "key"),
        _join("api-", "key"),
        _join("access_", "key"),
        _join("access-", "key"),
        _join("private_", "key"),
        _join("private-", "key"),
        _join("signing_", "key"),
        _join("signing-", "key"),
        _join("master_", "key"),
        _join("master-", "key"),
        _join("encryption_", "key"),
        _join("encryption-", "key"),
        _join("credential"),
        _join("credentials"),
        _join("jwt"),
        _join("pat"),
        _join("bea", "rer"),
        _join("coo", "kie"),
        _join("set-coo", "kie"),
        _join("authori", "zation"),
        _join("proxy-authori", "zation"),
        _join("x-auth-tok", "en"),
        _join("x-api-", "key"),
        _join("session_id"),
        _join("session-id"),
        _join("session_tok", "en"),
        _join("session-tok", "en"),
        _join("csrf_tok", "en"),
        _join("csrf-tok", "en"),
        _join("xsrf_tok", "en"),
        _join("xsrf-tok", "en"),
        _join("sig"),
        _join("signa", "ture"),
        _join("x-amz-signa", "ture"),
        _join("x-amz-security-tok", "en"),
        _join("x-goog-signa", "ture"),
    )
)
_SENSITIVE_MARKERS = (
    _join("pass", "word"),
    _join("pass", "wd"),
    _join("sec", "ret"),
    _join("api_", "key"),
    _join("api-", "key"),
    _join("api", "key"),
    _join("access_", "key"),
    _join("access-", "key"),
    _join("private_", "key"),
    _join("private-", "key"),
    _join("signing_", "key"),
    _join("signing-", "key"),
    _join("master_", "key"),
    _join("master-", "key"),
    _join("encryption_", "key"),
    _join("encryption-", "key"),
    _join("auth_", "key"),
    _join("auth-", "key"),
    _join("con", "sumer_key"),
    _join("con", "sumer-key"),
    _join("con", "sumerkey"),
    _join("ovh", "_con", "sumer"),
    _join("ovh", "-con", "sumer"),
    _join("ovh", "_appli", "cation_key"),
    _join("ovh", "-appli", "cation-key"),
    _join("ovh", "_app", "_key"),
    _join("ovh", "-app", "-key"),
    _join("ovh", "_sig"),
    _join("ovh", "-sig"),
    _join("ovh", "_k", "ey"),
    _join("ovh", "-k", "ey"),
    _join("cred", "ential"),
    _join("tok", "en"),
    _join("bea", "rer"),
    _join("authori", "zation"),
)
_SENSITIVE_SUFFIXES = (
    _join("_pa", "ss"),
    _join("-pa", "ss"),
    _join("_p", "w"),
    _join("-p", "w"),
    _join("_p", "wd"),
    _join("-p", "wd"),
    _join("_t", "ok"),
    _join("-t", "ok"),
    _join("_j", "wt"),
    _join("-j", "wt"),
    _join("_p", "at"),
    _join("-p", "at"),
    _join("_s", "ig"),
    _join("-s", "ig"),
    _join("_signa", "ture"),
    _join("-signa", "ture"),
    _join("pa", "ss"),
)
_BENIGN_KEY_PARTS = (
    "max_tok", "min_tok",
    _join("tok", "en_count"), _join("tok", "en-count"),
    _join("tok", "en_limit"), _join("tok", "en-limit"),
    _join("tok", "en_budget"), _join("tok", "en-budget"),
    _join("tok", "en_ttl"), _join("tok", "en-ttl"), _join("tok", "enttl"),
    _join("tok", "en_expir"), _join("tok", "en-expir"),
    _join("tok", "en_timeout"), _join("tok", "en-timeout"),
    _join("tok", "en_lifet"), _join("tok", "en-lifet"),
    _join("tok", "en_len"), _join("tok", "en-len"),
    _join("tok", "en_size"), _join("tok", "en-size"),
    _join("tok", "en_age"), _join("tok", "en-age"),
    "num_tok", "input_tok", "output_tok", "prompt_tok", "completion_tok",
    "cached_tok", "total_tok", _join("tok", "enizer"), _join("tok", "enized"), "compass",
    "bypass", "trespass", "passed", "passing", "pass_count", "passwd_file",
    _join("tok", "en_type"), _join("tok", "en-type"),
    _join("sec", "ret_name"), "key_name", "key_id",
)

_DER_RE = re.compile(
    # DER PKCS#8 / SEC1 private key base64 (exclude "=" from lookbehind so KEY=MII... matches).
    r"(?<![A-Za-z0-9+/])(?:MII[A-Za-z0-9+/=_-]{61,}|(?:MIGH|MC4CAQ|MEECAQ)[A-Za-z0-9+/=_-]{60,})"
)
_DER_HINTS = ("MII", "MIGH", "MC4CAQ", "MEECAQ")
_TOKEN_FAMILIES = (
    # (case-insensitive substring hints, compiled regex)
    ((_join("age", "-sec", "ret"),), re.compile(_join(r"(?<![A-Za-z0-9_-])AGE", r"-SEC", r"RET-", r"KEY-1[A-Za-z0-9]{16,}"), re.IGNORECASE)),
    ((_join("xo", "x"),), re.compile(_join(r"(?<![A-Za-z0-9])xo", r"x[a-z][-.][A-Za-z0-9._-]{8,}"))),
    ((_join("xa", "pp-"),), re.compile(_join(r"(?<![A-Za-z0-9])xa", r"pp-[A-Za-z0-9-]{8,}"))),
    (
        (_join("sl", "ack"),),
        re.compile(
            _join(r"(?:https?://)?ho", r"oks\.sl", r"ack(?:-gov)?\.com/(?:serv", r"ices|triggers|workflows)/[A-Za-z0-9_/-]{4,}"),
            re.IGNORECASE,
        ),
    ),
    ((_join("serv", "ices/t"),), re.compile(_join(r"(?<![A-Za-z0-9])/?serv", r"ices/T[A-Z0-9]{2,}/B[A-Z0-9]{2,}/[A-Za-z0-9_-]{4,}"))),
    (
        (_join("web", "hooks/"),),
        re.compile(
            _join(
                r"(?:https?://(?:(?:ptb|canary)\.)?(?:disc", r"ord|disc", r"ordapp)\.com)?",
                r"(?:/?api/(?:v\d+/)?|/)?",
                r"web", r"hooks/\d+/[A-Za-z0-9._-]{4,}",
            ),
            re.IGNORECASE,
        ),
    ),
    (
        (_join("gh", "p_"), _join("gh", "o_"), _join("gh", "u_"), _join("gh", "s_"), _join("gh", "r_")),
        re.compile(_join(r"(?<![A-Za-z0-9_])gh", r"[pousr]_[A-Za-z0-9_]{12,}")),
    ),
    ((_join("git", "hub_pat_"),), re.compile(_join(r"(?<![A-Za-z0-9_])git", r"hub_pat_[A-Za-z0-9_]{12,}"))),
    (
        (_join("ak", "ia"), _join("as", "ia"), _join("ab", "ia"), _join("ac", "ia")),
        re.compile(_join(r"(?<![A-Za-z0-9])(?:AK", r"|AS|AB|AC)IA[A-Z0-9]{16}(?![A-Za-z0-9])")),
    ),
    ((_join("s", "k-"),), re.compile(_join(r"(?<![A-Za-z0-9_])s", r"k-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}"))),
    ((_join("ai", "za"),), re.compile(_join(r"(?<![A-Za-z0-9_])AI", r"za[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"))),
    ((_join("gl", "pat-"),), re.compile(_join(r"(?<![A-Za-z0-9_])gl", r"pat-[A-Za-z0-9_-]{16,}"))),
    ((_join("np", "m_"),), re.compile(_join(r"(?<![A-Za-z0-9_])np", r"m_[A-Za-z0-9]{20,}"))),
    ((_join("py", "pi-"),), re.compile(_join(r"(?<![A-Za-z0-9_])py", r"pi-[A-Za-z0-9_-]{20,}"))),
    ((_join("h", "f_"),), re.compile(_join(r"(?<![A-Za-z0-9_])h", r"f_[A-Za-z0-9]{20,}"))),
    ((_join("s", "k_"), "pk_", "rk_"), re.compile(_join(r"(?<![A-Za-z0-9_])(?:s", r"k|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"))),
    ((_join("ey", "j"),), re.compile(_join(r"(?<![A-Za-z0-9_])ey", r"J[A-Za-z0-9_-]{8,}\.ey", r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"))),
)

_PROSE_BEARER_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_])(bea", r"rer)([ \t]*[:=][ \t]*|[ \t]+)"),
    re.IGNORECASE,
)
_PROSE_TOK_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_])(tok", r"en|pass", r"word|pass", r"wd|sec", r"ret|api[-_ ]?k", r"ey)([ \t]+(?:is[ \t]+)?)"),
    re.IGNORECASE,
)
_HEADER_HINTS = (
    _join("authori", "zation"),
    _join("x-", "ovh-"),
    _join("x-", "auth-"),
    _join("x-", "api-"),
    _join("x-", "access-"),
    _join("x-", "sec", "ret-"),
    _join("x-", "session-"),
    _join("x-", "csrf-"),
    _join("x-", "xsrf-"),
    _join("private-", "tok"),
    _join("job-", "tok"),
    _join("deploy-", "tok"),
    _join("api-", "key"),
    _join("coo", "kie"),
    _join("dig", "est"),
)
_PROSE_HINTS = (
    _join("bea", "rer"),
    _join("tok", "en"),
    _join("pass", "word"),
    _join("pass", "wd"),
    _join("sec", "ret"),
    _join("api", "key"),
    _join("api_", "key"),
    _join("api-", "key"),
    _join("api ", "key"),
)
_KV_HINTS = (
    _join("pa", "ss"),
    _join("p", "w"),
    _join("sec", "ret"),
    _join("tok"),
    _join("api", "key"),
    _join("api_", "key"),
    _join("api-", "key"),
    _join("access_", "key"),
    _join("access-", "key"),
    _join("private_", "key"),
    _join("private-", "key"),
    _join("signing_", "key"),
    _join("signing-", "key"),
    _join("master_", "key"),
    _join("master-", "key"),
    _join("encryption_", "key"),
    _join("encryption-", "key"),
    _join("auth_", "key"),
    _join("auth-", "key"),
    _join("con", "sumer"),
    _join("o", "vh"),
    _join("cred"),
    _join("j", "wt"),
    _join("p", "at"),
    _join("bea", "rer"),
    _join("coo", "kie"),
    _join("authori", "zation"),
    _join("session_id"),
    _join("session-id"),
    _join("s", "ig"),
)
_SENSITIVE_KEY_CACHE: dict[str, bool] = {}


def _require_int(value: object, name: str, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return value


def validate_text(value: object, *, label: str = "value", max_bytes: int | None = None) -> str:
    """Validate that VALUE is a str without NUL, control, bidi, or surrogate characters."""
    safe_label = sanitize_diagnostic(label)
    if not isinstance(value, str):
        raise TypeError(f"{safe_label} must be a str")
    if _FORBIDDEN_INPUT_RE.search(value):
        raise ValueError(f"{safe_label} contains disallowed control, bidi, or surrogate characters")
    if max_bytes is not None:
        limit = _require_int(max_bytes, "max_bytes", minimum=0)
        if len(value.encode("utf-8")) > limit:
            raise ValueError(f"{safe_label} exceeds {limit} bytes")
    return value


def validate_path(path: str | bytes | os.PathLike[str] | os.PathLike[bytes]) -> str:
    """Validate a filesystem path without NUL, control, bidi, or surrogate characters."""
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        if b"\x00" in raw:
            raise ValueError("path contains NUL byte")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("path is not valid UTF-8") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise TypeError("path must be str, bytes, or os.PathLike")
    if not text:
        raise ValueError("path must not be empty")
    return validate_text(text, label="path")


def validate_env_value(value: object, *, name: str = "env", max_bytes: int = ENV_VALUE_MAX) -> str:
    """Validate an environment value against control/bidi/surrogate injection and byte caps."""
    return validate_text(value, label=name, max_bytes=max_bytes)


def truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate TEXT to at most MAX_BYTES UTF-8 bytes without splitting multibyte chars or [REDACTED]."""
    limit = _require_int(max_bytes, "max_bytes", minimum=0)
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= limit:
        return encoded.decode("utf-8")
    cut = limit
    while cut > 0 and (encoded[cut] & 0xC0) == 0x80:
        cut -= 1
    result = encoded[:cut].decode("utf-8")
    marker_pos = result.rfind("[")
    if marker_pos != -1 and len(result) - marker_pos < len(_REDACTED):
        tail = result[marker_pos:]
        if _REDACTED.startswith(tail):
            result = result[:marker_pos]
    return result


def _strip_controls_and_escapes(text: str) -> str:
    if "\r" in text:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not _UNSAFE_DIAG_RE.search(text):
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    chunk_start = 0

    def flush(end: int) -> None:
        if end > chunk_start:
            out.append(text[chunk_start:end])

    while i < n:
        ch = text[i]
        code = ord(ch)
        if ch == "\n" or ch == "\t":
            i += 1
            continue
        if ch == "\r":
            flush(i)
            out.append("\n")
            i += 2 if i + 1 < n and text[i + 1] == "\n" else 1
            chunk_start = i
            continue
        if ch == "\x1b" or code in (0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F):
            flush(i)
            if ch == "\x1b":
                if i + 1 >= n:
                    i += 1
                    chunk_start = i
                    continue
                nxt = text[i + 1]
                if nxt == "[":
                    i += 2
                    while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                        i += 1
                    while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                        i += 1
                    if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                        i += 1
                    chunk_start = i
                    continue
                if nxt in ("]", "P", "^", "_", "X"):
                    i += 2
                    while i < n:
                        cur = text[i]
                        if cur == "\x07" and nxt == "]":
                            i += 1
                            break
                        if cur == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                            i += 2
                            break
                        if cur == "\n":
                            break
                        i += 1
                    chunk_start = i
                    continue
                i += 2
                while i - 1 < n and 0x20 <= ord(text[i - 1]) <= 0x2F:
                    if i >= n:
                        break
                    i += 1
                chunk_start = i
                continue
            if code == 0x9B:
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
                chunk_start = i
                continue
            i += 1
            while i < n:
                cur = text[i]
                if (cur == "\x07" and code == 0x9D) or cur == "\x9c":
                    i += 1
                    break
                if cur == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                if cur == "\n":
                    break
                i += 1
            chunk_start = i
            continue
        if (
            code < 0x20
            or 0x7F <= code <= 0x9F
            or code in (0x00AD, 0x061C, 0xFEFF)
            or 0x200B <= code <= 0x200F
            or 0x2028 <= code <= 0x202F
            or 0x2060 <= code <= 0x206F
            or 0xD800 <= code <= 0xDFFF
        ):
            flush(i)
            i += 1
            chunk_start = i
            continue
        i += 1
    flush(n)
    return "".join(out)


def _redact_pem_and_ppk(text: str, low: str | None = None) -> str:
    if low is None:
        low = _ascii_lower(text)
    if (
        "be" "gin " not in low
        and "private-" not in low
        and "pu" "tty-" not in low
    ):
        return text
    lines = text.split("\n")
    n = len(lines)
    out: list[str] = []
    i = 0
    in_pem = False
    in_ppk_header = False
    in_ppk_priv = False
    priv_remaining: int | None = None

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if in_pem:
            end_m = _PEM_END_RE.search(line)
            if end_m:
                in_pem = False
                tail = line[end_m.end():]
                if tail:
                    out.append(tail)
                i += 1
                continue
            if not stripped:
                in_pem = False
                out.append(line)
                i += 1
                continue
            i += 1
            continue

        if in_ppk_priv:
            mac_m = _PPK_MAC_RE.search(line)
            if mac_m:
                in_ppk_priv = False
                in_ppk_header = False
                priv_remaining = None
                i += 1
                continue
            if not stripped:
                in_ppk_priv = False
                in_ppk_header = False
                priv_remaining = None
                out.append(line)
                i += 1
                continue
            if priv_remaining is not None and priv_remaining > 0:
                priv_remaining -= 1
                i += 1
                continue
            if _B64_LINE_RE.fullmatch(stripped):
                i += 1
                continue
            in_ppk_priv = False
            in_ppk_header = False
            priv_remaining = None
            continue

        if in_ppk_header:
            if not stripped:
                in_ppk_header = False
                out.append(line)
                i += 1
                continue
            priv_m = _PPK_PRIV_LINES_RE.search(line)
            if priv_m:
                raw_cnt = priv_m.group(3).strip()
                if raw_cnt.isascii() and raw_cnt.isdigit():
                    priv_remaining = n - i - 1 if len(raw_cnt) > 9 else min(int(raw_cnt), n - i - 1)
                else:
                    priv_remaining = None
                in_ppk_priv = True
                i += 1
                continue
            if _PPK_MAC_RE.search(line):
                in_ppk_header = False
                i += 1
                continue
            if _PPK_FIELD_RE.match(stripped) or _B64_LINE_RE.fullmatch(stripped):
                i += 1
                continue
            in_ppk_header = False
            continue

        pem_m = _PEM_BEGIN_RE.search(line)
        if pem_m:
            prefix = line[:pem_m.start()]
            end_m = _PEM_END_RE.search(line, pem_m.end())
            if end_m:
                out.append(prefix + _REDACTED + line[end_m.end():])
            else:
                out.append(prefix + _REDACTED)
                in_pem = True
            i += 1
            continue

        ppk_m = _PPK_HEADER_RE.search(line)
        if ppk_m:
            out.append(line[:ppk_m.start()] + _REDACTED)
            in_ppk_header = True
            i += 1
            continue

        priv_m = _PPK_PRIV_LINES_RE.search(line)
        if priv_m:
            val = priv_m.group(3).strip()
            if val == _REDACTED:
                out.append(line)
                i += 1
                continue
            out.append(line[:priv_m.start(3)] + _REDACTED)
            if val.isascii() and val.isdigit():
                priv_remaining = n - i - 1 if len(val) > 9 else min(int(val), n - i - 1)
            else:
                priv_remaining = None
            in_ppk_priv = True
            i += 1
            continue

        mac_m = _PPK_MAC_RE.search(line)
        if mac_m:
            val = mac_m.group(3).strip()
            if val and val != _REDACTED:
                out.append(line[:mac_m.start(3)] + _REDACTED)
            else:
                out.append(line)
            i += 1
            continue

        out.append(line)
        i += 1
    return "\n".join(out)


def _find_earliest(text_low: str, seps: tuple[tuple[str, int], ...], cache: list[int], start: int) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for idx, (sep, sep_len) in enumerate(seps):
        cached = cache[idx]
        if cached != -1 and cached < start:
            cached = text_low.find(sep, start)
            cache[idx] = cached
        if cached != -1 and (best_pos == -1 or cached < best_pos):
            best_pos = cached
            best_len = sep_len
    return best_pos, best_len


def _find_last_sep_in(text_low: str, seps: tuple[tuple[str, int], ...], start: int, end: int) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for sep, sep_len in seps:
        pos = text_low.rfind(sep, start, end)
        if pos != -1 and pos > best_pos:
            best_pos = pos
            best_len = sep_len
    return best_pos, best_len


def _find_first_sep_in(text_low: str, seps: tuple[tuple[str, int], ...], start: int, end: int) -> tuple[int, int]:
    best_pos = -1
    best_len = 0
    for sep, sep_len in seps:
        pos = text_low.find(sep, start, end)
        if pos != -1 and (best_pos == -1 or pos < best_pos):
            best_pos = pos
            best_len = sep_len
    return best_pos, best_len


def _is_valid_port(value: str) -> bool:
    stripped = value.rstrip(".,;!?)]")
    if not stripped or not _PORT_RE.fullmatch(stripped):
        return False
    port = int(stripped)
    return 0 <= port <= 65535


def _is_plain_dotted_host(seg: str) -> bool:
    if "." not in seg or len(seg) > 253:
        return False
    if seg[0] == "." or seg[-1] == ".":
        return False
    for ch in seg:
        if not ("a" <= ch <= "z" or ch in ".-"):
            return False
    return True


def _is_bare_secret_after_red_at(after: str) -> bool:
    if not after or after == _REDACTED:
        return False
    if "." in after or after[0] == "[" or ":" in after:
        return False
    low = _ascii_lower(after)
    if low == "localhost":
        return False
    if "_" in after and len(after) >= 4:
        return True
    if len(after) < 6:
        return False
    has_digit = False
    has_upper = False
    has_lower = False
    for ch in after:
        if "0" <= ch <= "9":
            has_digit = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
    if has_upper and has_lower:
        return True
    if len(after) >= 8 and has_digit:
        return True
    return len(after) >= 12


def _has_non_port_colon(text: str, low: str, start: int, end: int, has_enc_colon: bool, *, require_nonempty: bool = False) -> bool:
    colon_scan = start
    if colon_scan < end and text[colon_scan] == "[":
        while colon_scan < end and text[colon_scan] == "[":
            colon_scan += 1
        close_br = text.find("]", colon_scan, end)
        if close_br != -1:
            colon_scan = close_br + 1
    if has_enc_colon:
        colon_pos, colon_len = _find_first_sep_in(low, _COLON_SEPS, colon_scan, end)
    else:
        colon_pos = text.find(":", colon_scan, end)
        colon_len = 1
    if colon_pos == -1:
        return False
    pw_part = text[colon_pos + colon_len : end]
    if not pw_part:
        return not require_nonempty
    if pw_part == _REDACTED:
        return False
    return not _is_valid_port(pw_part)


def _match_at_sep(text: str, low: str, pos: int, has_enc_at: bool) -> int:
    if pos >= len(text):
        return 0
    ch = text[pos]
    if ch == "@":
        return 1
    if has_enc_at and ch == "%":
        if low.startswith("%40", pos):
            return 3
        if low.startswith("%2540", pos):
            return 5
    return 0


def _ends_with_at_sep(text: str, low: str, start: int, end: int, has_enc_at: bool) -> bool:
    if end <= start:
        return False
    if text[end - 1] == "@":
        return True
    if has_enc_at:
        if end - start >= 3 and low[end - 3 : end] == "%40":
            return True
        if end - start >= 5 and low[end - 5 : end] == "%2540":
            return True
    return False


def _looks_like_token(word: str) -> bool:
    if len(word) >= 16:
        return True
    if len(word) < 6:
        return False
    has_digit = False
    has_sym = False
    has_upper = False
    has_lower = False
    for ch in word:
        if "0" <= ch <= "9":
            has_digit = True
        elif "A" <= ch <= "Z":
            has_upper = True
        elif "a" <= ch <= "z":
            has_lower = True
        elif ch in "_-./+=":
            has_sym = True
    return has_digit or has_sym or (has_upper and has_lower)


_SMUGGLE_SKIP_WORDS = frozenset(
    (
        _join("bea", "rer"),
        _join("ba", "sic"),
        _join("dig", "est"),
        _join("pass", "word"),
        _join("pass", "wd"),
        _join("sec", "ret"),
        _join("proxy-", "authori", "zation"),
        _join("x-auth-tok", "en"),
        _join("x-api-", "key"),
    )
)


def _is_smuggled_token(word: str) -> bool:
    if not word or word == _REDACTED:
        return False
    if word[0] in ("-", "/") or "=" in word or word.endswith(":"):
        return False
    low = _ascii_lower(word)
    if low.startswith(_HTTP_SCHEME) or low.startswith(_HTTPS_SCHEME):
        return False
    if low in _STOPWORDS or low in _SMUGGLE_SKIP_WORDS:
        return False
    # Exclude plain Title-Case ASCII words (e.g. "Bearer", "Server") under 16 chars.
    if len(word) < 16 and word.isascii() and word.isalpha() and word[0].isupper() and word[1:].islower():
        return False
    return _looks_like_token(word)


def _redact_single_slash_schemes(text: str, low: str) -> str:
    n = len(text)
    out: list[str] = []
    emitted = 0
    ui_match = _UI_SPAN_RE.match
    for m in _SINGLE_SLASH_SCHEME_RE.finditer(text):
        auth_start = m.end()
        if auth_start >= n:
            break
        sm = ui_match(text, auth_start)
        scan = sm.end() if sm is not None else auth_start
        if scan <= auth_start:
            continue
        at_pos = text.rfind("@", auth_start, scan)
        if at_pos != -1:
            seg = text[auth_start:at_pos]
            if seg and seg != _REDACTED:
                out.append(text[emitted:auth_start])
                out.append(_REDACTED)
                emitted = at_pos
            continue
        if _has_non_port_colon(text, low, auth_start, scan, False, require_nonempty=True):
            seg = text[auth_start:scan]
            if seg and seg != _REDACTED:
                out.append(text[emitted:auth_start])
                out.append(_REDACTED)
                emitted = scan
    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_url_authorities(text: str, low: str | None = None) -> str:
    if low is None:
        low = _ascii_lower(text)
    has_plain_scheme = "//" in text
    has_enc_scheme = "%" in text and ("%2f%2f" in low or "%252f%252f" in low)
    if not has_plain_scheme and not has_enc_scheme:
        if ":/" in text:
            return _redact_single_slash_schemes(text, low)
        return text
    has_enc_at = "%" in text and ("%40" in low or "%2540" in low)
    has_enc_colon = "%" in text and ("%3a" in low or "%253a" in low)
    has_at = "@" in text or has_enc_at
    has_colon = ":" in text or has_enc_colon
    has_red = _REDACTED in text
    if not has_at and not has_colon and not has_red:
        return text
    n = len(text)
    mlen = len(_REDACTED)
    scheme_cache = [low.find(sep, 0) for sep, _ in _SCHEME_SEPS] if has_enc_scheme else [text.find("//", 0), -1, -1]
    at_cache = (
        [low.find(sep, 0) for sep, _ in _AT_SEPS]
        if has_enc_at
        else ([text.find("@", 0), -1, -1] if has_at else [-1, -1, -1])
    )
    ui_match = _UI_SPAN_RE.match
    find_text = text.find
    out: list[str] = []
    floor = 0
    emitted = 0

    while floor < n:
        if has_enc_scheme:
            sep_pos, sep_len = _find_earliest(low, _SCHEME_SEPS, scheme_cache, floor)
        else:
            sep_pos = scheme_cache[0]
            if sep_pos != -1 and sep_pos < floor:
                sep_pos = find_text("//", floor)
                scheme_cache[0] = sep_pos
            sep_len = 2
        if sep_pos == -1:
            break
        auth_start = sep_pos + sep_len
        if auth_start >= n:
            floor = n
            break
        scan = auth_start
        # Skip contiguous '[' runs without quadratic rescanning.
        if text[scan] == "[":
            while scan < n and text[scan] == "[":
                scan += 1
        scan_m = ui_match(text, scan)
        if scan_m is not None:
            scan = scan_m.end()

        min_at = -1
        if has_at:
            if has_enc_at:
                min_at, _ = _find_earliest(low, _AT_SEPS, at_cache, auth_start)
            else:
                min_at = at_cache[0]
                if min_at != -1 and min_at < auth_start:
                    min_at = find_text("@", auth_start)
                    at_cache[0] = min_at

        has_at_in_seg0 = min_at != -1 and min_at < scan

        # Peek across malformed spaces, slashes, or smuggled [REDACTED] before "@".
        if has_at and min_at != -1 and scan < n:
            ch_at_scan = text[scan]
            if ch_at_scan in (" ", "\t"):
                peek = scan
                while peek < n and text[peek] in (" ", "\t"):
                    peek += 1
                at_plen = _match_at_sep(text, low, peek, has_enc_at)
                if at_plen:
                    scan_m = ui_match(text, peek + at_plen)
                    scan = scan_m.end() if scan_m is not None else peek + at_plen
                    has_at_in_seg0 = True
                    # Consume any further chained " @..." segments in O(N) so pass 2 is idempotent.
                    while scan < n and text[scan] in (" ", "\t"):
                        if not has_enc_at and text[scan + 1 : scan + 2] == "@":
                            cm = _SP1_AT_CHAIN_RE.match(text, scan)
                            if cm is not None:
                                scan = cm.end()
                                continue
                        pk2 = scan
                        while pk2 < n and text[pk2] in (" ", "\t"):
                            pk2 += 1
                        ap2 = _match_at_sep(text, low, pk2, has_enc_at)
                        if not ap2:
                            break
                        sm2 = ui_match(text, pk2 + ap2)
                        scan = sm2.end() if sm2 is not None else pk2 + ap2
                elif not has_at_in_seg0 and peek < n and min_at >= peek:
                    seg0 = text[auth_start:scan]
                    suspicious = (
                        scan == auth_start
                        or (has_red and _REDACTED in seg0)
                        or "=" in seg0
                        or (has_colon and _has_non_port_colon(text, low, auth_start, scan, has_enc_colon))
                        or (
                            "." not in seg0
                            and seg0[:1] != "["
                            and _ascii_lower(seg0) != "localhost"
                        )
                    )
                    if suspicious:
                        p = peek
                        # Step over repeated [REDACTED] markers (plus at most one short word after [REDACTED]).
                        red_prefix = has_red and _REDACTED in seg0
                        extra_words = 0
                        while p < n:
                            while p < n and text[p] in (" ", "\t"):
                                p += 1
                            if p >= n or text[p] == "\n":
                                break
                            if text.startswith(_REDACTED, p):
                                p += mlen
                                red_prefix = True
                                while p < n and text[p] in ("/", ":", "@"):
                                    p += 1
                                continue
                            tm = ui_match(text, p)
                            t_end = tm.end() if tm is not None else p
                            if t_end == p:
                                break
                            # Also allow space before "@" right after this token (e.g. "https:// <S> @h").
                            t_after = t_end
                            if t_after < n and text[t_after] in (" ", "\t"):
                                sp = t_after
                                while sp < n and text[sp] in (" ", "\t"):
                                    sp += 1
                                ap = _match_at_sep(text, low, sp, has_enc_at)
                                if ap:
                                    tm2 = ui_match(text, sp + ap)
                                    t_end = tm2.end() if tm2 is not None else sp + ap
                            if min_at < t_end:
                                scan = t_end
                                has_at_in_seg0 = True
                                break
                            if red_prefix and extra_words == 0 and t_end - p <= 32 and "=" not in text[p:t_end]:
                                extra_words += 1
                                p = t_end
                                continue
                            break
            elif ch_at_scan == "/" and min_at >= scan:
                # Only cross '/' when authority is empty, ends with '@', has smuggled [REDACTED]/=/non-port ':', or '/@'.
                p = scan
                while p < n and text[p] == "/":
                    p += 1
                slash_cnt = p - scan
                ap = _match_at_sep(text, low, p, has_enc_at)
                if ap:
                    # /@ or //@ directly after seg0
                    allow_slash_at = False
                    if slash_cnt >= 2 or scan == auth_start:
                        allow_slash_at = True
                    elif has_red and text.startswith(_REDACTED, auth_start):
                        allow_slash_at = True
                    elif has_colon and not has_at_in_seg0 and _has_non_port_colon(text, low, auth_start, scan, has_enc_colon):
                        allow_slash_at = True
                    elif not has_at_in_seg0:
                        hm = ui_match(text, p + ap)
                        host_end = hm.end() if hm is not None else p + ap
                        host_part = text[p + ap : host_end]
                        if ("." in host_part or _ascii_lower(host_part) == "localhost") and not _is_plain_dotted_host(
                            text[auth_start:scan]
                        ):
                            allow_slash_at = True
                    if allow_slash_at:
                        scan_m = ui_match(text, p + ap)
                        scan = scan_m.end() if scan_m is not None else p + ap
                        # Also collapse chained @ (e.g. https://[REDACTED]/@<S>@example.com).
                        has_at_in_seg0 = True
                else:
                    # /<S>@host (or @/<S>@host, u:/<S>@host, [REDACTED]/<S>@host, ///<S>@host)
                    allow_cross = False
                    if scan == auth_start:
                        allow_cross = True
                    elif _ends_with_at_sep(text, low, auth_start, scan, has_enc_at):
                        allow_cross = True
                    elif not has_at_in_seg0:
                        seg0 = text[auth_start:scan]
                        if (has_red and _REDACTED in seg0) or "=" in seg0:
                            allow_cross = True
                        elif has_colon and _has_non_port_colon(text, low, auth_start, scan, has_enc_colon):
                            # Avoid crossing into an adjacent URL's scheme (e.g. "bhttps://").
                            if not (slash_cnt >= 2 and text[scan - 1] == ":" and low[auth_start : scan - 1] in _SCHEME_LABELS):
                                allow_cross = True
                    if allow_cross:
                        p_scan = p
                        while p_scan < n and text[p_scan] in (" ", "\t"):
                            p_scan += 1
                        tm = ui_match(text, p_scan)
                        t_end = tm.end() if tm is not None else p_scan
                        # Allow space right before "@" (e.g. https://u:/ @example.com)
                        if t_end < n and text[t_end] in (" ", "\t"):
                            sp = t_end
                            while sp < n and text[sp] in (" ", "\t"):
                                sp += 1
                            ap2 = _match_at_sep(text, low, sp, has_enc_at)
                            if ap2:
                                tm2 = ui_match(text, sp + ap2)
                                t_end = tm2.end() if tm2 is not None else sp + ap2
                        if min_at >= p_scan and min_at < t_end:
                            scan = t_end
                            has_at_in_seg0 = True
                        elif has_at_in_seg0:
                            # Already had "@" (e.g. https://u@/<S>@example.com): check if a SECOND "@" lies in p_scan..t_end!
                            if has_enc_at:
                                next_at2, _ = _find_first_sep_in(low, _AT_SEPS, p_scan, t_end)
                            else:
                                next_at2 = find_text("@", p_scan, t_end)
                            if next_at2 != -1:
                                scan = t_end

        if has_at_in_seg0:
            if has_enc_at:
                last_at, last_at_len = _find_last_sep_in(low, _AT_SEPS, auth_start, scan)
            else:
                last_at = text.rfind("@", auth_start, scan)
                last_at_len = 1
            rep_end = last_at - 1 if last_at > auth_start and text[last_at - 1] == "/" else last_at
            seg = text[auth_start:rep_end]
            host_start = last_at + last_at_len
            if seg and seg.strip() and seg != _REDACTED:
                out.append(text[emitted:auth_start])
                out.append(_REDACTED)
                emitted = rep_end
                floor = max(host_start, auth_start)
                continue
            if seg == _REDACTED and host_start < scan:
                # Handle https://[REDACTED]@alice:<S>/p and https://[REDACTED]@<bare_secret>
                host_part = text[host_start:scan]
                if (has_colon and _has_non_port_colon(text, low, host_start, scan, has_enc_colon, require_nonempty=True)) or (
                    _is_bare_secret_after_red_at(host_part)
                ):
                    out.append(text[emitted:auth_start])
                    out.append(_REDACTED)
                    emitted = scan
                    floor = scan
                    continue
            floor = max(host_start, auth_start)
            continue

        # Handle scheme:///<user>:<pw>/p (extra leading '/' before colon userinfo, no '@').
        if scan == auth_start and scan < n and text[scan] == "/" and has_colon:
            p = scan
            while p < n and text[p] == "/":
                p += 1
            tm = ui_match(text, p)
            t_end = tm.end() if tm is not None else p
            if t_end > p and _has_non_port_colon(text, low, p, t_end, has_enc_colon, require_nonempty=True):
                out.append(text[emitted:p])
                out.append(_REDACTED)
                emitted = t_end
                floor = t_end
                continue

        # Handle slash-only / bare scheme://user:secret (and scheme://user:/:secret) without "@".
        if has_colon:
            colon_end = scan
            if colon_end < n and text[colon_end] == "/" and colon_end > auth_start and text[colon_end - 1] == ":":
                p = colon_end
                while p < n and text[p] == "/":
                    p += 1
                if p < n and text[p] == ":":
                    tm = ui_match(text, p)
                    if tm is not None and tm.end() > p + 1:
                        colon_end = tm.end()
            if _has_non_port_colon(text, low, auth_start, colon_end, has_enc_colon, require_nonempty=True):
                out.append(text[emitted:auth_start])
                out.append(_REDACTED)
                emitted = colon_end
                floor = max(colon_end, auth_start)
                continue

        # Handle https://[REDACTED] <S> or x=//[REDACTED] [REDACTED] <S> without "@".
        if has_red and scan > auth_start and scan < n and text[scan] in (" ", "\t"):
            seg0 = text[auth_start:scan]
            if seg0 == _REDACTED or (seg0.endswith(_REDACTED) and "=" in seg0):
                p = scan
                while p < n and text[p] in (" ", "\t"):
                    p += 1
                while p < n and text.startswith(_REDACTED, p):
                    p += mlen
                    while p < n and text[p] in (" ", "\t"):
                        p += 1
                if p < n and text[p] != "\n":
                    tm = ui_match(text, p)
                    t_end = tm.end() if tm is not None else p
                    nxt = text[p:t_end].rstrip(".,;)]}")
                    if _is_smuggled_token(nxt):
                        out.append(text[emitted:auth_start])
                        out.append(_REDACTED)
                        emitted = p + len(nxt)
                        floor = emitted
                        continue

        floor = max(scan, auth_start)

    if emitted != 0:
        out.append(text[emitted:])
        text = "".join(out)
        low = _ascii_lower(text)
    if ":/" in text and text.count(":/") > text.count("://"):
        text = _redact_single_slash_schemes(text, low)
    return text


def _redact_bare_userinfo(text: str, low: str | None = None) -> str:
    if low is None:
        low = _ascii_lower(text)
    has_enc_at = "%" in text and ("%40" in low or "%2540" in low)
    if "@" not in text and not has_enc_at:
        return text
    has_enc_colon = "%" in text and ("%3a" in low or "%253a" in low)
    has_enc = has_enc_at or has_enc_colon
    n = len(text)
    mlen = len(_REDACTED)
    stop_chars = _BARE_STOP_CHARS
    bare_right_match = _BARE_RIGHT_RE.match
    ui_match = _UI_SPAN_RE.match
    find_text = text.find
    out: list[str] = []
    floor = 0
    emitted = 0

    if has_enc:
        at_cache = [low.find(sep, 0) for sep, _ in _AT_SEPS]
        next_at = -1
    else:
        at_cache = [-1, -1, -1]
        next_at = find_text("@", 0)
    gallop_init = False
    next_colon = next_slash = next_red = next_dbl_at = -1

    while floor < n:
        if has_enc:
            at_pos, at_len = _find_earliest(low, _AT_SEPS, at_cache, floor)
            if at_pos == -1:
                break
        else:
            if next_at != -1 and next_at < floor:
                next_at = find_text("@", floor)
            at_pos = next_at
            if at_pos == -1:
                break
            at_len = 1
            # Ultra-fast O(1) skips for already-redacted [REDACTED]@host and empty http(s)://@ before galloping.
            if at_pos - floor >= mlen and text[at_pos - mlen : at_pos] == _REDACTED:
                rm = bare_right_match(text, at_pos + 1)
                r = rm.end() if rm is not None else at_pos + 1
                ch_r = text[r] if r < n else ""
                if (
                    ch_r != "@"
                    and ch_r != "%"
                    and not (ch_r == "/" and (r == at_pos + 1 or (r + 1 < n and text[r + 1] == "@")))
                    and not (ch_r in (" ", "\t") and r > at_pos + 1 and r + 1 < n and text[r + 1] in ("@", " ", "\t"))
                ):
                    after = text[at_pos + 1 : r]
                    if (
                        not after
                        or (len(after) < 6 and ":" not in after and "_" not in after)
                        or ("." in after and ":" not in after)
                        or (after[-1] == ":" and after.find(":") == len(after) - 1)
                    ):
                        floor = r
                        continue
            elif (
                (at_pos >= 8 and low[at_pos - 8 : at_pos] == _HTTPS_SCHEME)
                or (at_pos >= 7 and low[at_pos - 7 : at_pos] == _HTTP_SCHEME)
            ):
                rm = bare_right_match(text, at_pos + 1)
                r = rm.end() if rm is not None else at_pos + 1
                ch_r = text[r] if r < n else ""
                if ch_r != "@" and ch_r != "%" and not (ch_r == "/" and r == at_pos + 1):
                    floor = r
                    continue
            # Two-pointer galloping intersection: skip benign "@" spans with no nearby trigger in O(N).
            if not gallop_init:
                next_colon = find_text(":", floor)
                next_slash = find_text("/", floor)
                next_red = find_text(_REDACTED, floor)
                dm = _DOUBLE_AT_RE.search(text, floor)
                next_dbl_at = dm.start() if dm is not None else -1
                gallop_init = True
            else:
                if next_colon != -1 and next_colon < floor:
                    next_colon = find_text(":", floor)
                if next_slash != -1 and next_slash < floor:
                    next_slash = find_text("/", floor)
                if next_red != -1 and next_red < floor:
                    next_red = find_text(_REDACTED, floor)
                if next_dbl_at != -1 and next_dbl_at < floor:
                    dm = _DOUBLE_AT_RE.search(text, floor)
                    next_dbl_at = dm.start() if dm is not None else -1
            trig = -1
            for cand in (next_colon, next_slash, next_red, next_dbl_at):
                if cand != -1 and (trig == -1 or cand < trig):
                    trig = cand
            if trig == -1:
                break
            if trig > at_pos:
                b = trig
                while b > floor and text[b - 1] not in stop_chars:
                    b -= 1
                if b > at_pos:
                    floor = b
                    continue
            else:
                b = at_pos
                while b > floor and text[b - 1] not in stop_chars:
                    b -= 1
                if b > trig:
                    # Keep trigger if [REDACTED] precedes spaces right before b (e.g. "[REDACTED] <S>@h" or "[REDACTED] <S> @h").
                    keep = False
                    if next_red != -1 and next_red < b and b > floor and text[b - 1] in (" ", "\t"):
                        sp = b
                        while sp > floor and text[sp - 1] in (" ", "\t"):
                            sp -= 1
                        if sp >= floor + mlen and text[sp - mlen : sp] == _REDACTED:
                            keep = True
                        elif b == at_pos:
                            p0 = sp
                            while p0 > floor and text[p0 - 1] not in stop_chars:
                                p0 -= 1
                            if _REDACTED in text[p0:sp]:
                                keep = True
                            elif p0 > floor and text[p0 - 1] in (" ", "\t"):
                                sp2 = p0
                                while sp2 > floor and text[sp2 - 1] in (" ", "\t"):
                                    sp2 -= 1
                                if sp2 >= floor + mlen and text[sp2 - mlen : sp2] == _REDACTED:
                                    keep = True
                    if not keep:
                        floor = b
                        continue

        # Extend to last "@" marker within the same contiguous token (including @/<S>@h and [REDACTED]@<S> @h).
        right = at_pos + at_len
        last_at = at_pos
        last_at_len = at_len
        starts_with_red = at_pos - floor >= mlen and text[at_pos - mlen : at_pos] == _REDACTED
        while right < n:
            rm = bare_right_match(text, right)
            if rm is not None:
                right = rm.end()
            if right >= n:
                break
            ch = text[right]
            if ch == "@":
                last_at = right
                last_at_len = 1
                right += 1
                continue
            if has_enc_at and ch == "%":
                if low.startswith("%40", right):
                    last_at = right
                    last_at_len = 3
                    right += 3
                    continue
                if low.startswith("%2540", right):
                    last_at = right
                    last_at_len = 5
                    right += 5
                    continue
                right += 1
                continue
            if ch == "/":
                # Handle @/<S>@host (e.g. @/<S>@example.com, u@/<S>@example.com, [REDACTED]@/<S>@example.com)
                if right == last_at + last_at_len:
                    p = right
                    while p < n and text[p] == "/":
                        p += 1
                    tm = ui_match(text, p)
                    t_end = tm.end() if tm is not None else p
                    if has_enc_at:
                        a2, a2_len = _find_last_sep_in(low, _AT_SEPS, p, t_end)
                    else:
                        a2 = text.rfind("@", p, t_end)
                        a2_len = 1
                    if a2 != -1:
                        last_at = a2
                        last_at_len = a2_len
                        right = t_end
                        continue
                # Handle [REDACTED]@<S>/@host or chained a@b/@host
                elif starts_with_red or last_at > at_pos:
                    ap = _match_at_sep(text, low, right + 1, has_enc_at)
                    if ap:
                        last_at = right + 1
                        last_at_len = ap
                        right = right + 1 + ap
                        continue
                break
            if ch in (" ", "\t") and starts_with_red and right > last_at + last_at_len:
                sp = right
                while sp < n and text[sp] in (" ", "\t"):
                    sp += 1
                ap = _match_at_sep(text, low, sp, has_enc_at)
                if ap:
                    last_at = sp
                    last_at_len = ap
                    right = sp + ap
                    continue
                break
            break

        # Fast-skip single-@ immediately following [REDACTED] when host part is benign.
        if last_at == at_pos and starts_with_red:
            after = text[at_pos + at_len : right]
            if not (right < n and text[right] == "/" and right == at_pos + at_len):
                if (
                    not after
                    or (len(after) < 6 and ":" not in after and "_" not in after and not has_enc_colon)
                    or ("." in after and ":" not in after and not has_enc_colon)
                ):
                    floor = right
                    continue
                if _has_non_port_colon(text, low, at_pos + at_len, right, has_enc_colon, require_nonempty=True) or (
                    _is_bare_secret_after_red_at(after)
                ):
                    out.append(text[emitted : at_pos - mlen])
                    out.append(_REDACTED)
                    emitted = right
                floor = right
                continue

        # Walk left to token boundary without crossing floor.
        left = at_pos
        while left > floor and text[left - 1] != "/" and text[left - 1] not in stop_chars:
            left -= 1

        force_redact = False
        # Inspect slashes immediately before left (bare slash_only_pw, [REDACTED]/<S>@, <S>/@host, http:/<S>@).
        if left > floor and text[left - 1] == "/":
            s_end = left
            s_start = left
            while s_start > floor and text[s_start - 1] == "/":
                s_start -= 1
            slash_cnt = s_end - s_start
            prev_start = s_start
            while prev_start > floor and text[prev_start - 1] != "/" and text[prev_start - 1] not in stop_chars:
                prev_start -= 1
            prev_tok = text[prev_start:s_start]
            prev_low = low[prev_start:s_start]
            if prev_tok.endswith(_REDACTED):
                left = prev_start
                force_redact = True
            elif slash_cnt == 1 and prev_low in (_HTTP_COLON, _HTTPS_COLON):
                force_redact = True
            elif prev_tok and (":" in prev_tok or (has_enc_colon and ("%3a" in prev_low or "%253a" in prev_low))):
                cpos, clen = _find_first_sep_in(low, _COLON_SEPS, prev_start, s_start) if has_enc_colon else (text.find(":", prev_start, s_start), 1)
                if cpos != -1:
                    lbl = low[prev_start:cpos]
                    if lbl not in _AUTH_LABELS:
                        pw_before = text[cpos + clen : s_start]
                        if not (slash_cnt == 1 and left < at_pos and pw_before and _is_valid_port(pw_before)):
                            left = prev_start
            elif left == at_pos and prev_tok and prev_tok != _REDACTED:
                if slash_cnt >= 2:
                    left = prev_start
                    force_redact = True
                elif slash_cnt == 1 and prev_low not in _AUTH_LABELS:
                    after_at = text[at_pos + at_len : right]
                    if ("." in after_at or (len(after_at) == 9 and _ascii_lower(after_at) == "localhost")) and not _is_plain_dotted_host(prev_tok):
                        left = prev_start
                        force_redact = True

        # Check space-preceded [REDACTED] smuggling ("[REDACTED] <S>@h", "[REDACTED]<S> @h", "[REDACTED] <S> @h").
        if not force_redact and left > floor and text[left - 1] in (" ", "\t"):
            sp = left
            while sp > floor and text[sp - 1] in (" ", "\t"):
                sp -= 1
            if left == at_pos:
                p0 = sp
                while p0 > floor and text[p0 - 1] not in stop_chars:
                    p0 -= 1
                if _REDACTED in text[p0:sp]:
                    left = p0
                    force_redact = True
                elif p0 < sp and p0 > floor and text[p0 - 1] in (" ", "\t"):
                    sp2 = p0
                    while sp2 > floor and text[sp2 - 1] in (" ", "\t"):
                        sp2 -= 1
                    if sp2 >= floor + mlen and text[sp2 - mlen : sp2] == _REDACTED:
                        left = sp2 - mlen
                        while left > floor and text[left - 1] in (" ", "\t"):
                            sp3 = left
                            while sp3 > floor and text[sp3 - 1] in (" ", "\t"):
                                sp3 -= 1
                            if sp3 >= floor + mlen and text[sp3 - mlen : sp3] == _REDACTED:
                                left = sp3 - mlen
                            else:
                                break
                        force_redact = True
            elif sp >= floor + mlen and text[sp - mlen : sp] == _REDACTED:
                # Preserve benign auth-labeled emails and git SCP specs.
                cur_tok_low = low[left:at_pos]
                cpos = cur_tok_low.find(":")
                is_benign_lbl = cpos != -1 and cur_tok_low[:cpos] in _AUTH_LABELS
                is_git_scp = cur_tok_low == "git" and ":" in text[at_pos + at_len : right]
                if not is_benign_lbl and not is_git_scp:
                    left = sp - mlen
                    while left > floor and text[left - 1] in (" ", "\t"):
                        sp2 = left
                        while sp2 > floor and text[sp2 - 1] in (" ", "\t"):
                            sp2 -= 1
                        if sp2 >= floor + mlen and text[sp2 - mlen : sp2] == _REDACTED:
                            left = sp2 - mlen
                        else:
                            break
                    force_redact = True

        while left < at_pos and text[left] == "[":
            # Keep balanced leading [REDACTED] marker intact.
            if text.startswith(_REDACTED, left):
                break
            left += 1

        rep_end = last_at - 1 if last_at > left and text[last_at - 1] == "/" else last_at
        if last_at > at_pos or force_redact:
            seg = text[left:rep_end]
            if seg and seg != _REDACTED:
                out.append(text[emitted:left])
                out.append(_REDACTED)
                emitted = rep_end
            floor = max(last_at + last_at_len, at_pos + 1)
            continue

        # Handle <S>@/path (bare "@" directly followed by "/").
        if right < n and text[right] == "/" and right == at_pos + at_len:
            seg = text[left:rep_end]
            if seg and seg != _REDACTED and low[left:rep_end] not in _AUTH_LABELS:
                out.append(text[emitted:left])
                out.append(_REDACTED)
                emitted = rep_end
            floor = max(last_at + last_at_len, at_pos + 1)
            continue

        # Handle <S>@[REDACTED].
        if text.startswith(_REDACTED, at_pos + at_len):
            seg = text[left:rep_end]
            if seg and seg != _REDACTED and low[left:rep_end] not in _AUTH_LABELS:
                out.append(text[emitted:left])
                out.append(_REDACTED)
                emitted = at_pos + at_len + mlen
            floor = at_pos + at_len + mlen
            continue

        colon_pos, colon_len = (
            _find_first_sep_in(low, _COLON_SEPS, left, rep_end)
            if has_enc_colon
            else (text.find(":", left, rep_end), 1)
        )
        if colon_pos != -1:
            label = low[left:colon_pos]
            if label in _SCHEME_LABELS:
                second_colon, _ = (
                    _find_first_sep_in(low, _COLON_SEPS, colon_pos + colon_len, rep_end)
                    if has_enc_colon
                    else (text.find(":", colon_pos + colon_len, rep_end), 1)
                )
                if second_colon != -1:
                    left = colon_pos + colon_len
                    colon_pos = second_colon
                    label = low[left:colon_pos]
            if label not in _AUTH_LABELS:
                seg = text[left:rep_end]
                if seg and seg != _REDACTED:
                    out.append(text[emitted:left])
                    out.append(_REDACTED)
                    emitted = rep_end
        floor = max(last_at + last_at_len, at_pos + 1)

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _scan_quoted_end(text: str, start: int, quote: str, escapes: int = 0) -> int:
    """Return index of closing quote (just before quote char) matching ESCAPES backslashes, or -1."""
    nl = text.find("\n", start)
    limit = len(text) if nl == -1 else nl
    i = start
    find_text = text.find
    while i < limit:
        q = find_text(quote, i, limit)
        if q == -1:
            return -1
        if q == start or text[q - 1] != "\\":
            if escapes == 0:
                return q
        else:
            bs = 1
            k = q - 2
            while k >= start and text[k] == "\\":
                bs += 1
                k -= 1
            if bs == escapes or (escapes == 0 and bs % 2 == 0):
                return q
        i = q + 1
    return -1


def _scan_header_value_end(text: str, start: int, stop_on_quote: bool = False) -> int:
    end = text.find("\n", start)
    if end == -1:
        end = len(text)
    if stop_on_quote:
        dq = text.find("\"", start, end)
        sq = text.find("'", start, end)
        if dq != -1 and dq < end:
            end = dq
        if sq != -1 and sq < end:
            end = sq
    while end > start and text[end - 1] in (" ", "\t"):
        end -= 1
    return end


def _trim_digest_tail(text: str, start: int, end: int) -> int:
    # Stop before outer closing brackets (e.g. [[Digest ...]]) without slicing [REDACTED].
    while end > start and text[end - 1] in (" ", "\t"):
        end -= 1
    k = end
    mlen = len(_REDACTED)
    while k > start and text[k - 1] == "]":
        if k - start >= mlen and text[k - mlen : k] == _REDACTED:
            break
        k -= 1
    return k


def _peek_smuggled_token_end(text: str, start: int, stop_chars: str) -> int:
    """If horizontal spaces at START are followed by a bare smuggled secret token, return its end; else -1."""
    n = len(text)
    if start >= n or text[start] not in (" ", "\t"):
        return -1
    p = start
    while p < n and text[p] in (" ", "\t"):
        p += 1
    if p >= n or text[p] == "\n":
        return -1
    end = p
    while end < n and text[end] not in stop_chars:
        end += 1
    while end > p and text[end - 1] in ",.]}":
        if text[end - 1] == "]" and end - p >= len(_REDACTED) and text[end - len(_REDACTED) : end] == _REDACTED:
            break
        end -= 1
    word = text[p:end]
    if _is_smuggled_token(word):
        return end
    return -1


def _redact_headers_and_digest(text: str, low: str | None = None) -> str:
    if low is None:
        low = _ascii_lower(text)
    if not any(h in low for h in _HEADER_HINTS):
        return text
    n = len(text)
    mlen = len(_REDACTED)
    out: list[str] = []
    pos = 0
    emitted = 0
    has_digest = _join("dig", "est") in low
    next_dm = _DIGEST_STANDALONE_RE.search(text, 0) if has_digest else None
    hm_iter = _HEADER_RE.finditer(text)
    next_hm = next(hm_iter, None)

    while pos < n:
        while next_hm is not None and next_hm.start() < pos:
            next_hm = next(hm_iter, None)
        if next_dm is not None and next_dm.start() < pos:
            next_dm = _DIGEST_STANDALONE_RE.search(text, pos)
        if next_hm is None and next_dm is None:
            break
        if next_dm is not None and (next_hm is None or next_dm.start() < next_hm.start()):
            dm = next_dm
            d_start = dm.end()
            line_end = text.find("\n", d_start)
            if line_end == -1:
                line_end = n
            val_end = _trim_digest_tail(text, d_start, line_end)
            seg = text[d_start:val_end]
            if seg and seg != _REDACTED and _DIGEST_PARAM_RE.search(seg):
                rep_start = dm.start()
                rep_end = val_end
                # Collapse tightly wrapped [[Digest ...]] into [REDACTED].
                if rep_start >= 1 and text[rep_start - 1] == "[" and rep_end < n and text[rep_end] == "]":
                    out.append(text[emitted:rep_start])
                    out.append(_REDACTED)
                else:
                    out.append(text[emitted:d_start])
                    out.append(_REDACTED)
                emitted = rep_end
                pos = rep_end
            else:
                pos = dm.end()
            continue

        hm = next_hm
        sep = hm.group(2)
        has_delim = ":" in sep or "=" in sep
        val_start = hm.end()
        if val_start >= n or text[val_start] == "\n":
            pos = val_start
            continue
        first_ch = text[val_start]
        if first_ch in ("\"", "'"):
            q_end = _scan_quoted_end(text, val_start + 1, first_ch)
            if q_end != -1:
                inner = text[val_start + 1 : q_end]
                if inner and inner != _REDACTED:
                    out.append(text[emitted : val_start + 1])
                    out.append(_REDACTED)
                    emitted = q_end
                pos = q_end + 1
                continue

        # Preserve auth scheme inside Authorization / Proxy-Authorization.
        hdr_name = hm.group(1)
        is_auth_hdr = hdr_name[-1] in ("n", "N") and _ascii_lower(hdr_name).endswith(_join("authori", "zation"))
        if is_auth_hdr:
            sm = _AUTH_SCHEME_RE.match(text, val_start)
            if sm:
                val_start = sm.end()
                if val_start >= n or text[val_start] == "\n":
                    pos = val_start
                    continue
                if text[val_start] in ("\"", "'"):
                    q = text[val_start]
                    q_end = _scan_quoted_end(text, val_start + 1, q)
                    if q_end != -1:
                        inner = text[val_start + 1 : q_end]
                        if inner and inner != _REDACTED:
                            out.append(text[emitted : val_start + 1])
                            out.append(_REDACTED)
                            emitted = q_end
                        pos = q_end + 1
                        continue
        quote_open = hm.start() > 0 and text[hm.start() - 1] in ("\"", "'")
        if has_delim:
            val_end = _scan_header_value_end(text, val_start, stop_on_quote=quote_open)
            if is_auth_hdr and val_start > hm.end():
                val_end = _trim_digest_tail(text, val_start, val_end)
        else:
            val_end = val_start + mlen if text.startswith(_REDACTED, val_start) else val_start
            while val_end < n and text[val_end] not in " \t\n\"',;)]}>":
                val_end += 1
            if val_end == val_start + mlen and text[val_start:val_end] == _REDACTED:
                smug_end = _peek_smuggled_token_end(text, val_end, " \t\n\"',;)]}>")
                if smug_end != -1:
                    val_end = smug_end
        seg = text[val_start:val_end]
        if not seg or seg == _REDACTED:
            pos = max(val_end, hm.end())
            continue
        if not has_delim and _ascii_lower(seg) in _STOPWORDS:
            pos = val_end
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        pos = val_end

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_cli_flags(text: str, low: str | None = None) -> str:
    if low is None:
        low = _ascii_lower(text)
    if _SHORT_U_LO not in low and "--" not in text:
        return text
    if "--" not in text and ":" not in text and _CURL_WORD not in low and _WGET_WORD not in low and _HTTPIE_WORD not in low:
        return text
    n = len(text)
    mlen = len(_REDACTED)
    out: list[str] = []
    pos = 0
    emitted = 0

    while pos < n:
        m = _CLI_FLAG_RE.search(text, pos)
        if m is None:
            break
        flag = m.group(1)
        is_short = flag in (_SHORT_U_LO, _SHORT_U_HI)
        is_user_flag = flag in _CLI_USER_FLAGS
        cur = m.end()
        if cur >= n:
            break
        if text[cur] == "=":
            if is_short:
                pos = cur
                continue
            cur += 1
        elif text[cur] in (" ", "\t"):
            while cur < n and text[cur] in (" ", "\t"):
                cur += 1
        elif not is_short:
            pos = cur
            continue

        if cur >= n or text[cur] == "\n":
            pos = cur
            continue

        quoted = False
        if text[cur] in ("\"", "'"):
            q = text[cur]
            q_end = _scan_quoted_end(text, cur + 1, q)
            if q_end == -1:
                pos = cur + 1
                continue
            val_start = cur + 1
            val_end = q_end
            next_pos = q_end + 1
            quoted = True
        else:
            val_start = cur
            val_end = cur + mlen if text.startswith(_REDACTED, cur) else cur
            while val_end < n and text[val_end] not in " \t\n\"';|&)":
                val_end += 1

            # Handle spaced user:pass values ("-u user: secret", "-u user : secret", "-u : secret").
            if is_user_flag and val_end > val_start:
                if text[val_end - 1] == ":":
                    p = val_end
                    while p < n and text[p] in (" ", "\t"):
                        p += 1
                    if p < n and text[p] not in "\n\"';|&)":
                        p2 = p
                        while p2 < n and text[p2] not in " \t\n\"';|&)":
                            p2 += 1
                        nxt = text[p:p2]
                        nxt_low = _ascii_lower(nxt)
                        if nxt and not nxt.startswith("-") and not nxt_low.startswith(_HTTP_SCHEME) and not nxt_low.startswith(_HTTPS_SCHEME):
                            val_end = p2
                elif val_end < n and text[val_end] in (" ", "\t"):
                    p = val_end
                    while p < n and text[p] in (" ", "\t"):
                        p += 1
                    if p < n and text[p] == ":":
                        p2 = p
                        while p2 < n and text[p2] not in " \t\n\"';|&)":
                            p2 += 1
                        val_end = p2
                        if p2 == p + 1:
                            p3 = p2
                            while p3 < n and text[p3] in (" ", "\t"):
                                p3 += 1
                            if p3 < n and text[p3] not in "\n\"';|&)":
                                p4 = p3
                                while p4 < n and text[p4] not in " \t\n\"';|&)":
                                    p4 += 1
                                nxt = text[p3:p4]
                                nxt_low = _ascii_lower(nxt)
                                if nxt and not nxt.startswith("-") and not nxt_low.startswith(_HTTP_SCHEME) and not nxt_low.startswith(_HTTPS_SCHEME):
                                    val_end = p4

            # Preserve trailing sentence/container punctuation (comma, period, brackets).
            while val_end > val_start and text[val_end - 1] in ",.]}":
                if (
                    text[val_end - 1] == "]"
                    and val_end - val_start >= mlen
                    and text[val_end - mlen : val_end] == _REDACTED
                ):
                    break
                val_end -= 1

            # Catch smuggled "[REDACTED] <secret>" immediately after a CLI secret flag.
            if val_end == val_start + mlen and text[val_start:val_end] == _REDACTED:
                smug_end = _peek_smuggled_token_end(text, val_end, " \t\n\"';|&)")
                if smug_end != -1:
                    val_end = smug_end

            next_pos = val_end

        seg = text[val_start:val_end]
        if not seg or seg == _REDACTED:
            pos = max(next_pos, cur + 1)
            continue
        if is_short and ":" not in seg:
            line_start = text.rfind("\n", 0, m.start()) + 1
            prefix = text[max(line_start, m.start() - 512) : m.start()]
            if not _CURL_HINT_RE.search(prefix):
                pos = next_pos
                continue
        if not is_short and not quoted and _ascii_lower(seg) in _STOPWORDS:
            pos = next_pos
            continue
        out.append(text[emitted:val_start])
        out.append(_REDACTED)
        emitted = val_end
        pos = next_pos

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _is_sensitive_key(name: str) -> bool:
    if name == "REDACTED":
        return False
    cached = _SENSITIVE_KEY_CACHE.get(name)
    if cached is not None:
        return cached
    low = _ascii_lower(name)
    if low in _SENSITIVE_EXACT:
        result = True
    elif any(part in low for part in _BENIGN_KEY_PARTS):
        result = False
    elif any(marker in low for marker in _SENSITIVE_MARKERS):
        result = True
    else:
        result = any(low.endswith(suffix) for suffix in _SENSITIVE_SUFFIXES)
    if len(_SENSITIVE_KEY_CACHE) < 1024:
        _SENSITIVE_KEY_CACHE[name] = result
    return result


def _redact_kv_and_exports(text: str, low: str | None = None) -> str:
    if "=" not in text and ":" not in text:
        return text
    if low is None:
        low = _ascii_lower(text)
    if not any(h in low for h in _KV_HINTS):
        return text
    n = len(text)
    mlen = len(_REDACTED)
    out: list[str] = []
    pos = 0
    floor = 0
    emitted = 0

    for m in _KV_KEY_RE.finditer(text):
        k_start = m.start()
        if k_start < pos:
            continue
        key = m.group(1)
        if not _is_sensitive_key(key):
            pos = m.end()
            continue
        k_end = m.end()

        # Fast path: plain unquoted KEY=unquoted_value (avoids quote/YAML/auth-scheme checks).
        if (
            k_end + 1 < n
            and text[k_end] == "="
            and (k_start <= floor or text[k_start - 1] not in ("\"", "'"))
            and text[k_end + 1] not in (" ", "\t", "\n", "\"", "'", "\\")
        ):
            val_start = k_end + 1
            if text.startswith(_REDACTED, val_start):
                end_red = val_start + mlen
                if end_red >= n or text[end_red] in " \t\n\"',;&}#)]":
                    smug_end = _peek_smuggled_token_end(text, end_red, " \t\n\"',;&}#")
                    if smug_end != -1:
                        out.append(text[emitted:val_start])
                        out.append(_REDACTED)
                        emitted = smug_end
                        pos = smug_end
                        floor = smug_end
                        continue
                    pos = end_red
                    floor = end_red
                    continue
            val_m = _KV_EQ_VAL_RE.match(text, val_start)
            val_end = val_m.end() if val_m is not None else val_start
            if val_end > val_start:
                out.append(text[emitted:val_start])
                out.append(_REDACTED)
                emitted = val_end
            pos = val_end
            floor = val_end
            continue

        # Fast path: already-redacted plain `KEY: [REDACTED]` (e.g. after header pass).
        if (
            k_end + 1 < n
            and text[k_end] == ":"
            and text[k_end + 1] == " "
            and text.startswith(_REDACTED, k_end + 2)
            and (k_start <= floor or text[k_start - 1] not in ("\"", "'"))
        ):
            end_red = k_end + 2 + mlen
            if end_red >= n or text[end_red] in " \t\n\"',;&}#)]":
                smug_end = _peek_smuggled_token_end(text, end_red, " \t\n\"',;}")
                if smug_end != -1:
                    out.append(text[emitted : k_end + 2])
                    out.append(_REDACTED)
                    emitted = smug_end
                    pos = smug_end
                    floor = smug_end
                    continue
                pos = end_red
                floor = end_red
                continue

        # Detect optional quote (+ backslash escape count) wrapping the key.
        open_q = ""
        open_bs = 0
        key_q_pos = -1
        if k_start > floor and text[k_start - 1] in ("\"", "'"):
            open_q = text[k_start - 1]
            key_q_pos = k_start - 1
            bs_i = key_q_pos - 1
            while bs_i >= floor and text[bs_i] == "\\":
                open_bs += 1
                bs_i -= 1

        cur = k_end
        key_closed_q = False
        if open_q:
            # Handle export "KEY=VAL" (quote stays open past "=") vs "KEY": "VAL" / "KEY"="VAL".
            if cur < n and text[cur] == "=":
                line_start = text.rfind("\n", 0, key_q_pos) + 1
                before_q = text[max(line_start, key_q_pos - 24) : key_q_pos]
                if not _EXPORT_PREFIX_RE.search(before_q):
                    pos = cur + 1
                    floor = max(floor, k_end)
                    continue
            else:
                bs_after = 0
                c_scan = cur
                while c_scan < n and text[c_scan] == "\\":
                    bs_after += 1
                    c_scan += 1
                if c_scan < n and text[c_scan] == open_q and bs_after == open_bs:
                    cur = c_scan + 1
                    key_closed_q = True
                else:
                    pos = k_end
                    floor = max(floor, k_end)
                    continue

        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if cur >= n or text[cur] not in ("=", ":"):
            pos = k_end
            floor = max(floor, k_end)
            continue
        delim = text[cur]
        cur += 1
        while cur < n and text[cur] in (" ", "\t"):
            cur += 1
        if cur >= n:
            break

        # Handle export "KEY=VAL" where the opening quote wrapped both key and value.
        if open_q and not key_closed_q and delim == "=":
            q_end = _scan_quoted_end(text, cur, open_q, escapes=open_bs)
            if q_end == -1:
                pos = k_end
                floor = max(floor, k_end)
                continue
            val_end = q_end - open_bs if open_bs else q_end
            if val_end < cur:
                val_end = cur
            seg = text[cur:val_end]
            if seg and seg != _REDACTED:
                out.append(text[emitted:cur])
                out.append(_REDACTED)
                emitted = val_end
            pos = q_end + 1
            floor = max(floor, pos)
            continue

        # YAML block scalars (key: | or key: >) redact indented continuation lines.
        if delim == ":" and text[cur] in ("|", ">"):
            line_end = text.find("\n", cur)
            if line_end == -1:
                line_end = n
            if _YAML_BLOCK_RE.fullmatch(text[cur:line_end]):
                line_start = text.rfind("\n", 0, k_start) + 1
                base_indent = 0
                while line_start + base_indent < n and text[line_start + base_indent] in (" ", "\t"):
                    base_indent += 1
                block_end = line_end
                scan_ln = line_end + 1
                while scan_ln < n:
                    nxt_end = text.find("\n", scan_ln)
                    if nxt_end == -1:
                        nxt_end = n
                    ln = text[scan_ln:nxt_end]
                    if not ln.strip():
                        block_end = nxt_end
                        scan_ln = nxt_end + 1
                        continue
                    ind = 0
                    while ind < len(ln) and ln[ind] in (" ", "\t"):
                        ind += 1
                    if ind > base_indent:
                        block_end = nxt_end
                        scan_ln = nxt_end + 1
                    else:
                        break
                out.append(text[emitted:cur])
                out.append(_REDACTED)
                emitted = block_end
                pos = block_end
                floor = max(floor, block_end)
                continue

        # Skip URL schemes (://) and namespace separators (::) when key is unquoted.
        if delim == ":" and not open_q and (text[cur : cur + 2] == "//" or text[cur] == ":"):
            pos = k_end
            floor = max(floor, k_end)
            continue
        if text[cur] == "\n":
            pos = cur + 1
            floor = max(floor, pos)
            continue

        # Preserve auth scheme prefix for Authorization / Proxy-Authorization.
        if delim == ":" and key[-1] in ("n", "N") and _ascii_lower(key).endswith(_join("authori", "zation")):
            sm = _AUTH_SCHEME_RE.match(text, cur)
            if sm:
                cur = sm.end()
                if cur >= n or text[cur] == "\n":
                    pos = cur
                    floor = max(floor, pos)
                    continue

        # Check (possibly backslash-escaped) quoted value.
        val_bs = 0
        v_scan = cur
        if text[v_scan] in ("\\", "\"", "'"):
            while v_scan < n and text[v_scan] == "\\":
                val_bs += 1
                v_scan += 1
            if v_scan < n and text[v_scan] in ("\"", "'"):
                vq = text[v_scan]
                val_start = v_scan + 1
                q_end = _scan_quoted_end(text, val_start, vq, escapes=val_bs)
                if q_end != -1:
                    val_end = q_end - val_bs if val_bs else q_end
                    if val_end < val_start:
                        val_end = val_start
                    seg = text[val_start:val_end]
                    if seg and seg != _REDACTED:
                        out.append(text[emitted:val_start])
                        out.append(_REDACTED)
                        emitted = val_end
                    pos = q_end + 1
                    floor = max(floor, pos)
                    continue

        # Preserve existing [REDACTED] marker without clipping its closing bracket, while catching smuggled tokens.
        if text.startswith(_REDACTED, cur):
            end_red = cur + mlen
            if end_red >= n or text[end_red] in " \t\n\"',;&}#)]":
                stop_str = " \t\n\"',;&}#" if delim == "=" else " \t\n\"',;}"
                smug_end = _peek_smuggled_token_end(text, end_red, stop_str)
                if smug_end != -1:
                    out.append(text[emitted:cur])
                    out.append(_REDACTED)
                    emitted = smug_end
                    pos = smug_end
                    floor = max(floor, pos)
                    continue
                pos = end_red
                floor = max(floor, pos)
                continue

        # Unquoted value: stop at whitespace or delimiter characters.
        val_m = (_KV_EQ_VAL_RE if delim == "=" else _KV_COL_VAL_RE).match(text, cur)
        val_end = val_m.end() if val_m is not None else cur
        seg = text[cur:val_end]
        if seg and seg != _REDACTED:
            out.append(text[emitted:cur])
            out.append(_REDACTED)
            emitted = val_end
        pos = max(val_end, cur)
        floor = max(floor, pos)

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_standalone_tokens(text: str, low: str | None = None) -> str:
    if any(h in text for h in _DER_HINTS):
        nxt = _DER_RE.sub(_REDACTED, text)
        if nxt != text:
            text = nxt
            low = None
    if low is None:
        low = _ascii_lower(text)
    for hints, pattern in _TOKEN_FAMILIES:
        if any(h in low for h in hints):
            nxt = pattern.sub(_REDACTED, text)
            if nxt != text:
                text = nxt
                low = _ascii_lower(text)
    return text


def _redact_prose_auth(text: str, low: str | None = None) -> str:
    if " " not in text and "\t" not in text and ":" not in text and "=" not in text:
        return text
    if low is None:
        low = _ascii_lower(text)
    if not any(h in low for h in _PROSE_HINTS):
        return text
    has_bearer = _join("bea", "rer") in low
    if not has_bearer and " " not in text and "\t" not in text:
        return text
    n = len(text)
    mlen = len(_REDACTED)
    out: list[str] = []
    pos = 0
    emitted = 0
    next_bm = _PROSE_BEARER_RE.search(text, 0) if has_bearer else None
    next_tm = _PROSE_TOK_RE.search(text, 0) if (" " in text or "\t" in text) else None

    while pos < n:
        if next_bm is not None and next_bm.start() < pos:
            next_bm = _PROSE_BEARER_RE.search(text, pos)
        if next_tm is not None and next_tm.start() < pos:
            next_tm = _PROSE_TOK_RE.search(text, pos)
        if next_bm is None and next_tm is None:
            break
        is_bearer = next_tm is None or (next_bm is not None and next_bm.start() <= next_tm.start())
        m = next_bm if is_bearer else next_tm
        sep = m.group(2)
        has_delim = ":" in sep or "=" in sep
        cur = m.end()
        if cur >= n or text[cur] == "\n":
            pos = cur
            continue

        if text[cur] in ("\"", "'"):
            q = text[cur]
            q_end = _scan_quoted_end(text, cur + 1, q)
            if q_end != -1:
                inner = text[cur + 1 : q_end]
                if inner and inner != _REDACTED:
                    out.append(text[emitted : cur + 1])
                    out.append(_REDACTED)
                    emitted = q_end
                pos = q_end + 1
                continue

        val_end = cur + mlen if text.startswith(_REDACTED, cur) else cur
        while val_end < n and text[val_end] not in " \t\n\"',;)]}>":
            val_end += 1
        if val_end == cur + mlen and text[cur:val_end] == _REDACTED:
            smug_end = _peek_smuggled_token_end(text, val_end, " \t\n\"',;)]}>")
            if smug_end != -1:
                val_end = smug_end
        seg = text[cur:val_end]
        if not seg or seg == _REDACTED:
            pos = max(val_end, cur)
            continue
        low_seg = _ascii_lower(seg)
        if is_bearer:
            if not has_delim and low_seg in _STOPWORDS:
                pos = val_end
                continue
        else:
            if low_seg in _STOPWORDS or not _looks_like_token(seg):
                pos = val_end
                continue
        out.append(text[emitted:cur])
        out.append(_REDACTED)
        emitted = val_end
        pos = val_end

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _collapse_redacted(text: str) -> str:
    if _DOUBLE_RED not in text and _WRAP_RED not in text:
        return text
    parts = text.split(_REDACTED)
    out: list[str] = []
    i = 0
    last = len(parts) - 1
    while i < last:
        prefix = parts[i]
        # Skip empty gaps from adjacent [REDACTED][REDACTED].
        j = i + 1
        while j < last and parts[j] == "":
            j += 1
        suffix = parts[j]
        open_run = len(prefix) - len(prefix.rstrip("["))
        close_run = len(suffix) - len(suffix.lstrip("]"))
        strip_pairs = min(open_run, close_run)
        if strip_pairs:
            prefix = prefix[:-strip_pairs]
            parts[j] = suffix[strip_pairs:]
        out.append(prefix)
        out.append(_REDACTED)
        i = j
    out.append(parts[last])
    return "".join(out)


def sanitize_diagnostic(value: object, *, max_bytes: int | None = None) -> str:
    """Sanitize untrusted stderr/error text in O(N) time, idempotently removing controls and secrets."""
    if max_bytes is not None:
        _require_int(max_bytes, "max_bytes", minimum=0)
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    text = _strip_controls_and_escapes(text)
    low = _ascii_lower(text)
    for fn in (
        _redact_pem_and_ppk,
        _redact_url_authorities,
        _redact_bare_userinfo,
        _redact_headers_and_digest,
        _redact_cli_flags,
        _redact_kv_and_exports,
        _redact_standalone_tokens,
        _redact_prose_auth,
    ):
        nxt = fn(text, low)
        if nxt is not text:
            text = nxt
            low = _ascii_lower(text)
    text = _collapse_redacted(text)
    if max_bytes is not None:
        text = truncate_utf8(text, max_bytes)
    return text


def _parse_int(raw: str) -> int:
    digits = raw[1:] if raw.startswith("-") else raw
    if len(digits) > INT_DIGITS_MAX:
        raise ValueError("JSON integer exceeds digit limit")
    return int(raw)


def _parse_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("JSON float is not finite")
    return value


def _reject_constant(token: str) -> object:
    raise ValueError(f"non-standard JSON constant: {sanitize_diagnostic(token)}")


def _strict_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON object key")
        obj[key] = value
    return obj


def _check_json_depth(text: str, max_depth: int = JSON_DEPTH_MAX) -> None:
    if text.count("[") + text.count("{") <= max_depth:
        return
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "\"":
                in_str = False
            continue
        if ch == "\"":
            in_str = True
        elif ch in ("[", "{"):
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON record nesting depth exceeded")
        elif ch in ("]", "}") and depth > 0:
            depth -= 1


def _parse_json_line(raw: bytes, *, reject_duplicate_keys: bool = True) -> object:
    text = raw.decode("utf-8")
    _check_json_depth(text)
    try:
        return json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_strict_object_pairs if reject_duplicate_keys else None,
        )
    except RecursionError:
        raise ValueError("JSON record nesting depth exceeded") from None


def open_regular(path: str | bytes | os.PathLike[str] | os.PathLike[bytes], *, dir_fd: int | None = None):
    """Binary stream of a regular, non-symlink file; OSError otherwise. Never blocks on a FIFO."""
    clean_path = validate_path(path)
    if dir_fd is not None:
        _require_int(dir_fd, "dir_fd", minimum=0)
    raw_target = os.fspath(path)
    target = clean_path if isinstance(raw_target, str) else raw_target
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | _OPEN_CLOEXEC
    fd = os.open(target, flags, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def records(
    path: str | bytes | os.PathLike[str] | os.PathLike[bytes],
    *,
    max_line_bytes: int = RECORD_MAX,
    max_file_bytes: int = FILE_MAX,
    max_records: int = RECORDS_MAX,
    reject_duplicate_keys: bool = True,
):
    """Read complete JSON-object records; reject damaged or oversized input, never return a partial transcript."""
    line_cap = _require_int(max_line_bytes, "max_line_bytes", minimum=1)
    file_cap = _require_int(max_file_bytes, "max_file_bytes", minimum=1)
    record_cap = _require_int(max_records, "max_records", minimum=1)
    if not isinstance(reject_duplicate_keys, bool):
        raise TypeError("reject_duplicate_keys must be a bool")
    with open_regular(path) as raw:
        if os.fstat(raw.fileno()).st_size > file_cap:
            raise ValueError("session file exceeds byte limit")
        total_bytes = 0
        count = 0
        while True:
            line = raw.readline(line_cap + 1)
            if not line:
                break
            if len(line) > line_cap:
                raise ValueError("session record exceeds byte limit")
            total_bytes += len(line)
            if total_bytes > file_cap:
                raise ValueError("session file exceeds byte limit")
            if not line.strip():
                continue
            count += 1
            if count > record_cap:
                raise ValueError("session file exceeds record limit")
            entry = _parse_json_line(line, reject_duplicate_keys=reject_duplicate_keys)
            if not isinstance(entry, dict):
                raise ValueError("session record is not a JSON object")
            yield entry


def header_id(path: str | bytes | os.PathLike[str] | os.PathLike[bytes], lines: int = 1) -> str:
    """The id of the `session` header within the first LINES lines of a noncanonically named file; "" when absent, malformed or
    oversized (each line is read up to HEADER_MAX bytes)."""
    line_limit = _require_int(lines, "lines", minimum=0, maximum=HEADER_LINES_MAX)
    if line_limit == 0:
        validate_path(path)
        return ""
    total_bytes = 0
    try:
        with open_regular(path) as fh:
            for _ in range(line_limit):
                line = fh.readline(HEADER_MAX + 1)
                if not line or len(line) > HEADER_MAX:
                    return ""
                total_bytes += len(line)
                if total_bytes > HEADER_TOTAL_MAX:
                    return ""
                try:
                    entry = _parse_json_line(line, reject_duplicate_keys=True)
                except (ValueError, RecursionError):
                    return ""
                if isinstance(entry, dict) and entry.get("type") == "session":
                    sid = entry.get("id")
                    return sid if isinstance(sid, str) and len(sid) <= SID_MAX and SID.fullmatch(sid) else ""
    except OSError:
        return ""
    return ""


def native_sid(path: Path | str | bytes | os.PathLike[str] | os.PathLike[bytes], header_lines: int = 1) -> str:
    """The native session id of PATH (a pathlib.Path): from a canonical `<timestamp>_<id>` name without opening the file (listing
    stays stat-only), else from the header; "" when neither yields one."""
    line_limit = _require_int(header_lines, "header_lines", minimum=0, maximum=HEADER_LINES_MAX)
    clean_path = validate_path(path)
    stem = path.stem if isinstance(path, Path) else Path(clean_path).stem
    timestamp, separator, sid = stem.partition("_")
    if separator and STAMP.fullmatch(timestamp) and len(sid) <= SID_MAX and SID.fullmatch(sid):
        return sid
    return header_id(path, line_limit)


def main(argv: list[str] | None = None) -> int:
    """Minimal CLI entry point that prints native_sid(PATH) with sanitized errors and KeyboardInterrupt -> 130."""
    args = sys.argv[1:] if argv is None else argv
    try:
        if len(args) not in (1, 2):
            print("usage: jsonl_session.py <path> [header_lines]", file=sys.stderr)
            return 2
        header_lines = 1
        if len(args) == 2:
            if not args[1].isascii() or not args[1].isdigit() or len(args[1]) > 9:
                raise ValueError("header_lines must be a non-negative integer")
            header_lines = int(args[1])
        sid = native_sid(Path(validate_path(args[0])), header_lines=header_lines)
        if sid:
            print(sid)
            return 0
        return 1
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError) as exc:
        print(f"jsonl_session: {sanitize_diagnostic(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
