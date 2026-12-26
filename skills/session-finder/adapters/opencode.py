"""opencode adapter: ~/.local/share/opencode/opencode.db (session / message / part tables)."""
from __future__ import annotations

import errno
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys


def _join(*parts: str) -> str:
    return "".join(parts)


AGENT = "opencode"
RESUME = "cd {cwd} && opencode --session {sid}"

MAX_HOME_LEN = 4096
MAX_DB_BYTES = 512 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_SESSIONS = 100_000
MAX_MESSAGES = 100_000
MAX_PARTS = 200_000
MAX_MESSAGE_CHARS = 256 * 1024
MAX_TOTAL_TEXT_CHARS = 16 * 1024 * 1024
MAX_TIMESTAMP_MS = 10**16
INT_DIGITS_MAX = 512
JSON_DEPTH_MAX = 256
SID_MAX = 256
ENV_VALUE_MAX = 4096
SQLITE_TIMEOUT_SECONDS = 5.0
SQLITE_SIDECARS = ("-wal", "-shm", "-journal")

_REDACTED = _join("[", "REDACT", "ED]")
_OPEN_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_OPEN_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_OPEN_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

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
_PPK_HEADER_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])Pu", r"TTY-User-", r"Key-File-[23]:"),
    re.IGNORECASE,
)
_PPK_META_RE = re.compile(
    _join(r"^(?:Encry", r"ption|Com", r"ment|Key-Deriv", r"ation|Argon2-[A-Za-z]+):"),
    re.IGNORECASE,
)
_PPK_PUB_LINES_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(Public-", r"Lines)([ \t]*:[ \t]*)([^\n]*)"),
    re.IGNORECASE,
)
_PPK_PRIV_LINES_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(Private-", r"Lines)([ \t]*:[ \t]*)([^\n]*)"),
    re.IGNORECASE,
)
_PPK_MAC_RE = re.compile(
    _join(r"(?<![A-Za-z0-9_-])(Private-", r"(?:M", r"AC|Ha", r"sh))(?:\\?[\"'])?([ \t]*:[ \t]*)([^\n]*)"),
    re.IGNORECASE,
)
_ANSI_CTRL_STRIP_RE = re.compile(
    r"\x1b\[[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?"
    r"|\x9b[\x30-\x3f]*[\x20-\x2f]*[\x40-\x7e]?"
    r"|\x1b\][^\x07\x1b\n]*(?:\x07|\x1b\\)?"
    r"|\x1b[P^_X][^\x1b\n]*(?:\x1b\\)?"
    r"|\x9d[^\x07\x9c\x1b\n]*(?:\x07|\x9c|\x1b\\)?"
    r"|[\x90\x98\x9e\x9f][^\x9c\x1b\n]*(?:\x9c|\x1b\\)?"
    r"|\x1b[\x20-\x2f]+[\x30-\x7e]?"
    r"|\x1b[^\x1b\n]?"
    r"|[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202f\u2060-\u206f\ud800-\udfff\ufeff]+"
)
_PPK_SPLIT_RE = re.compile(r"(\n|\\r\\n|\\r|\\n)")
_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=_-]+")
_B64_TAIL_RE = re.compile(r"^(.*?[ \t])?([A-Za-z0-9+/=_-]{8,})$")
_PORT_RE = re.compile(r"\d{1,5}", re.ASCII)

_UI_STOP_CHARS = frozenset(" \t\n\r\"'<>`\\?#/," + ";()")
_UI_SPAN_RE = re.compile(r"[^ \t\n\r\"'<>`\\?#/," + ";()]*")
_BARE_RIGHT_RE = re.compile(r"[^ \t\n\r\"'<>`\\?#,;()/@%]*")
_KV_EQ_VAL_RE = re.compile(r"[^ \t\n\"',;&}#]*")
_KV_COL_VAL_RE = re.compile(r"[^ \t\n\"',;}]*")
_SCHEME_SEPS = (("//", 2), ("%2f%2f", 6), ("%252f%252f", 10))
_COLON_SEPS = ((":", 1), ("%3a", 3), ("%253a", 5))
_AT_SEPS = (("@", 1), ("%40", 3), ("%2540", 5))
_SLASH_SEPS = (("/", 1), ("%2f", 3), ("%252f", 5))
_ESC_RED_LOWER = _join("%5b", "redact", "ed%5d")
_RED_LOWER = _join("[", "redact", "ed]")
_RED_PREFIX_RE = re.compile(
    _join(r"(\[", r"REDACT", r"ED\]|%5[Bb]", r"REDACT", r"ED%5[Dd])"),
)
_SMUG_SEP_RE = re.compile(r"(?:[ \t]|%20|//|%2[Ff]|%252[Ff]|/|@|%40|%2540)+")
_SMUG_TOK_RE = re.compile(r"[^ \t\n\"'<>`\\?#,;()@/\[\]]+")
_SMUG_START_CHARS = frozenset(" \t/@%[")
_CLI_UNQUOTED_END_RE = re.compile(r"[^ \t\n\"';|&)\[\]]*")
_DIGEST_PARAM_HINTS = (
    "username", "realm", "nonce", "uri", "response",
    "opaque", "cnonce", "algorithm", "qop", "nc",
)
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
    (
        "http", "https", "ws", "wss", "ftp", "ssh", "postgres", "postgresql",
        "mysql", "redis", "mongodb", "amqp", "smtp", "ldap",
    )
)
_FILE_SCHEME_SUFFIXES = ("file:", "file%3a", "file%253a")
_STOPWORDS = frozenset(
    (
        "is", "was", "are", "be", "has", "had", "not", "no", "header", "headers",
        "missing", "required", "invalid", "expired", "empty", "unset", "must", "should",
        "can", "cannot", "for", "from", "with", "in", "on", "to", "of", "the", "a",
        "an", "and", "or", "auth", "authentication", "authorization", "scheme", "flow",
        "format", "value", "mode", "type", "field", "error", "failed", "denied",
        "rejected", "mismatch", "prefix", "credential", "credentials",
        _join("tok", "en"), _join("tok", "ens"),
        "arrived", "items", "count", "used", "sent", "found", "passed", "loaded",
        "returned", "received", "matches", "contains", "changed", "updated",
        "created", "deleted", "saved", "read", "written", "stays", "remains",
        "looks", "seems", "needs", "expects", "accepts", "requires", "supports",
        "allows", "returns", "gives", "takes", "sets", "gets", "works", "runs",
        "starts", "stops", "ends", "checks", "prints", "logs", "next", "keep",
        "ok", "none", "true", "false",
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
    _join("x-", "gitlab", "-", "tok", "en"),
    _join("x-", "vault", "-", "tok", "en"),
    _join("x-", "slack", "-", "signa", "ture"),
    _join("x-", "hub", "-", "signa", "ture(?:-256)?"),
    _join("x-", "amz", "-", "(?:signa", "ture|security-tok", "en|cred", "ential)"),
    _join("x-", "goog", "-", "(?:api[-_]?k", "ey|signa", "ture)"),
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
    _join(
        r"(?<![A-Za-z0-9_-])(--(?:proxy-)?us", r"er|--oauth2-bea", r"rer|--pass", r"word|--tok", r"en",
        r"|--ovh-(?:appli", r"cation|con", r"sumer|signa", r"ture)(?:[-_](?:k", r"ey|sec", r"ret|tok", r"en))?",
        r"|-[uU])",
    ),
    re.IGNORECASE,
)
_CLI_SHORT_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])(-[uU])")
_CLI_SIMPLE_U_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(-[uU][ \t]+)([^ \t\n\"';|&)\[\]:]+:[^ \t\n\"';|&)\[\]:]+)(?=[ \t\n\"';|&)\]]|$)"
)
_URL_SIMPLE_UI_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://)"
    r"([^ \t\n\r\"'<>`\\?#/,;()\[\]@:]+:[^ \t\n\r\"'<>`\\?#/,;()\[\]@]+)"
    r"@(?!(?i:localhost)(?:[: \t\n\r\"'<>`\\?#/,;()\[\]]|$))"
    r"[^ \t\n\r\"'<>`\\?#/,;()\[\]@.]*"
    r"(?=[ \t\n\r\"'<>`\\?#/,;()\[\]]|$)"
)
_CURL_HINT_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:curl|wget|httpie)\b[^\n]{0,120}$", re.IGNORECASE)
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
        _join("application_", "key"),
        _join("application-", "key"),
        _join("application", "key"),
        _join("consumer_", "key"),
        _join("consumer-", "key"),
        _join("consumer", "key"),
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
        _join("x-ovh-appli", "cation"),
        _join("x-ovh-con", "sumer"),
        _join("x-ovh-signa", "ture"),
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
        _join("x-amz-cred", "ential"),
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
    _join("application_", "key"),
    _join("application-", "key"),
    _join("application", "key"),
    _join("consumer_", "key"),
    _join("consumer-", "key"),
    _join("consumer", "key"),
    _join("ovh_appli", "cation"),
    _join("ovh-appli", "cation"),
    _join("ovh_con", "sumer"),
    _join("ovh-con", "sumer"),
    _join("ovh_signa", "ture"),
    _join("ovh-signa", "ture"),
    _join("auth_", "key"),
    _join("auth-", "key"),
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
    "max_tok", "min_tok", _join("tok", "en_count"), _join("tok", "en_limit"), _join("tok", "en_budget"),
    "num_tok", "input_tok", "output_tok", "prompt_tok", "completion_tok",
    "cached_tok", "total_tok", _join("tok", "enizer"), _join("tok", "enized"), "compass",
    "bypass", "trespass", "passed", "passing", "pass_count", "passwd_file",
    "token_type", _join("tok", "en_ttl"), _join("tok", "en-ttl"), "secret_name", "key_name", "key_id",
)

# DER PKCS#8 / SEC1 private key base64 (exclude "=" from lookbehind so KEY=MII... matches).
_DER_RE = re.compile(
    r"(?<![A-Za-z0-9+/])(?:MII[A-Za-z0-9+/=_-]{77,}|(?:MIGH|MC4CAQ|MEECAQ)[A-Za-z0-9+/=_-]{60,})"
)
_DER_HINTS = ("MII", "MIGH", "MC4CAQ", "MEECAQ")
_TOKEN_FAMILIES = (
    ((_join("age", "-sec", "ret"),), re.compile(_join(r"(?<![A-Za-z0-9_-])AGE", r"-SEC", r"RET-", r"KEY-1[A-Za-z0-9]{16,}"), re.IGNORECASE)),
    ((_join("xo", "x"),), re.compile(_join(r"(?<![A-Za-z0-9])xo", r"x[a-z][-.][A-Za-z0-9._-]{8,}"))),
    ((_join("xa", "pp-"),), re.compile(_join(r"(?<![A-Za-z0-9])xa", r"pp-[A-Za-z0-9-]{8,}"))),
    (
        (_join("sl", "ack"),),
        re.compile(
            _join(
                r"(?:https?://)?ho", r"oks\.sl", r"ack(?:-gov)?\.com/",
                r"(?:serv", r"ices|triggers|workflows)/",
                r"(?:\[REDACT", r"ED\]|[A-Za-z0-9_-]+)(?:/(?:\[REDACT", r"ED\]|[A-Za-z0-9_-]+)){1,}/?",
            ),
            re.IGNORECASE,
        ),
    ),
    ((_join("serv", "ices/t"),), re.compile(_join(r"(?<![A-Za-z0-9])/?serv", r"ices/T[A-Z0-9]{1,}/B[A-Z0-9]{1,}/[A-Za-z0-9_-]{3,}/?"))),
    (
        (_join("web", "hooks/"), _join("web", "hooks%2f")),
        re.compile(
            _join(
                r"(?:https?(?:://|%3a%2f%2f)(?:(?:ptb|canary)\.)?(?:disc", r"ord|disc", r"ordapp)\.com)?",
                r"(?:(?:/|%2f)?api(?:/|%2f)(?:v\d+(?:/|%2f))?|(?:/|%2f))?",
                r"web", r"hooks(?:/|%2f)(?:\[REDACT", r"ED\]|\d+)(?:/|%2f)[A-Za-z0-9._-]{4,}(?:/|%2f)?",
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
    _join(r"(?<![A-Za-z0-9_-])(tok", r"en|pass", r"word|pass", r"wd|sec", r"ret|api[-_ ]?k", r"ey)([ \t]+(?:is[ \t]+)?)"),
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
    _join("x-", "gitlab-"),
    _join("x-", "vault-"),
    _join("x-", "slack-"),
    _join("x-", "hub-"),
    _join("x-", "amz-"),
    _join("x-", "goog-"),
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
    _join("application_", "key"),
    _join("application-", "key"),
    _join("application", "key"),
    _join("consumer_", "key"),
    _join("consumer-", "key"),
    _join("consumer", "key"),
    _join("ovh_"),
    _join("ovh-"),
    _join("auth_", "key"),
    _join("auth-", "key"),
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


def validate_home(value: object) -> str:
    """Validate HOME against char length, UTF-8 byte length, and control/bidi/surrogate chars."""
    text = validate_text(value, label="HOME", max_bytes=MAX_HOME_LEN)
    if not text:
        raise ValueError("HOME must not be empty")
    if len(text) > MAX_HOME_LEN:
        raise ValueError(f"HOME exceeds {MAX_HOME_LEN} characters")
    return text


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
    return _ANSI_CTRL_STRIP_RE.sub("", text)


def _strip_wrapped_json_quotes(line: str) -> tuple[str, str, str]:
    """Strip balanced outer JSON-escaped quotes around a PPK line when present."""
    if line.endswith('\\\\"') and len(line) >= 3:
        return "", line[:-3], '\\\\"'
    if line.endswith('\\"') and len(line) >= 2:
        return "", line[:-2], '\\"'
    return "", line, ""


def _parse_ppk_count(raw: str, max_remaining: int) -> int | None:
    val = raw.strip()
    if val.isascii() and val.isdigit():
        return max_remaining if len(val) > 9 else min(int(val), max_remaining)
    return None


def _is_ppk_b64_line(text: str) -> bool:
    s = text.strip()
    return bool(s) and s != _REDACTED and _B64_LINE_RE.fullmatch(s) is not None


def _redact_pem_and_ppk(text: str, low: str | None = None) -> str:
    if low is None:
        low = text.translate(_ASCII_LOWER)
    has_pem = _join("be", "gin ") in low
    has_priv = "private-" in low
    has_pub = "public-lines" in low
    has_ppk_hdr = _join("pu", "tty-") in low
    if not (has_pem or has_priv or has_pub or has_ppk_hdr):
        return text

    use_escaped_seps = ("\\r" in text or "\\n" in text) and (has_priv or has_pub or has_ppk_hdr)
    if use_escaped_seps:
        parts = _PPK_SPLIT_RE.split(text)
        lines = parts[0::2]
        seps = parts[1::2]
        seps.append("")
    else:
        lines = text.split("\n")
        seps = ["\n"] * (len(lines) - 1) + [""]

    n = len(lines)
    # Precompute whether headerless metadata lines are confirmed ahead by a PPK anchor line.
    meta_confirmed = [False] * n
    has_meta = (
        "encryption:" in low
        or "comment:" in low
        or "key-derivation:" in low
        or "argon2-" in low
    )
    if has_meta and (has_priv or has_pub):
        seen_anchor = False
        for idx in range(n - 1, -1, -1):
            st = lines[idx].strip()
            if not st:
                seen_anchor = False
                continue
            if ":" in st and (
                (has_pub and _PPK_PUB_LINES_RE.search(st))
                or (has_priv and (_PPK_PRIV_LINES_RE.search(st) or _PPK_MAC_RE.search(st)))
            ):
                seen_anchor = True
                meta_confirmed[idx] = True
            elif seen_anchor and ((":" in st and _PPK_META_RE.match(st)) or _B64_LINE_RE.fullmatch(st)):
                meta_confirmed[idx] = True
            else:
                seen_anchor = False

    out_lines: list[str] = []
    out_seps: list[str] = []
    i = 0
    in_pem = False
    in_ppk_header = False
    in_ppk_priv = False
    in_ppk_pub = False
    priv_remaining: int | None = None
    pub_remaining: int | None = None

    def emit(content: str, sep: str) -> None:
        out_lines.append(content)
        out_seps.append(sep)

    def backtrack_mac_body() -> None:
        while out_lines:
            prev = out_lines[-1]
            prev_st = prev.strip()
            if not prev_st or prev_st == _REDACTED:
                break
            if _is_ppk_b64_line(prev_st) and (
                len(prev_st) >= 8 or "=" in prev_st or "+" in prev_st or "/" in prev_st
            ):
                out_lines.pop()
                out_seps.pop()
                continue
            tm = _B64_TAIL_RE.match(prev)
            if tm is not None and tm.group(1):
                tail = tm.group(2)
                if (
                    any(ch in tail for ch in "0123456789+/=_-")
                    or (any("A" <= ch <= "Z" for ch in tail) and any("a" <= ch <= "z" for ch in tail))
                    or len(tail) >= 12
                ):
                    out_lines[-1] = tm.group(1) + _REDACTED
            break

    while i < n:
        line = lines[i]
        sep = seps[i]
        stripped = line.strip()
        if in_pem:
            end_m = _PEM_END_RE.search(line) if "-" in line else None
            if end_m:
                in_pem = False
                tail = line[end_m.end():]
                if tail:
                    emit(tail, sep)
                elif out_seps:
                    out_seps[-1] = sep
                i += 1
                continue
            if not stripped:
                in_pem = False
                emit(line, sep)
                i += 1
                continue
            if not sep and out_seps:
                out_seps[-1] = ""
            i += 1
            continue

        if in_ppk_pub:
            if not stripped:
                in_ppk_pub = False
                in_ppk_header = False
                pub_remaining = None
                emit(line, sep)
                i += 1
                continue
            if ":" in line and has_priv and (_PPK_PRIV_LINES_RE.search(line) or _PPK_MAC_RE.search(line)):
                in_ppk_pub = False
                pub_remaining = None
                in_ppk_header = True
                continue
            if pub_remaining is not None and pub_remaining > 0:
                pub_remaining -= 1
                emit(_REDACTED, sep)
                i += 1
                continue
            if _B64_LINE_RE.fullmatch(stripped):
                emit(_REDACTED, sep)
                i += 1
                continue
            in_ppk_pub = False
            pub_remaining = None
            continue

        if in_ppk_priv:
            mac_m = _PPK_MAC_RE.search(line) if ":" in line and has_priv else None
            if mac_m:
                in_ppk_priv = False
                in_ppk_header = False
                priv_remaining = None
                _, _, q_tail = _strip_wrapped_json_quotes(line)
                if q_tail:
                    emit(line[: mac_m.start(3)] + _REDACTED + q_tail, sep)
                elif out_seps:
                    out_seps[-1] = sep
                i += 1
                continue
            if not stripped:
                in_ppk_priv = False
                in_ppk_header = False
                priv_remaining = None
                emit(line, sep)
                i += 1
                continue
            if priv_remaining is not None and priv_remaining > 0:
                priv_remaining -= 1
                if out_seps:
                    out_seps[-1] = sep
                i += 1
                continue
            if _B64_LINE_RE.fullmatch(stripped):
                if out_seps:
                    out_seps[-1] = sep
                i += 1
                continue
            in_ppk_priv = False
            in_ppk_header = False
            priv_remaining = None
            continue

        if in_ppk_header:
            if not stripped:
                in_ppk_header = False
                emit(line, sep)
                i += 1
                continue
            if ":" in line:
                priv_m = _PPK_PRIV_LINES_RE.search(line) if has_priv else None
                if priv_m:
                    priv_remaining = _parse_ppk_count(priv_m.group(3), n - i - 1)
                    in_ppk_priv = True
                    if not sep and out_seps:
                        out_seps[-1] = ""
                    i += 1
                    continue
                if has_priv and _PPK_MAC_RE.search(line):
                    in_ppk_header = False
                    _, _, q_tail = _strip_wrapped_json_quotes(line)
                    if q_tail:
                        emit(_REDACTED + q_tail, sep)
                    elif out_seps:
                        out_seps[-1] = sep
                    i += 1
                    continue
                pub_m = _PPK_PUB_LINES_RE.search(line) if has_pub else None
                if pub_m:
                    pub_remaining = _parse_ppk_count(pub_m.group(3), n - i - 1)
                    in_ppk_pub = True
                    if not sep and out_seps:
                        out_seps[-1] = ""
                    i += 1
                    continue
                if _PPK_META_RE.match(stripped):
                    if not sep and out_seps:
                        out_seps[-1] = ""
                    i += 1
                    continue
            if _B64_LINE_RE.fullmatch(stripped):
                if not sep and out_seps:
                    out_seps[-1] = ""
                i += 1
                continue
            in_ppk_header = False
            continue

        if has_pem and "-" in line:
            pem_m = _PEM_BEGIN_RE.search(line)
            if pem_m:
                prefix = line[: pem_m.start()]
                end_m = _PEM_END_RE.search(line, pem_m.end())
                if end_m:
                    emit(prefix + _REDACTED + line[end_m.end():], sep)
                else:
                    emit(prefix + _REDACTED, sep)
                    in_pem = True
                i += 1
                continue

        if ":" in line:
            if has_ppk_hdr:
                ppk_m = _PPK_HEADER_RE.search(line)
                if ppk_m:
                    emit(line[: ppk_m.start()] + _REDACTED, sep)
                    in_ppk_header = True
                    i += 1
                    continue

            if meta_confirmed[i] and _PPK_META_RE.match(stripped):
                colon_idx = line.find(":")
                if colon_idx != -1:
                    emit(line[: colon_idx + 1] + " " + _REDACTED, sep)
                    in_ppk_header = True
                    i += 1
                    continue

            if has_pub:
                pub_m = _PPK_PUB_LINES_RE.search(line)
                if pub_m:
                    val = pub_m.group(3).strip()
                    if val != _REDACTED:
                        emit(line[: pub_m.start(3)] + _REDACTED, sep)
                        pub_remaining = _parse_ppk_count(val, n - i - 1)
                        in_ppk_pub = True
                        in_ppk_header = True
                    else:
                        emit(line, sep)
                    i += 1
                    continue

            if has_priv:
                priv_m = _PPK_PRIV_LINES_RE.search(line)
                if priv_m:
                    val = priv_m.group(3).strip()
                    if val == _REDACTED:
                        emit(line, sep)
                        i += 1
                        continue
                    emit(line[: priv_m.start(3)] + _REDACTED, sep)
                    priv_remaining = _parse_ppk_count(val, n - i - 1)
                    in_ppk_priv = True
                    i += 1
                    continue

                mac_m = _PPK_MAC_RE.search(line)
                if mac_m:
                    _, core, q_tail = _strip_wrapped_json_quotes(line)
                    raw_val = core[mac_m.start(3):] if mac_m.start(3) <= len(core) else ""
                    val = raw_val.strip()
                    if val and val != _REDACTED:
                        backtrack_mac_body()
                        emit(line[: mac_m.start(3)] + _REDACTED + q_tail, sep)
                    else:
                        emit(line, sep)
                    i += 1
                    continue

        emit(line, sep)
        i += 1

    if not out_lines:
        return ""
    if len(out_lines) == n and out_lines == lines:
        return text
    if not use_escaped_seps:
        tail = "\n" if out_seps and out_seps[-1] == "\n" else ""
        return "\n".join(out_lines) + tail
    return "".join(content + sep for content, sep in zip(out_lines, out_seps, strict=True))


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
    return 0 <= int(stripped) <= 65535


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


def _is_smuggled_token(word: str) -> bool:
    stripped = word.strip(".,;!?)]}")
    if not stripped or stripped == _REDACTED or stripped.startswith("--"):
        return False
    low = stripped.translate(_ASCII_LOWER)
    if low in _STOPWORDS:
        return False
    if _looks_like_token(stripped):
        return True
    if len(stripped) >= 12 and stripped.isascii() and stripped.isalpha():
        return True
    return False


def _is_real_host_after_at(text: str, start: int, end: int) -> bool:
    if end <= start:
        return False
    first = text[start]
    if first == "/" or first == ".":
        return False
    if first in ("l", "L"):
        host_low = text[start:end].translate(_ASCII_LOWER)
        if host_low == "localhost" or host_low.startswith("localhost:"):
            return True
    dot = text.find(".", start, end)
    return dot != -1 and dot < end - 1


def _skip_ws_and_pct20(text: str, low: str, pos: int) -> int:
    n = len(text)
    while pos < n:
        ch = text[pos]
        if ch == " " or ch == "\t":
            pos += 1
        elif ch == "%" and low.startswith("%20", pos):
            pos += 3
        else:
            break
    return pos


def _preceded_by_file_scheme(low: str, sep_pos: int) -> bool:
    return any(low.endswith(sfx, 0, sep_pos) for sfx in _FILE_SCHEME_SUFFIXES)


def _preceded_by_known_scheme(low: str, sep_pos: int) -> bool:
    for label in _SCHEME_LABELS:
        for sfx, _ in _COLON_SEPS:
            end_lbl = sep_pos - len(sfx)
            if end_lbl >= len(label) and low.endswith(sfx, 0, sep_pos) and low.endswith(label, 0, end_lbl):
                before = end_lbl - len(label)
                if before == 0 or not (low[before - 1].isalnum() or low[before - 1] in "_-"):
                    return True
    return False


def _redact_url_authorities(text: str, low: str | None = None) -> str:
    if low is None:
        low = text.translate(_ASCII_LOWER)
    has_enc_scheme = "%2f%2f" in low or "%252f%252f" in low
    if "//" not in low and not has_enc_scheme:
        return text
    has_at = "@" in low or "%40" in low or "%2540" in low
    has_colon = ":" in low or "%3a" in low or "%253a" in low
    has_red = "redact" in low
    if not has_at and not has_colon and not has_red:
        return text
    if (
        has_at
        and not has_enc_scheme
        and "%40" not in low
        and "%2540" not in low
        and "%3a" not in low
        and "%253a" not in low
        and ":// " not in text
        and "://\t" not in text
        and "://%" not in text
        and "://@" not in text
        and ":///" not in text
        and ": " not in text
        and " :" not in text
        and " @" not in text
        and "@ " not in text
        and "/@" not in text
        and "@/" not in text
        and "file://" not in low
        and "[" not in text
    ):
        updated = _URL_SIMPLE_UI_RE.sub(r"\1" + _REDACTED, text)
        if updated is not text:
            text = updated
            low = text.translate(_ASCII_LOWER)
            has_at = "@" in low
            has_colon = ":" in low
            if not has_at and text.count(":") == text.count("://"):
                return text
    n = len(text)
    has_enc_at = "%40" in low or "%2540" in low
    scheme_cache = (
        [low.find(sep, 0) for sep, _ in _SCHEME_SEPS]
        if has_enc_scheme
        else [low.find("//", 0), -1, -1]
    )
    at_cache = (
        [low.find(sep, 0) for sep, _ in _AT_SEPS]
        if has_enc_at
        else ([low.find("@", 0), -1, -1] if has_at else [-1, -1, -1])
    )
    out: list[str] = []
    floor = 0
    emitted = 0

    while floor < n:
        if has_enc_scheme:
            sep_pos, sep_len = _find_earliest(low, _SCHEME_SEPS, scheme_cache, floor)
        else:
            sep_pos = scheme_cache[0]
            if sep_pos != -1 and sep_pos < floor:
                sep_pos = low.find("//", floor)
                scheme_cache[0] = sep_pos
            sep_len = 2
        if sep_pos == -1:
            break
        auth_start = sep_pos + sep_len
        if auth_start >= n:
            floor = n
            break

        # Handle scheme:///secret while preserving file:/// paths.
        if text[auth_start] == "/" and not _preceded_by_file_scheme(low, sep_pos):
            if _preceded_by_known_scheme(low, sep_pos):
                tok_start = auth_start + 1
                tok_m = _UI_SPAN_RE.match(text, tok_start)
                tok_end = tok_m.end() if tok_m is not None else tok_start
                tok = text[tok_start:tok_end]
                if tok and tok != _REDACTED and not tok.startswith("@"):
                    out.append(text[emitted:tok_start])
                    out.append(_REDACTED)
                    emitted = tok_end
                    floor = max(tok_end, auth_start + 1)
                    continue

        scan = auth_start
        # Skip contiguous '[' runs without quadratic rescanning.
        if text[scan] == "[":
            while scan < n and text[scan] == "[":
                scan += 1
        scan_m = _UI_SPAN_RE.match(text, scan)
        if scan_m is not None:
            scan = scan_m.end()

        # Check leading whitespace or %20 after scheme separator (e.g. scheme:// secret@host).
        if has_at:
            first_auth_ch = text[auth_start]
            if first_auth_ch == " " or first_auth_ch == "\t" or (first_auth_ch == "%" and low.startswith("%20", auth_start)):
                ws_end = _skip_ws_and_pct20(text, low, auth_start)
                if ws_end > auth_start:
                    tok_m = _UI_SPAN_RE.match(text, ws_end)
                    tok_end = tok_m.end() if tok_m is not None else ws_end
                    if tok_end > ws_end:
                        after_tok = _skip_ws_and_pct20(text, low, tok_end) if tok_end < n and text[tok_end] in (" ", "\t", "%") else tok_end
                        at_in_tok, at_in_len = _find_last_sep_in(low, _AT_SEPS, ws_end, tok_end)
                        at_after, at_after_len = (
                            _find_first_sep_in(low, _AT_SEPS, after_tok, min(n, after_tok + 6))
                            if after_tok < n and text[after_tok] in ("@", "%")
                            else (-1, 0)
                        )
                        if at_in_tok != -1 or at_after == after_tok:
                            end_at = at_in_tok if at_in_tok != -1 else after_tok
                            end_at_len = at_in_len if at_in_tok != -1 else at_after_len
                            out.append(text[emitted:auth_start])
                            out.append(_REDACTED)
                            emitted = end_at
                            floor = max(end_at + end_at_len, auth_start)
                            continue
                    # Handle // [REDACTED]/secret (without @).
                    if has_red and text.startswith(_REDACTED, ws_end):
                        after_red = ws_end + len(_REDACTED)
                        if after_red < n and text[after_red] in ("/", "%"):
                            sl_p, sl_len = _find_first_sep_in(low, _SLASH_SEPS, after_red, min(n, after_red + 6))
                            if sl_p == after_red:
                                s_tok_start = _skip_ws_and_pct20(text, low, sl_p + sl_len)
                                s_tok_m = _SMUG_TOK_RE.match(text, s_tok_start)
                                s_tok_end = s_tok_m.end() if s_tok_m is not None else s_tok_start
                                if s_tok_end > s_tok_start and _is_smuggled_token(text[s_tok_start:s_tok_end]):
                                    out.append(text[emitted:auth_start])
                                    out.append(_REDACTED)
                                    emitted = s_tok_end
                                    floor = max(s_tok_end, auth_start)
                                    continue

            # Peek across spaces / %20 / single "/" when userinfo uses malformed separators.
            if scan < n and (text[scan] == " " or text[scan] == "\t" or (text[scan] == "%" and low.startswith("%20", scan))):
                peek = _skip_ws_and_pct20(text, low, scan)
                if peek > scan:
                    first_tok = text[auth_start:scan]
                    has_colon_first = ":" in first_tok or (has_colon and ("%3a" in low[auth_start:scan] or "%253a" in low[auth_start:scan]))
                    is_red_first = has_red and first_tok.startswith(_REDACTED)
                    is_pct_slash_end = "%" in first_tok and (low.endswith("%2f", auth_start, scan) or low.endswith("%252f", auth_start, scan))
                    if peek < n and text[peek] in ("@", "%"):
                        at_p, at_plen = _find_first_sep_in(low, _AT_SEPS, peek, min(n, peek + 6))
                        if at_p == peek:
                            scan_m = _UI_SPAN_RE.match(text, peek + at_plen)
                            scan = scan_m.end() if scan_m is not None else peek + at_plen
                    elif has_colon_first or is_red_first or is_pct_slash_end or "." not in first_tok:
                        next_m = _UI_SPAN_RE.match(text, peek)
                        next_end = next_m.end() if next_m is not None else peek
                        if next_end > peek:
                            at_in_next, _ = _find_first_sep_in(low, _AT_SEPS, peek, next_end)
                            after_next = _skip_ws_and_pct20(text, low, next_end) if next_end < n and text[next_end] in (" ", "\t", "%") else next_end
                            at_after_next, at_after_len = (
                                _find_first_sep_in(low, _AT_SEPS, after_next, min(n, after_next + 6))
                                if after_next < n and text[after_next] in ("@", "%")
                                else (-1, 0)
                            )
                            if at_in_next != -1:
                                scan = next_end
                            elif at_after_next == after_next:
                                scan_m = _UI_SPAN_RE.match(text, after_next + at_after_len)
                                scan = scan_m.end() if scan_m is not None else after_next + at_after_len
            if scan + 1 < n and text[scan] == "/" and text[scan + 1] in ("@", "%"):
                at_p, at_plen = _find_first_sep_in(low, _AT_SEPS, scan + 1, min(n, scan + 7))
                if at_p == scan + 1 and has_colon:
                    colon_p, colon_l = _find_first_sep_in(low, _COLON_SEPS, auth_start, scan)
                    if colon_p != -1 and not _is_valid_port(text[colon_p + colon_l : scan]):
                        scan_m = _UI_SPAN_RE.match(text, at_p + at_plen)
                        scan = scan_m.end() if scan_m is not None else at_p + at_plen

            # Check scheme://@<secret> or scheme://@ / <secret>.
            if first_auth_ch in ("@", "%"):
                at_lead, at_lead_len = _find_first_sep_in(low, _AT_SEPS, auth_start, min(n, auth_start + 6))
                if at_lead == auth_start:
                    after_at = at_lead + at_lead_len
                    if after_at < n and text[after_at] in (" ", "\t", "%"):
                        after_at = _skip_ws_and_pct20(text, low, after_at)
                    sl_p, sl_len = (
                        _find_first_sep_in(low, _SLASH_SEPS, after_at, min(n, after_at + 6))
                        if after_at < n and text[after_at] in ("/", "%")
                        else (-1, 0)
                    )
                    if sl_p == after_at:
                        t_start = _skip_ws_and_pct20(text, low, sl_p + sl_len)
                        t_m = _SMUG_TOK_RE.match(text, t_start)
                        t_end = t_m.end() if t_m is not None else t_start
                        if t_end > t_start:
                            out.append(text[emitted:t_start])
                            out.append(_REDACTED)
                            emitted = t_end
                            floor = max(t_end, auth_start + 1)
                            continue
                    else:
                        t_m = _SMUG_TOK_RE.match(text, after_at)
                        t_end = t_m.end() if t_m is not None else after_at
                        if t_end > after_at and not _is_real_host_after_at(text, after_at, t_end):
                            out.append(text[emitted:after_at])
                            out.append(_REDACTED)
                            emitted = t_end
                            floor = max(t_end, auth_start + 1)
                            continue

            if has_enc_at:
                min_at, _ = _find_earliest(low, _AT_SEPS, at_cache, auth_start)
            else:
                min_at = at_cache[0]
                if min_at != -1 and min_at < auth_start:
                    min_at = low.find("@", auth_start)
                    at_cache[0] = min_at
            if min_at != -1 and min_at < scan:
                if has_enc_at:
                    last_at, last_at_len = _find_last_sep_in(low, _AT_SEPS, auth_start, scan)
                else:
                    last_at = text.rfind("@", auth_start, scan)
                    last_at_len = 1
                rep_end = last_at - 1 if last_at > auth_start and text[last_at - 1] == "/" else last_at
                after_last_at = last_at + last_at_len
                # Also redact bare secret token after '@' when not a real hostname (single coalesced emit).
                tail_start = (
                    _skip_ws_and_pct20(text, low, after_last_at)
                    if after_last_at < n and text[after_last_at] in (" ", "\t", "%")
                    else after_last_at
                )
                if tail_start < n and (text[tail_start] == "/" or (text[tail_start] == "%" and low.startswith(("%2f", "%252f"), tail_start))):
                    seg = text[auth_start:rep_end]
                    if seg and seg.strip() and seg != _REDACTED:
                        out.append(text[emitted:auth_start])
                        out.append(_REDACTED)
                        emitted = rep_end
                    sl_p, sl_len = _find_first_sep_in(low, _SLASH_SEPS, tail_start, min(n, tail_start + 6))
                    s_start = _skip_ws_and_pct20(text, low, sl_p + sl_len)
                    s_m = _SMUG_TOK_RE.match(text, s_start)
                    s_end = s_m.end() if s_m is not None else s_start
                    if s_end > s_start and text[s_start:s_end] != _REDACTED:
                        out.append(text[emitted:s_start])
                        out.append(_REDACTED)
                        emitted = s_end
                        floor = max(s_end, auth_start)
                        continue
                    floor = max(after_last_at, auth_start)
                    continue
                if after_last_at < scan:
                    if "[" not in text[after_last_at:scan] and "]" not in text[after_last_at:scan]:
                        t_end = scan
                    else:
                        t_m = _SMUG_TOK_RE.match(text, after_last_at)
                        t_end = t_m.end() if t_m is not None else after_last_at
                    if t_end > after_last_at and not _is_real_host_after_at(text, after_last_at, t_end):
                        out.append(text[emitted:auth_start])
                        out.append(_REDACTED)
                        emitted = t_end
                        floor = max(t_end, auth_start)
                        continue
                seg = text[auth_start:rep_end]
                if seg and seg.strip() and seg != _REDACTED:
                    out.append(text[emitted:auth_start])
                    out.append(_REDACTED)
                    emitted = rep_end
                floor = max(after_last_at, auth_start)
                continue

        # Handle slash-only / bare scheme://user:secret without "@".
        if has_colon:
            colon_scan = auth_start
            if colon_scan < scan and text[colon_scan] == "[":
                while colon_scan < scan and text[colon_scan] == "[":
                    colon_scan += 1
                close_br = text.find("]", colon_scan, scan)
                colon_scan = close_br + 1 if close_br != -1 else scan
            colon_pos, colon_len = _find_first_sep_in(low, _COLON_SEPS, colon_scan, scan)
            if colon_pos != -1:
                pw_start = colon_pos + colon_len
                pw_part = text[pw_start:scan]
                if pw_part and pw_part != _REDACTED and not _is_valid_port(pw_part):
                    out.append(text[emitted:auth_start])
                    out.append(_REDACTED)
                    emitted = scan
                elif not pw_part and scan < n and text[scan] == "/":
                    # Handle scheme://user:/<secret>
                    s_start = scan + 1
                    s_m = _SMUG_TOK_RE.match(text, s_start)
                    s_end = s_m.end() if s_m is not None else s_start
                    if s_end > s_start and text[s_start:s_end] != _REDACTED:
                        out.append(text[emitted:auth_start])
                        out.append(_REDACTED)
                        emitted = s_end
                        floor = max(s_end, auth_start)
                        continue
            elif text[auth_start:scan] == "=" or (
                has_red and text.startswith(_REDACTED, auth_start + (1 if text[auth_start] == "=" else 0))
            ):
                pass
        if has_red and text.startswith("=", auth_start) and text.startswith(_REDACTED, auth_start + 1):
            floor = max(auth_start + 1 + len(_REDACTED), auth_start)
            continue
        floor = max(scan, auth_start)

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _is_stop_for_bare_at(ch: str) -> bool:
    return ch in " \t\n\r\"'<>`\\?#,;()"


def _redact_bare_userinfo(text: str, low: str | None = None) -> str:
    if low is None:
        low = text.translate(_ASCII_LOWER)
    if "@" not in low and "%40" not in low and "%2540" not in low:
        return text
    n = len(text)
    mlen = len(_REDACTED)
    at_cache = [low.find(sep, 0) for sep, _ in _AT_SEPS]
    out: list[str] = []
    floor = 0
    emitted = 0

    while floor < n:
        at_pos, at_len = _find_earliest(low, _AT_SEPS, at_cache, floor)
        if at_pos == -1:
            break
        # Extend to last "@" marker within the same contiguous token to collapse chained "@".
        right = at_pos + at_len
        last_at = at_pos
        last_at_len = at_len
        while right < n:
            rm = _BARE_RIGHT_RE.match(text, right)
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
            if ch == "%":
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
            break

        # Detect trailing "@/", "@ /", or "%40%2f" bare smuggling forms.
        after_last_at = last_at + last_at_len
        ws_after_at = _skip_ws_and_pct20(text, low, after_last_at)
        sl_after_at, sl_after_len = _find_first_sep_in(low, _SLASH_SEPS, ws_after_at, min(n, ws_after_at + 6))
        is_at_slash = sl_after_at == ws_after_at

        # Fast-skip single-@ immediately following [REDACTED] when followed by a real host or [REDACTED].
        if (
            not is_at_slash
            and last_at == at_pos
            and at_pos - floor >= mlen
            and text[at_pos - mlen : at_pos] == _REDACTED
            and (
                (after_last_at < n and text[after_last_at] == "[" and text.startswith(_REDACTED, after_last_at))
                or _is_real_host_after_at(text, after_last_at, right)
            )
        ):
            floor = right
            continue

        # Walk left to token boundary without crossing floor (allowing /@ and : / @ forms).
        left = at_pos
        while left > floor and text[left - 1] in (" ", "\t"):
            left -= 1
        sp_before_at = left < at_pos
        if sp_before_at and not is_at_slash:
            # Only cross whitespace before "@" if preceded by ":" or "/" or "[REDACTED]".
            prev_ch = text[left - 1] if left > floor else ""
            if prev_ch not in (":", "/", "]"):
                left = at_pos
                sp_before_at = False
        saw_slash = 0
        while left > floor:
            ch = text[left - 1]
            if ch == "/" and saw_slash < 2 and not (
                left >= 2 and text[left - 2] == "/" and _preceded_by_known_scheme(low, left - 2)
            ):
                saw_slash += 1
                left -= 1
                continue
            if ch == "/" or _is_stop_for_bare_at(ch):
                break
            left -= 1
        if is_at_slash and left == at_pos and sp_before_at:
            l2 = at_pos
            while l2 > floor and text[l2 - 1] in (" ", "\t"):
                l2 -= 1
            while l2 > floor and not _is_stop_for_bare_at(text[l2 - 1]) and text[l2 - 1] != "/":
                l2 -= 1
            left = l2
        # Walk left across space before ":" in forms like "alice :/@db".
        if left > floor and text[left] == ":":
            l_sp = left
            while l_sp > floor and text[l_sp - 1] in (" ", "\t"):
                l_sp -= 1
            if l_sp < left and l_sp > floor and not _is_stop_for_bare_at(text[l_sp - 1]):
                l_tok = l_sp
                while l_tok > floor and not _is_stop_for_bare_at(text[l_tok - 1]) and text[l_tok - 1] != "/":
                    l_tok -= 1
                left = l_tok
        while left < at_pos and text[left] == "[":
            if text.startswith(_REDACTED, left):
                break
            left += 1

        # Avoid swallowing leading slash on "/<secret>@/" except for ": /" or ":/@".
        stripped_leading_slash = False
        lead_slash_pos = -1
        if left < at_pos and text[left] == "/" and left + 1 < at_pos:
            colon_in_seg, _ = _find_first_sep_in(low, _COLON_SEPS, left, at_pos)
            if colon_in_seg == -1:
                lead_slash_pos = left
                if lead_slash_pos > floor and text[lead_slash_pos - 1] == "/":
                    lead_slash_pos -= 1
                while left < at_pos and text[left] == "/":
                    left += 1
                stripped_leading_slash = left < at_pos

        rep_end = last_at - 1 if last_at > left and text[last_at - 1] == "/" and not is_at_slash else last_at
        if last_at > at_pos:
            seg = text[left:rep_end]
            if seg and seg != _REDACTED:
                out.append(text[emitted:left])
                out.append(_REDACTED)
                emitted = rep_end
            floor = after_last_at
            continue

        if is_at_slash:
            seg = text[left:at_pos]
            if seg and seg.strip() and seg.strip() != _REDACTED:
                out.append(text[emitted:left])
                out.append(_REDACTED)
                emitted = at_pos
            t_start = _skip_ws_and_pct20(text, low, sl_after_at + sl_after_len)
            t_m = _SMUG_TOK_RE.match(text, t_start)
            t_end = t_m.end() if t_m is not None else t_start
            if t_end > t_start and _is_smuggled_token(text[t_start:t_end]):
                out.append(text[emitted:t_start])
                out.append(_REDACTED)
                emitted = t_end
                floor = max(t_end, after_last_at)
                continue
            floor = max(after_last_at, at_pos + 1)
            continue

        # Handle "[REDACTED]@<bare_tok>" (tight or %40) when not a real hostname.
        if at_pos - floor >= mlen and text[at_pos - mlen : at_pos] == _REDACTED:
            t_m = _SMUG_TOK_RE.match(text, after_last_at)
            t_end = t_m.end() if t_m is not None else after_last_at
            if t_end > after_last_at and not _is_real_host_after_at(text, after_last_at, t_end):
                out.append(text[emitted:after_last_at])
                out.append(_REDACTED)
                emitted = t_end
                floor = max(t_end, at_pos + 1)
                continue

        # Handle "user:/ <sec>@host" / "user: /<sec>@host" / ":/<sec>@host" / "user:sec@host".
        colon_pos, colon_len = _find_first_sep_in(low, _COLON_SEPS, left, rep_end)
        l_check = lead_slash_pos if stripped_leading_slash else left
        if colon_pos == -1 and (sp_before_at or (l_check > floor and text[l_check - 1] in (" ", "\t"))):
            l_back = l_check if not sp_before_at else at_pos
            while l_back > floor and text[l_back - 1] in (" ", "\t"):
                l_back -= 1
            sl_back = 0
            while l_back > floor and text[l_back - 1] == "/" and sl_back < 2:
                sl_back += 1
                l_back -= 1
            if sp_before_at or sl_back > 0 or (l_back > floor and text[l_back - 1] == ":"):
                while l_back > floor and text[l_back - 1] in (" ", "\t"):
                    l_back -= 1
                if l_back > floor and (text[l_back - 1] == ":" or text[l_back - 1] == "/"):
                    while l_back > floor and not _is_stop_for_bare_at(text[l_back - 1]) and text[l_back - 1] != "/":
                        l_back -= 1
                    c2, c2_len = _find_first_sep_in(low, _COLON_SEPS, l_back, rep_end)
                    if c2 != -1 and low[l_back:c2].strip() not in _AUTH_LABELS:
                        left, colon_pos, colon_len = l_back, c2, c2_len
        if colon_pos != -1:
            label = low[left:colon_pos].strip()
            if label in _SCHEME_LABELS:
                second_colon, _ = _find_first_sep_in(low, _COLON_SEPS, colon_pos + colon_len, rep_end)
                if second_colon != -1:
                    left = colon_pos + colon_len
                    colon_pos = second_colon
                    label = low[left:colon_pos].strip()
            is_host_port = (
                at_pos > 0
                and text[at_pos - 1] == "/"
                and ("." in label or label == "localhost")
                and _is_valid_port(text[colon_pos + colon_len : rep_end].rstrip("/"))
            )
            if label not in _AUTH_LABELS and not is_host_port:
                seg = text[left:rep_end]
                if seg and seg != _REDACTED:
                    out.append(text[emitted:left])
                    out.append(_REDACTED)
                    emitted = rep_end
        elif (
            stripped_leading_slash
            and left < rep_end
            and text.find("/", left, at_pos) == -1
            and (lead_slash_pos == 0 or (lead_slash_pos >= 1 and _is_stop_for_bare_at(text[lead_slash_pos - 1])))
        ):
            seg = text[left:rep_end]
            if seg and seg != _REDACTED:
                out.append(text[emitted:left])
                out.append(_REDACTED)
                emitted = rep_end
        elif not stripped_leading_slash:
            eq_pos = text.rfind("=", left, rep_end)
            if eq_pos != -1 and eq_pos + 1 < rep_end and text[eq_pos + 1] == "/":
                s_start = eq_pos + 2
                if s_start < rep_end and text.find("/", s_start, at_pos) == -1:
                    seg = text[s_start:rep_end]
                    if seg and seg != _REDACTED:
                        out.append(text[emitted:s_start])
                        out.append(_REDACTED)
                        emitted = rep_end
        floor = max(after_last_at, at_pos + 1)

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _scan_quoted_end(text: str, start: int, quote: str, escapes: int = 0) -> int:
    """Return index of closing quote (just before quote char) matching ESCAPES backslashes, or -1."""
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            return -1
        if ch == quote:
            bs = 0
            k = i - 1
            while k >= start and text[k] == "\\":
                bs += 1
                k -= 1
            if bs == escapes or (escapes == 0 and bs % 2 == 0):
                return i
        i += 1
    return -1


def _scan_header_value_end(text: str, start: int, stop_on_quote: bool = False) -> int:
    end = text.find("\n", start)
    if end == -1:
        end = len(text)
    if stop_on_quote:
        dq = text.find('"', start, end)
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


def _redact_headers_and_digest(text: str, low: str | None = None) -> str:
    if low is None:
        low = text.translate(_ASCII_LOWER)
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
            is_dig = False
            if seg and seg != _REDACTED:
                seg_low = low[d_start:val_end]
                if "=" in seg and any(p in seg_low for p in _DIGEST_PARAM_HINTS) and _DIGEST_PARAM_RE.search(seg):
                    is_dig = True
                else:
                    s_un = seg
                    while s_un.startswith("[["):
                        s_un = s_un[1:]
                    if s_un.startswith(_REDACTED):
                        tail_after = s_un[mlen:].lstrip("] ,")
                        if tail_after and _is_smuggled_token(tail_after):
                            is_dig = True
            if is_dig:
                rep_start = dm.start()
                rep_end = val_end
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
        if first_ch == '"' or first_ch == "'":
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
        is_auth_hdr = (
            len(hdr_name) >= 13
            and hdr_name[-1] in ("n", "N")
            and hdr_name.translate(_ASCII_LOWER).endswith(_join("authori", "zation"))
        )
        if is_auth_hdr:
            sm = _AUTH_SCHEME_RE.match(text, val_start)
            if sm:
                val_start = sm.end()
                if val_start >= n or text[val_start] == "\n":
                    pos = val_start
                    continue
                if text[val_start] == '"' or text[val_start] == "'":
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
        quote_open = hm.start() > 0 and text[hm.start() - 1] in ('"', "'")
        if has_delim:
            if quote_open:
                val_end = _scan_header_value_end(text, val_start, stop_on_quote=True)
            else:
                val_end = text.find("\n", val_start)
                if val_end == -1:
                    val_end = n
                if val_end > val_start and text[val_end - 1] in (" ", "\t"):
                    while val_end > val_start and text[val_end - 1] in (" ", "\t"):
                        val_end -= 1
            if is_auth_hdr and val_start > hm.end():
                val_end = _trim_digest_tail(text, val_start, val_end)
        elif text.startswith(_REDACTED, val_start):
            val_end = val_start + mlen
        else:
            val_end = val_start
            while val_end < n and text[val_end] not in " \t\n\"',;)]}>":
                val_end += 1
        seg = text[val_start:val_end]
        if not seg or seg == _REDACTED:
            pos = max(val_end, hm.end())
            continue
        if not has_delim and seg.translate(_ASCII_LOWER) in _STOPWORDS:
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


def _scan_cli_unquoted_end(text: str, start: int) -> int:
    m = _CLI_UNQUOTED_END_RE.match(text, start)
    end = m.end() if m is not None else start
    n = len(text)
    if end >= n or text[end] not in "[]":
        return end
    bracket_depth = 0
    while end < n:
        ch = text[end]
        if ch in " \t\n\"';|&)":
            break
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            if bracket_depth == 0:
                break
            bracket_depth -= 1
        end += 1
    return end


def _sub_cli_simple_u(m: re.Match[str]) -> str:
    val = m.group(2)
    trimmed = val.rstrip(",.")
    if not trimmed:
        return m.group(0)
    return m.group(1) + _REDACTED + val[len(trimmed):]


def _redact_cli_flags(text: str, low: str | None = None) -> str:
    if low is None:
        low = text.translate(_ASCII_LOWER)
    if "-u" not in low and "--" not in text:
        return text
    if "--" not in text and ":" not in text and "curl" not in low and "wget" not in low and "httpie" not in low:
        return text
    if (
        "--" not in text
        and "curl" not in low
        and "wget" not in low
        and "httpie" not in low
        and '"' not in text
        and "'" not in text
        and ": " not in text
        and " :" not in text
        and ":\t" not in text
        and "\t:" not in text
    ):
        updated = _CLI_SIMPLE_U_RE.sub(_sub_cli_simple_u, text)
        if updated is not text and ":" not in updated:
            return updated
        text = updated
    n = len(text)
    mlen = len(_REDACTED)
    out: list[str] = []
    pos = 0
    emitted = 0
    flag_re = _CLI_FLAG_RE if "--" in text else _CLI_SHORT_FLAG_RE

    for m in flag_re.finditer(text):
        m_start = m.start()
        if m_start < pos:
            continue
        flag = m.group(1)
        is_short = flag in ("-u", "-U")
        cur = m.end()
        if cur >= n:
            break
        if text[cur] == "=":
            if is_short:
                pos = cur
                continue
            cur += 1
        elif text[cur] == " " or text[cur] == "\t":
            while cur < n and (text[cur] == " " or text[cur] == "\t"):
                cur += 1
        elif not is_short:
            pos = cur
            continue

        if cur >= n or text[cur] == "\n":
            pos = cur
            continue

        quoted = False
        first_ch = text[cur]
        if first_ch == '"' or first_ch == "'":
            q_end = _scan_quoted_end(text, cur + 1, first_ch)
            if q_end == -1:
                pos = cur + 1
                continue
            val_start = cur + 1
            val_end = q_end
            next_pos = q_end + 1
            quoted = True
        else:
            val_start = cur
            if first_ch == "[" and text.startswith(_REDACTED, cur):
                val_end = cur + mlen
            else:
                val_end = _scan_cli_unquoted_end(text, cur)
            # Extend spaced short-flag creds like "-u alice : secret" / "-u alice: secret" / "-u : secret".
            if is_short:
                if val_end > val_start and text[val_end - 1] == ":":
                    p2 = val_end
                    while p2 < n and (text[p2] == " " or text[p2] == "\t"):
                        p2 += 1
                    if p2 < n and text[p2] != "\n":
                        end2 = _scan_cli_unquoted_end(text, p2)
                        if end2 > p2:
                            val_end = end2
                elif val_end < n and (text[val_end] == " " or text[val_end] == "\t"):
                    if val_end + 1 < n and text[val_end] == " " and text[val_end + 1] not in " \t:":
                        pass
                    else:
                        p2 = val_end
                        while p2 < n and (text[p2] == " " or text[p2] == "\t"):
                            p2 += 1
                        if p2 < n and text[p2] == ":":
                            line_start = text.rfind("\n", 0, m_start) + 1
                            if _CURL_HINT_RE.search(text[max(line_start, m_start - 120) : m_start]) is not None:
                                p3 = p2 + 1
                                while p3 < n and (text[p3] == " " or text[p3] == "\t"):
                                    p3 += 1
                                if p3 < n and text[p3] != "\n":
                                    end3 = _scan_cli_unquoted_end(text, p3)
                                    if end3 > p3:
                                        val_end = end3
                                else:
                                    val_end = p2 + 1
            next_pos = val_end
            while val_end > val_start and text[val_end - 1] in ",.":
                val_end -= 1

        seg = text[val_start:val_end]
        if not seg or seg == _REDACTED:
            pos = next_pos
            continue
        if is_short and ":" not in seg:
            line_start = text.rfind("\n", 0, m_start) + 1
            prefix = text[max(line_start, m_start - 120) : m_start]
            if not _CURL_HINT_RE.search(prefix):
                pos = next_pos
                continue
        if not is_short and not quoted and seg.translate(_ASCII_LOWER) in _STOPWORDS:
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
    low = name.translate(_ASCII_LOWER)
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
        low = text.translate(_ASCII_LOWER)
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

        # Fast path: plain unquoted KEY=unquoted_value.
        if (
            k_end + 1 < n
            and text[k_end] == "="
            and (k_start <= floor or text[k_start - 1] not in ('"', "'"))
            and text[k_end + 1] not in (" ", "\t", "\n", '"', "'", "\\")
        ):
            val_start = k_end + 1
            if text[val_start] == "[" and text.startswith(_REDACTED, val_start):
                end_red = val_start + mlen
                if end_red >= n or text[end_red] in " \t\n\"',;&}#)]":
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

        # Fast path: already-redacted plain KEY: [REDACTED].
        if (
            k_end + 1 < n
            and text[k_end] == ":"
            and text[k_end + 1] == " "
            and text.startswith(_REDACTED, k_end + 2)
            and (k_start <= floor or text[k_start - 1] not in ('"', "'"))
        ):
            end_red = k_end + 2 + mlen
            if end_red >= n or text[end_red] in " \t\n\"',;&}#)]":
                pos = end_red
                floor = end_red
                continue

        open_q = ""
        open_bs = 0
        key_q_pos = -1
        if k_start > floor and text[k_start - 1] in ('"', "'"):
            open_q = text[k_start - 1]
            key_q_pos = k_start - 1
            bs_i = key_q_pos - 1
            while bs_i >= floor and text[bs_i] == "\\":
                open_bs += 1
                bs_i -= 1
            floor = max(floor, key_q_pos)

        cur = k_end
        key_closed_q = False
        if open_q:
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

        # Handle export "KEY=VAL" where the opening quote wraps both key and value.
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

        # YAML block scalars redact indented continuation lines.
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

        if delim == ":" and not open_q and (text[cur : cur + 2] == "//" or text[cur] == ":"):
            pos = k_end
            floor = max(floor, k_end)
            continue
        if text[cur] == "\n":
            pos = cur + 1
            floor = max(floor, pos)
            continue

        if delim == ":" and key[-1] in ("n", "N") and key.translate(_ASCII_LOWER).endswith(_join("authori", "zation")):
            sm = _AUTH_SCHEME_RE.match(text, cur)
            if sm:
                cur = sm.end()
                if cur >= n or text[cur] == "\n":
                    pos = cur
                    floor = max(floor, pos)
                    continue

        val_bs = 0
        v_scan = cur
        if text[v_scan] in ("\\", '"', "'"):
            while v_scan < n and text[v_scan] == "\\":
                val_bs += 1
                v_scan += 1
            if v_scan < n and text[v_scan] in ('"', "'"):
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

        if text.startswith(_REDACTED, cur):
            end_red = cur + mlen
            if end_red >= n or text[end_red] in " \t\n\"',;&}#)]":
                pos = end_red
                floor = max(floor, pos)
                continue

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


def _redact_redacted_smuggling(text: str, low: str | None = None) -> str:
    if low is None:
        low = text.translate(_ASCII_LOWER)
    has_red = _RED_LOWER in low
    has_esc_red = _ESC_RED_LOWER in low
    if not has_red and not has_esc_red:
        return text
    has_any_at = "@" in low or "%40" in low or "%2540" in low
    if (
        not has_esc_red
        and not has_any_at
        and "/" not in text
        and "=" not in text
        and "%" not in text
        and (_REDACTED + _REDACTED) not in text
        and (_REDACTED + " " + _REDACTED) not in text
        and (_REDACTED + " (") not in text
        and (_REDACTED + "(") not in text
        and (_REDACTED + "\t") not in text
        and (_REDACTED + "  ") not in text
    ):
        return text
    n = len(text)
    mlen = len(_REDACTED)
    out: list[str] = []
    pos = 0
    emitted = 0

    while pos < n:
        if has_esc_red:
            m = _RED_PREFIX_RE.search(text, pos)
            if m is None:
                break
            r_start = m.start()
            cur = m.end()
        else:
            r_start = text.find(_REDACTED, pos)
            if r_start == -1:
                break
            cur = r_start + mlen
        m_end = cur
        if cur >= n:
            break
        first_after = text[cur]
        if first_after not in _SMUG_START_CHARS:
            pos = m_end
            continue
        # Fast-skip plain single space when next char cannot continue smuggling and no trailing @/=/%.
        if first_after == " ":
            if cur + 1 >= n:
                break
            nxt_ch = text[cur + 1]
            if nxt_ch not in _SMUG_START_CHARS and nxt_ch != "(":
                prev_is_eq_or_sl = (r_start > 0 and text[r_start - 1] == "=") or (r_start >= 2 and text[r_start - 2 : r_start] == "//")
                if not prev_is_eq_or_sl and not has_any_at:
                    pos = m_end + 1
                    continue
        # Anchor at prefix_redacted_start and consume smuggled markers/separators/tokens forward.
        end_match = cur
        consumed = False
        while cur < n:
            ch = text[cur]
            if ch not in _SMUG_START_CHARS:
                break
            if ch == "[" and text.startswith(_REDACTED, cur):
                cur += mlen
                end_match = cur
                consumed = True
                continue
            if has_esc_red and ch == "%" and low.startswith(_ESC_RED_LOWER, cur):
                cur += len(_ESC_RED_LOWER)
                end_match = cur
                consumed = True
                continue
            if ch == " " and cur + 1 < n and text[cur + 1] not in _SMUG_START_CHARS:
                after_sep = cur + 1
                if text[after_sep] == "(":
                    close_p = text.find(")", after_sep + 1, min(n, after_sep + 256))
                    if close_p != -1 and _is_smuggled_token(text[after_sep + 1 : close_p]):
                        end_match = close_p
                        consumed = True
                        cur = close_p
                        continue
                prev_is_eq_or_sl = (r_start > 0 and text[r_start - 1] == "=") or (r_start >= 2 and text[r_start - 2 : r_start] == "//")
                if prev_is_eq_or_sl or has_any_at:
                    if low.startswith(("https://", "http://"), after_sep):
                        break
                    tok_m = _SMUG_TOK_RE.match(text, after_sep)
                    if tok_m is not None:
                        t_end = tok_m.end()
                        tok = text[after_sep:t_end]
                        if (
                            tok
                            and "=" not in tok
                            and (t_end >= n or text[t_end] != "=")
                            and not (t_end < n and text[t_end] == "/" and tok.endswith(":"))
                            and _is_smuggled_token(tok)
                        ):
                            if prev_is_eq_or_sl:
                                cur = t_end
                                end_match = t_end
                                consumed = True
                                continue
                            ws_t = t_end
                            while ws_t < n and (text[ws_t] == " " or text[ws_t] == "\t"):
                                ws_t += 1
                            if ws_t < n and (text[ws_t] == "@" or (text[ws_t] == "%" and low.startswith(("%40", "%2540"), ws_t))):
                                cur = t_end
                                end_match = t_end
                                consumed = True
                                continue
                break
            sep_m = _SMUG_SEP_RE.match(text, cur)
            if sep_m is None:
                break
            after_sep = sep_m.end()
            sep_str = text[cur:after_sep]
            sep_low = low[cur:after_sep]
            has_at_sep = has_any_at and ("@" in sep_str or "%40" in sep_low or "%2540" in sep_low)
            has_slash_sep = "/" in sep_str or "%2f" in sep_low or "%252f" in sep_low
            has_pct20 = "%20" in sep_low
            if not (has_at_sep or has_slash_sep or has_pct20):
                # Plain space: continue for another marker, "(secret)", post-'='/'//' token, or "<tok> @".
                if after_sep < n and text[after_sep] == "[" and text.startswith(_REDACTED, after_sep):
                    cur = after_sep
                    continue
                if has_esc_red and after_sep < n and text[after_sep] == "%" and low.startswith(_ESC_RED_LOWER, after_sep):
                    cur = after_sep
                    continue
                if after_sep < n and text[after_sep] == "(":
                    close_p = text.find(")", after_sep + 1, min(n, after_sep + 256))
                    if close_p != -1 and _is_smuggled_token(text[after_sep + 1 : close_p]):
                        end_match = close_p
                        consumed = True
                        cur = close_p
                        continue
                prev_is_eq_or_sl = (r_start > 0 and text[r_start - 1] == "=") or (r_start >= 2 and text[r_start - 2 : r_start] == "//")
                if prev_is_eq_or_sl or has_any_at:
                    tok_m = _SMUG_TOK_RE.match(text, after_sep)
                    if tok_m is not None:
                        t_end = tok_m.end()
                        tok = text[after_sep:t_end]
                        if "=" not in tok and _is_smuggled_token(tok):
                            if prev_is_eq_or_sl:
                                cur = t_end
                                end_match = t_end
                                consumed = True
                                continue
                            # Handle "[REDACTED] <tok> @" / "[REDACTED] <tok>@/" trailing bare at.
                            ws_t = t_end
                            while ws_t < n and (text[ws_t] == " " or text[ws_t] == "\t"):
                                ws_t += 1
                            if ws_t < n and (text[ws_t] == "@" or (text[ws_t] == "%" and low.startswith(("%40", "%2540"), ws_t))):
                                cur = t_end
                                end_match = t_end
                                consumed = True
                                continue
                break
            if after_sep < n and text[after_sep] == "[" and text.startswith(_REDACTED, after_sep):
                cur = after_sep
                continue
            if has_esc_red and after_sep < n and text[after_sep] == "%" and low.startswith(_ESC_RED_LOWER, after_sep):
                cur = after_sep
                continue
            tok_m = _SMUG_TOK_RE.match(text, after_sep)
            if tok_m is None:
                if has_at_sep and has_slash_sep:
                    end_match = after_sep
                    consumed = True
                break
            tok_end = tok_m.end()
            tok = text[after_sep:tok_end]
            if has_at_sep and not has_slash_sep and _is_real_host_after_at(text, after_sep, tok_end):
                break
            if has_at_sep or (has_slash_sep and ("%2f" in sep_low or "%252f" in sep_low or " " in sep_str or "//" in sep_str)):
                if _is_smuggled_token(tok) or has_at_sep:
                    cur = tok_end
                    end_match = tok_end
                    consumed = True
                    continue
                break
            if _is_smuggled_token(tok):
                cur = tok_end
                end_match = tok_end
                consumed = True
                continue
            break

        if consumed and end_match > r_start and text[r_start:end_match] != _REDACTED:
            out.append(text[emitted:r_start])
            out.append(_REDACTED)
            emitted = end_match
            pos = end_match
        else:
            pos = max(end_match, m_end)

    if emitted == 0:
        return text
    out.append(text[emitted:])
    return "".join(out)


def _redact_standalone_tokens(text: str, low: str | None = None) -> str:
    if any(h in text for h in _DER_HINTS):
        updated = _DER_RE.sub(_REDACTED, text)
        if updated is not text:
            text = updated
            low = None
    if low is None:
        low = text.translate(_ASCII_LOWER)
    for hints, pattern in _TOKEN_FAMILIES:
        if any(h in low for h in hints):
            updated = pattern.sub(_REDACTED, text)
            if updated is not text:
                text = updated
                low = text.translate(_ASCII_LOWER)
    return text


def _redact_prose_auth(text: str, low: str | None = None) -> str:
    if low is None:
        low = text.translate(_ASCII_LOWER)
    if not any(h in low for h in _PROSE_HINTS):
        return text
    n = len(text)
    out: list[str] = []
    pos = 0
    emitted = 0
    next_bm = _PROSE_BEARER_RE.search(text, 0) if _join("bea", "rer") in low else None
    next_tm = _PROSE_TOK_RE.search(text, 0)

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

        if text[cur] in ('"', "'"):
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

        if text[cur] == "[" and text.startswith(_REDACTED, cur):
            end_red = cur + len(_REDACTED)
            if end_red >= n or text[end_red] in " \t\n\"',;)]}>":
                pos = end_red
                continue

        val_end = cur
        while val_end < n and text[val_end] not in " \t\n\"',;)]}>":
            val_end += 1
        seg = text[cur:val_end]
        if not seg or seg == _REDACTED:
            pos = max(val_end, cur)
            continue
        low_seg = seg.translate(_ASCII_LOWER)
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
    if _REDACTED not in text:
        return text
    if ("[" + _REDACTED) not in text and (_REDACTED + _REDACTED) not in text:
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
    low = text.translate(_ASCII_LOWER)
    for fn in (
        _redact_pem_and_ppk,
        _redact_url_authorities,
        _redact_bare_userinfo,
        _redact_headers_and_digest,
        _redact_cli_flags,
        _redact_kv_and_exports,
        _redact_redacted_smuggling,
        _redact_standalone_tokens,
        _redact_prose_auth,
    ):
        updated = fn(text, low)
        if updated is not text:
            text = updated
            low = text.translate(_ASCII_LOWER)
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
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in ("[", "{"):
            depth += 1
            if depth > max_depth:
                raise ValueError("JSON nesting depth exceeded")
        elif ch in ("]", "}") and depth > 0:
            depth -= 1


def _parse_json_object(raw: object, *, max_bytes: int = MAX_JSON_BYTES) -> dict[str, object] | None:
    """Strictly decode a JSON object with byte, nesting-depth, int-digit, float, and duplicate-key guards."""
    limit = _require_int(max_bytes, "max_bytes", minimum=1)
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > limit:
            raise ValueError("JSON payload exceeds byte limit")
        text = raw.decode("utf-8")
    elif isinstance(raw, str):
        if len(raw) > limit:
            raise ValueError("JSON payload exceeds byte limit")
        text = raw
        if len(text.encode("utf-8", errors="surrogatepass")) > limit:
            raise ValueError("JSON payload exceeds byte limit")
    else:
        return None
    _check_json_depth(text)
    try:
        obj = json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_strict_object_pairs,
        )
    except RecursionError:
        raise ValueError("JSON nesting depth exceeded") from None
    return obj if isinstance(obj, dict) else None


def _resolve_default_db() -> Path | None:
    raw_home = os.environ.get("HOME")
    try:
        if raw_home is not None:
            home = validate_home(raw_home)
        else:
            home = validate_home(str(Path.home()))
    except (OSError, ValueError, TypeError, RuntimeError):
        return None
    return Path(home) / ".local" / "share" / "opencode" / "opencode.db"


DB: Path | None = _resolve_default_db()


def _stat_regular_file(path: str, *, max_bytes: int, missing_ok: bool = False) -> os.stat_result | None:
    flags = os.O_RDONLY | _OPEN_NOFOLLOW | _OPEN_NONBLOCK | _OPEN_CLOEXEC
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if info.st_size > max_bytes:
            raise ValueError("database file exceeds byte limit")
        return info
    finally:
        os.close(fd)


def _sqlite_ro_uri(path: str) -> str:
    return Path(path).as_uri() + "?mode=ro"


def _ro() -> sqlite3.Connection:
    if DB is None:
        raise ValueError("database path is unavailable")
    clean_path = validate_path(DB)
    abs_path = os.path.abspath(clean_path)
    before = _stat_regular_file(abs_path, max_bytes=MAX_DB_BYTES)
    if before is None:
        raise FileNotFoundError(errno.ENOENT, "database file not found")
    for suffix in SQLITE_SIDECARS:
        _stat_regular_file(abs_path + suffix, max_bytes=MAX_DB_BYTES, missing_ok=True)
    con = sqlite3.connect(_sqlite_ro_uri(abs_path), uri=True, timeout=SQLITE_TIMEOUT_SECONDS)
    try:
        after = _stat_regular_file(abs_path, max_bytes=MAX_DB_BYTES)
        if after is None or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
            raise OSError(errno.ESTALE, "database file changed while opening")
        con.execute("PRAGMA query_only = ON")
        try:
            con.execute("PRAGMA trusted_schema = OFF")
        except sqlite3.Error:
            pass
        return con
    except BaseException:
        con.close()
        raise


def _valid_timestamp_ms(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or abs(value) > MAX_TIMESTAMP_MS:
        return None
    mtime = value / 1000.0
    if not math.isfinite(mtime):
        return None
    return mtime


def _valid_sid(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > SID_MAX:
        return None
    try:
        return validate_text(value, label="session id", max_bytes=SID_MAX * 4)
    except ValueError:
        return None


def _clean_optional_path(value: object) -> str | None:
    if value is None:
        return ""
    if not isinstance(value, str):
        return None
    if "\x00" in value or any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        return None
    return value


def _clean_title(value: object) -> str:
    if not isinstance(value, str):
        return ""
    if "\x00" in value or any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        return ""
    return value


def sessions():
    """Yield retained OpenCode sessions with lazy loaders, safe I/O, and strict bounds."""
    if DB is None:
        return
    try:
        con = _ro()
        try:
            rows = con.execute(
                "SELECT id, title, directory, time_updated FROM session LIMIT ?",
                (MAX_SESSIONS + 1,),
            ).fetchall()
        finally:
            con.close()
    except (OSError, ValueError, TypeError, sqlite3.Error):
        return
    if len(rows) > MAX_SESSIONS:
        return

    for sid_raw, title_raw, cwd_raw, upd in rows:
        sid = _valid_sid(sid_raw)
        mtime = _valid_timestamp_ms(upd)
        cwd = _clean_optional_path(cwd_raw)
        if sid is None or mtime is None or cwd is None:
            continue
        title = _clean_title(title_raw)

        def load(sid=sid, title=title, cwd=cwd):
            con = _ro()
            try:
                roles: dict[object, str] = {}
                msg_count = 0
                for mid, raw_len, data in con.execute(
                    "SELECT id, length(data), "
                    "CASE WHEN length(data) <= ? THEN data ELSE NULL END "
                    "FROM message WHERE session_id=? LIMIT ?",
                    (MAX_JSON_BYTES, sid, MAX_MESSAGES + 1),
                ):
                    msg_count += 1
                    if msg_count > MAX_MESSAGES:
                        raise ValueError("session message count exceeds limit")
                    if isinstance(raw_len, int) and not isinstance(raw_len, bool) and raw_len > MAX_JSON_BYTES:
                        raise ValueError("session message JSON exceeds byte limit")
                    if data is None:
                        continue
                    try:
                        obj = _parse_json_object(data, max_bytes=MAX_JSON_BYTES)
                    except ValueError:
                        continue
                    if obj is None:
                        continue
                    role = obj.get("role")
                    if isinstance(mid, (str, int)) and not isinstance(mid, bool) and isinstance(role, str):
                        if role in ("user", "assistant"):
                            roles[mid] = role

                msgs: list[tuple[str, str]] = []
                part_count = 0
                total_chars = 0
                for mid, raw_len, data in con.execute(
                    "SELECT message_id, length(data), "
                    "CASE WHEN length(data) <= ? THEN data ELSE NULL END "
                    "FROM part WHERE session_id=? ORDER BY time_created, id LIMIT ?",
                    (MAX_JSON_BYTES, sid, MAX_PARTS + 1),
                ):
                    part_count += 1
                    if part_count > MAX_PARTS:
                        raise ValueError("session part count exceeds limit")
                    if isinstance(raw_len, int) and not isinstance(raw_len, bool) and raw_len > MAX_JSON_BYTES:
                        raise ValueError("session part JSON exceeds byte limit")
                    if data is None:
                        continue
                    try:
                        p = _parse_json_object(data, max_bytes=MAX_JSON_BYTES)
                    except ValueError:
                        continue
                    if p is None:
                        continue
                    role = roles.get(mid) if isinstance(mid, (str, int)) and not isinstance(mid, bool) else None
                    if p.get("type") == "text" and not p.get("synthetic") and role in ("user", "assistant"):
                        raw_text = p.get("text")
                        if not isinstance(raw_text, str):
                            continue
                        t = raw_text.strip()
                        if t:
                            if len(t) > MAX_MESSAGE_CHARS:
                                raise ValueError("session message text exceeds character limit")
                            total_chars += len(t)
                            if total_chars > MAX_TOTAL_TEXT_CHARS:
                                raise ValueError("session text total exceeds character limit")
                            msgs.append((role, t))
            finally:
                con.close()

            if not title or title.startswith("New session"):
                title = next((t[:80] for r, t in msgs if r == "user"), title or "")
            return cwd, title, msgs

        yield {"key": f"opencode:{sid}", "sid": sid, "fp": str(upd), "mtime": mtime, "load": load}


def main(argv: list[str] | None = None) -> int:
    """Minimal read-only CLI listing retained OpenCode session IDs with sanitized diagnostics."""
    args = sys.argv[1:] if argv is None else argv
    try:
        if args:
            print("usage: opencode.py", file=sys.stderr)
            return 2
        if DB is not None:
            validate_path(DB)
        for entry in sessions():
            print(sanitize_diagnostic(entry["key"]))
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        print(f"opencode: {sanitize_diagnostic(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
