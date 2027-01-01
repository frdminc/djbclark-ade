"""Pure install-catalog validation, schema projection and metadata mapping.

No files, environment, runtime imports or effects. Legacy Catalog shape remains
an adapter boundary; effective config nests install metadata and names keys.
"""
from __future__ import annotations

import copy
import math
import re
import unicodedata
from pathlib import Path
from typing import Any

COMPONENT_CLASSES = frozenset({"hard", "offered", "optional", "suggested", "never"})
JOB_CLASSES = frozenset({"hard", "offered", "optional"})
JOB_KINDS = frozenset({"ade-sched", "paseo", "service"})
PASEO_MODES = frozenset({"auto", "auto-review"})
CHOICE_CLASSES = frozenset({"offered", "optional", "suggested"})

MAX_PROBE_TIMEOUT_S = 3600  # an hour: a hung probe must not block doctor without bound
_MAX_DEPTH = 32
_MAX_NODES = 100_000
_MAX_DIAG_LEN = 240
_MAX_PROBE_SUMMARY_RE_LEN = 4096

_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_DISALLOWED_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff\u2028\u2029]")
_ASCII_LOWER_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)

# Linear ANSI/OSC/DCS/APC/PM/SOS/CSI/ESC stripper (no nested quantifiers).
_ANSI_C1_TRIGGERS = ("\x90", "\x98", "\x9b", "\x9d", "\x9e", "\x9f")
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[0-~]"
    r"|\x1b[@-Z\\-_]"
)
_PRE_FOLD_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\u2028\u2029]")
_PEM_LABEL_RE = re.compile(r"[a-z0-9 ]{1,64}-----")
_PUTTY_VER_RE = re.compile(r"[0-9]{1,4}:")
_PPK_COUNT_RE = re.compile(r"[ \t]*([0-9]{1,4})[ \t]*(?:\n|\\r\\n|\\n|\\r|$)")
_PPK_SEP_RE = re.compile(r"\n|\\r\\n|\\n|\\r")
_PPK_BLANK_RE = re.compile(r"\n\n|\\r\\n\\r\\n|\\n\\n|\\r\\r")
_PPK_HDR_LINE_RE = re.compile(
    r"(?:encryption|comment|public-lines|private-lines|private-mac|key-derivation|argon2-[a-z]+):",
    re.IGNORECASE,
)
_PPK_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/=_-]{4,}\Z")
_PPK_HEX_RE = re.compile(r"[0-9a-fA-F]{6,}\Z")
_DER_B64_RE = re.compile(r"(?<![A-Za-z0-9_:/-])MII[A-Za-z0-9+/=_-]{50,}")
_DER_HEX_RE = re.compile(r"(?<![A-Za-z0-9_:/-])3082[0-9a-fA-F]{60,}")
_YAML_BLOCK_HEAD_RE = re.compile(r"[|>][+-]?\d{0,2}[ \t]*(?:\n|\Z)")
_SIBLING_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*:(?:[ \t]|$)")
_AUTH_SCHEME_KV_RE = re.compile(
    r"(?:username|realm|nonce|uri|response|opaque|qop|nc|cnonce|algorithm|userhash)=",
    re.IGNORECASE,
)
_HAWK_KV_RE = re.compile(r"(?:id|ts|nonce|mac|ext|app|dlg)=", re.IGNORECASE)
_LBRACK_RUN_RE = re.compile(r"\[+")
_SCHEME_NAME_RE = re.compile(r"[a-z][a-z0-9+.-]{0,31}\Z")
_SMUG_KEY_EQ_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*=[^=]")
_SMUG_PLAIN_WORD_RE = re.compile(r"[A-Za-z][a-z]*\.?\Z")
_SMUG_CHUNK_RE = re.compile(r"[^ \t\n\"',;)\]}>&#\[%]+")
_SMUG_ALPHA_RE = re.compile(r"[A-Za-z]")
_SMUG_SYM_OR_DIGIT_RE = re.compile(r"[0-9_+/%:=]")
_SMUG_UPPER_RE = re.compile(r"[A-Z]")
_SMUG_LOWER_RE = re.compile(r"[a-z]")

# Header and YAML/JSON secret keys; spaces inside names are bounded to prevent ReDoS.
_HEADER_NAMES = (
    r"proxy-authorization|authorization|set-cookie|cookie"
    r"|x-goog-api[ \t_-]{0,4}key|x-goog-signature"
    r"|x-amz-signature|x-amz-security-token|x-amz-credential"
    r"|x-ovh-application|x-ovh-consumer|x-ovh-signature"
    r"|x-api[ \t_-]{0,4}key|x-auth-token|x-access-token|x-session-token"
    r"|x-csrf-token|x-xsrf-token|x-slack-signature|x-hub-signature(?:-256)?"
    r"|x-gitlab-token|x-vault-token|private[ \t_-]{0,4}token|api[ \t_-]{0,8}key"
)
_KV_SECRET_NAMES = (
    r"client[_-]secret|access[_-]key|secret[_-]key|private[_-]key"
    r"|application[_-]?key|consumer[_-]?key|app[_-]?key|app[_-]?secret"
    r"|secret[_-]?access[_-]?key|signing[_-]?secret|encryption[_-]?key|master[_-]?key"
    r"|access[_-]token|refresh[_-]token|id[_-]token|auth[_-]token"
    r"|session[_-]token|bearer[_-]token|bot[_-]token|api[_-]?token|apikey"
    r"|webhook[_-]url|connection[_-]string|password|passwd|pgpassword|pwd|db[_-]?pass"
    r"|secret|token|credentials?|auth[_-]code|x[_-]goog[_-]sig|hmac|totp|otp|signature|dsn"
    r"|[A-Za-z0-9_-]{1,32}[_-](?:secret|password|passwd|pwd|token|api[_-]?key|apikey"
    r"|access[_-]token|refresh[_-]token|auth[_-]token|bot[_-]token|session[_-]token"
    r"|private[_-]key|client[_-]secret|application[_-]?key|consumer[_-]?key"
    r"|app[_-]?key|app[_-]?secret|signing[_-]?secret|encryption[_-]?key|master[_-]?key)"
)
_HEADER_KEY_SET_RE = re.compile(rf"(?:{_HEADER_NAMES})\Z", re.IGNORECASE)
_KV_NAME_ONLY_RE = re.compile(rf"(?:{_HEADER_NAMES}|{_KV_SECRET_NAMES})\Z", re.IGNORECASE)
_KV_FAST_EXACT = frozenset({
    "proxy-authorization", "authorization", "set-cookie", "cookie",
    "x-goog-api-key", "x-goog-api_key", "x-goog-apikey", "x-goog-signature",
    "x-amz-signature", "x-amz-security-token", "x-amz-credential",
    "x-ovh-application", "x-ovh-consumer", "x-ovh-signature",
    "x-api-key", "x-api_key", "x-apikey", "x-auth-token", "x-access-token", "x-session-token",
    "x-csrf-token", "x-xsrf-token", "x-slack-signature", "x-hub-signature", "x-hub-signature-256",
    "x-gitlab-token", "x-vault-token", "private-token", "private_token",
    "api-key", "api_key", "apikey",
    "client_secret", "client-secret", "access_key", "access-key", "secret_key", "secret-key",
    "private_key", "private-key", "application_key", "application-key", "applicationkey",
    "consumer_key", "consumer-key", "consumerkey", "app_key", "app-key", "appkey",
    "app_secret", "app-secret", "appsecret", "secret_access_key", "secret-access-key",
    "secretaccesskey", "signing_secret", "signing-secret", "encryption_key", "encryption-key",
    "master_key", "master-key", "access_token", "access-token", "refresh_token", "refresh-token",
    "id_token", "id-token", "auth_token", "auth-token", "session_token", "session-token",
    "bearer_token", "bearer-token", "bot_token", "bot-token", "api_token", "api-token", "apitoken",
    "webhook_url", "webhook-url", "connection_string", "connection-string",
    "password", "passwd", "pgpassword", "pwd", "db_pass", "db-pass", "dbpass",
    "secret", "token", "credential", "credentials", "auth_code", "auth-code",
    "x_goog_sig", "hmac", "totp", "otp", "signature", "dsn",
})
_KV_FAST_SUFFIXES = (
    "_secret", "-secret", "_password", "-password", "_passwd", "-passwd",
    "_pwd", "-pwd", "_token", "-token", "_api_key", "-api-key", "_api-key", "-api_key",
    "_apikey", "-apikey", "_access_key", "-access-key", "_refresh_token", "-refresh-token",
    "_auth_token", "-auth-token", "_bot_token", "-bot-token", "_session_token", "-session-token",
    "_private_key", "-private-key", "_client_secret", "-client-secret",
    "_application_key", "-application-key", "_applicationkey", "-applicationkey",
    "_consumer_key", "-consumer-key", "_consumerkey", "-consumerkey",
    "_app_key", "-app-key", "_appkey", "-appkey",
    "_app_secret", "-app-secret", "_appsecret", "-appsecret",
    "_signing_secret", "-signing-secret", "_encryption_key", "-encryption-key",
    "_master_key", "-master-key",
)
_KV_KEY_LAST_CHARS = frozenset("eynstwdghcp6lrEYNSTWDGHCP6LR")
_KV_NAME_WORD_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_KV_SPACED_KEY_HEADS = ("api", "private", "x-api", "x-goog-api")
_PREFIX_DELIMS = frozenset("\n\t {[,;(\"'=")

_HEADER_SEP_PREFIX_SET = frozenset({"cookie", "set-cookie"})
_KNOWN_HEADER_AFTER_SEMI_RE = re.compile(
    rf"[ \t]*(?:{_HEADER_NAMES}|accept|host|content-type|user-agent|referer|origin)[ \t]*:",
    re.IGNORECASE,
)

_STANDALONE_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<scheme>Bearer|Basic|Digest|Hawk|AWS4-HMAC-SHA256)"
    r"(?P<sep>[ \t]+|%20|\+)",
    re.IGNORECASE,
)

_QUERY_ONLY_PARAMS = frozenset({"code", "key", "sv", "se", "sp", "sr", "st", "sas"})
_BARE_SECRET_PARAMS = frozenset({
    "access_token", "access-token", "refresh_token", "refresh-token",
    "id_token", "id-token", "auth_token", "auth-token",
    "session_token", "session-token", "bearer_token", "bearer-token",
    "bot_token", "bot-token", "private_token", "private-token",
    "oauth_token", "oauth-token", "api_token", "api-token", "apitoken",
    "client_secret", "client-secret", "api_key", "api-key", "apikey",
    "access_key", "access-key", "secret_key", "secret-key",
    "secret_access_key", "secret-access-key", "access_key_id", "access-key-id",
    "private_key", "private-key",
    "application_key", "application-key", "applicationkey",
    "consumer_key", "consumer-key", "consumerkey",
    "app_key", "app-key", "appkey", "app_secret", "app-secret",
    "signing_secret", "signing-secret", "encryption_key", "encryption-key",
    "master_key", "master-key", "webhook_url", "webhook-url",
    "connection_string", "connection-string", "dsn",
    "x-goog-api-key", "x_goog_api_key", "x-goog-signature", "x_goog_sig",
    "x-api-key", "x_api_key",
    "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-ovh-application", "x_ovh_application", "x-ovh-consumer", "x_ovh_consumer",
    "x-ovh-signature", "x_ovh_signature",
    "csrf_token", "csrf-token", "xsrf_token", "xsrf-token",
    "authorization", "auth_code", "auth-code",
    "password", "passwd", "pgpassword", "pwd", "db_pass", "db-pass", "secret",
    "token", "credential", "credentials", "signature", "sig", "hmac",
    "totp", "otp", "jsessionid", "phpsessid", "sessionid", "session", "sid", "jwt", "next", "auth",
})
_ALL_PARAM_SET = _BARE_SECRET_PARAMS | _QUERY_ONLY_PARAMS
_SECRET_PARAM_SUFFIXES = (
    "_secret", "-secret", "_password", "-password", "_passwd", "-passwd",
    "_pwd", "-pwd", "_pass", "-pass", "_token", "-token",
    "_api_key", "-api-key", "_apikey", "-apikey",
    "_access_key", "-access-key", "_secret_key", "-secret-key",
    "_private_key", "-private-key", "_client_secret", "-client-secret",
    "_application_key", "-application-key", "_consumer_key", "-consumer-key",
    "_app_key", "-app-key", "_app_secret", "-app-secret",
    "_signing_secret", "-signing-secret", "_encryption_key", "-encryption-key",
    "_master_key", "-master-key", "_webhook_url", "-webhook-url",
    "_connection_string", "-connection-string", "_auth_code", "-auth-code",
)
_PARAM_DELIM_CHARS = frozenset("?&;#/ \t\n([{,\"'<")
_PARAM_QUERY_DELIMS = frozenset({"?", "&", ";", "#", "%3f", "%26", "%3b", "%23", "%253f", "%2526", "%253b", "%2523"})
_PARAM_NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
_PARAM_NAME_LAST_CHARS = frozenset("eynstwdghcpklrEYNSTWDGHCPKLR")

_CLI_FLAG_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s\"'(\[{,;]))"
    r"(?P<flag>--(?:token|api-key|apikey|api-token|password|passwd|secret|client-secret"
    r"|access-token|refresh-token|auth-token|session-token|id-token|private-token"
    r"|oauth2-bearer|bearer-token|bearer|access-key|secret-key|user|proxy-user)"
    r"|-[uU])"
    r"(?P<sep>=|[ \t]+)?",
)
_CLI_USER_FLAGS = frozenset({"--user", "--proxy-user", "-u", "-U"})

_NOCOLON_HEADER_RE = re.compile(
    r"(?:(?<=^)|(?<=[\n\t {\[,;(\"'=]))"
    r"(?P<name>x-api[-_]key|api[-_]key|apikey"
    r"|x-auth-token|x-access-token|x-session-token|x-csrf-token|x-xsrf-token"
    r"|x-gitlab-token|x-vault-token|private[-_]token"
    r"|x-goog-api[-_]key|x-goog-signature"
    r"|x-amz-signature|x-amz-security-token|x-amz-credential"
    r"|x-ovh-application|x-ovh-consumer|x-ovh-signature"
    r"|x-slack-signature|x-hub-signature(?:-256)?)"
    r"(?P<sep>[ \t]+)",
    re.IGNORECASE,
)
_NOCOLON_TRIGGERS = ("key", "token", "sig", "ovh", "amz")

_DISCORD_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])[MNO][A-Za-z0-9_-]{17,80}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,64}"
)
_SLACK_WEBHOOK_RE = re.compile(
    r"https?://hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/"
    r"(?:(?:[A-Za-z0-9_-]{1,64}/){1,3}[A-Za-z0-9_-]{6,256}|[A-Za-z0-9/_-]{16,256})",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[0-9]{1,32}/[A-Za-z0-9_-]{6,256}",
    re.IGNORECASE,
)
_DISCORD_REL_WEBHOOK_RE = re.compile(
    r"/api/(?:v[0-9]+/)?webhooks/[0-9]{1,32}/[A-Za-z0-9_-]{6,256}",
    re.IGNORECASE,
)
_AGE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])AGE-SECRET-KEY-1[0-9A-Za-z]{20,128}",
    re.IGNORECASE,
)
_TOKEN_PREFIX_SPECS: tuple[tuple[tuple[str, ...], re.Pattern[str]], ...] = (
    (("bot",), re.compile(r"(?<![A-Za-z0-9_-])bot[0-9]{6,15}:[A-Za-z0-9_-]{25,128}")),
    (("eyJ",), re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{0,4096}")),
    (("mfa.",), re.compile(r"(?<![A-Za-z0-9_-])mfa\.[A-Za-z0-9_-]{50,256}")),
    (("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), re.compile(r"(?<![A-Za-z0-9_-])gh[pousr]_[A-Za-z0-9]{20,255}")),
    (("github_pat_",), re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{20,255}")),
    (("sk-",), re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-|ant-api\d+-|ant-)?[A-Za-z0-9_-]{16,255}")),
    (("_live_", "_test_"), re.compile(r"(?<![A-Za-z0-9_-])[sr]k_(?:live|test)_[A-Za-z0-9]{16,255}")),
    (("xox",), re.compile(r"(?<![A-Za-z0-9_-])xox[baprsce]-[A-Za-z0-9_-]{10,255}")),
    (("xapp-",), re.compile(r"(?<![A-Za-z0-9_-])xapp-[A-Za-z0-9_-]{10,255}")),
    (("AIza",), re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,128}")),
    (("ya29.",), re.compile(r"(?<![A-Za-z0-9_-])ya29\.[0-9A-Za-z._-]{20,512}")),
    (("GOCSPX-",), re.compile(r"(?<![A-Za-z0-9_-])GOCSPX-[0-9A-Za-z_-]{16,128}")),
    (("AKIA", "ASIA", "AROA", "AIDA"), re.compile(r"(?<![A-Za-z0-9_-])(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}(?![0-9A-Za-z])")),
    (("glpat-", "gloas-", "gldt-"), re.compile(r"(?<![A-Za-z0-9_-])gl(?:pat|oas|dt)-[A-Za-z0-9_-]{16,255}")),
    (("pypi-",), re.compile(r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,255}")),
    (("npm_",), re.compile(r"(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{20,255}")),
    (("hf_",), re.compile(r"(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{20,255}")),
    (("dapi",), re.compile(r"(?<![A-Za-z0-9_-])dapi[a-f0-9]{32}(?![0-9a-fA-F])")),
    (("pplx-",), re.compile(r"(?<![A-Za-z0-9_-])pplx-[A-Za-z0-9]{20,255}")),
    (("lin_api_",), re.compile(r"(?<![A-Za-z0-9_-])lin_api_[A-Za-z0-9]{20,255}")),
    (("dop_v1_",), re.compile(r"(?<![A-Za-z0-9_-])dop_v1_[a-f0-9]{32,128}")),
    (("SG.",), re.compile(r"(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{16,128}\.[A-Za-z0-9_-]{16,128}")),
)
_FOLDED_TOKEN_SPECS: tuple[tuple[tuple[str, ...], re.Pattern[str]], ...] = (
    (("hooks.slack",), _SLACK_WEBHOOK_RE),
    (("/webhooks/",), _DISCORD_WEBHOOK_RE),
    (("/webhooks/",), _DISCORD_REL_WEBHOOK_RE),
    (("age-secret-key-1",), _AGE_SECRET_RE),
)
_SCHEME_KEYWORDS = ("bearer", "basic", "digest", "hawk", "aws4-hmac-sha256")
_BEARER_PROSE_WORDS = frozenset({
    "of", "is", "was", "were", "are", "be", "been", "to", "in", "on", "at", "by",
    "for", "from", "with", "as", "and", "or", "not", "has", "have", "had", "may",
    "can", "will", "shall", "must", "should", "would", "could", "this", "that",
    "who", "whom", "whose",
})

_AUTH_STOP_CHARS = frozenset("/\\?# \t\n\"'<>()[],;{}")
_BARE_SEP_CHARS = _AUTH_STOP_CHARS | {"="}
_BARE_LEAD_SLASH_PREV = frozenset(" \t\n\"'([{<,;?&=")
_BARE_PLAIN_CHUNK_RE = re.compile(r"[^/@\\?# \t\n\"'<>()\[\],;{}=:%\[]+")
_BENIGN_SCHEMES = frozenset({
    "mailto", "http", "https", "ftp", "ftps", "ssh", "git", "sftp", "tel", "urn", "data",
})
_SSH_SCHEMES = frozenset({"ssh", "git+ssh", "sftp"})
_URI_DELIMS = (("//", "raw"), (r"\/\/", "esc"), ("%2f%2f", "pct1"), ("%252f%252f", "pct2"))


class CatalogValidationError(ValueError):
    """Invalid catalog metadata; callers retain their own public error types."""


class _NeedleFinder:
    """Monotonic substring finder guaranteeing O(N) total scan cost."""

    def __init__(self, haystack: str, needle: str) -> None:
        self._haystack = haystack
        self._needle = needle
        self._last = -1
        self._searched_from = -1
        self._done = False

    def find_from(self, start: int) -> int:
        if self._done:
            return -1
        if start <= self._last or start == self._searched_from:
            return self._last
        idx = self._haystack.find(self._needle, start)
        self._searched_from = start
        if idx == -1:
            self._done = True
            self._last = -1
            return -1
        self._last = idx
        return idx


def _redacted_marker_len(folded: str, start: int) -> int:
    """Return length of `[REDACTED]` / `[[REDACTED]]` (case-insensitive) at start, or 0."""
    if folded.startswith("[redacted]", start):
        return 10
    n = len(folded)
    if start >= n or folded[start] != "[":
        return 0
    j = start
    while j < n and folded[j] == "[":
        j += 1
    open_n = j - start
    while j < n and folded[j] in " \t":
        j += 1
    if not folded.startswith("redacted", j):
        return 0
    j += 8
    while j < n and folded[j] in " \t":
        j += 1
    k = j
    while k < n and folded[k] == "]":
        k += 1
    close_n = k - j
    if close_n == 0:
        return 0
    return (j + min(open_n, close_n)) - start


def _collapse_double_redacted(text: str, folded: str) -> str:
    """Collapse `[[REDACTED]]` (2+ nested brackets) to `[REDACTED]` in O(N)."""
    if "[[" not in text or "]]" not in text or "redacted" not in folded:
        return text
    finder = _NeedleFinder(folded, "redacted")
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        idx = finder.find_from(pos)
        if idx == -1:
            break
        left = idx
        while left > pos and folded[left - 1] in " \t":
            left -= 1
        b_start = left
        while b_start > pos and folded[b_start - 1] == "[":
            b_start -= 1
        open_n = left - b_start
        right = idx + 8
        while right < n and folded[right] in " \t":
            right += 1
        b_end = right
        while b_end < n and folded[b_end] == "]":
            b_end += 1
        close_n = b_end - right
        if open_n >= 2 and close_n >= 2:
            take = min(open_n, close_n)
            out.append(text[pos : left - take])
            out.append("[REDACTED]")
            pos = right + take
            continue
        out.append(text[pos : idx + 8])
        pos = idx + 8
    out.append(text[pos:])
    return "".join(out) if len(out) > 1 else text


def _strip_controls_pre_fold(text: str) -> str:
    s = text.replace("\r\n", "\n").replace("\r", "\n") if "\r" in text else text
    if "\x1b" in s or (not s.isascii() and any(ch in s for ch in _ANSI_C1_TRIGGERS)):
        s = _ANSI_RE.sub("", s)
    s = _PRE_FOLD_CTRL_RE.sub("", s)
    if not s.isascii():
        s = "".join(
            ch for ch in s
            if ch in ("\n", "\t") or unicodedata.category(ch) not in _BAD_UNICODE_CATEGORIES
        )
    return s


def _skip_hws_or_pct_space(folded: str, i: int, n: int) -> int:
    while i < n:
        if folded[i] in (" ", "\t"):
            i += 1
        elif folded[i] == "%":
            if folded.startswith("%2520", i):
                i += 5
            elif folded.startswith("%20", i):
                i += 3
            else:
                break
        else:
            break
    return i


def _is_hard_tail_delim(folded: str, i: int, n: int) -> bool:
    if i >= n:
        return True
    ch = folded[i]
    if ch in "\n&;#\"')]}>,":
        return True
    if ch == "%":
        return folded.startswith(
            ("%26", "%3b", "%23", "%0a", "%0d", "%09", "%2526", "%253b", "%2523", "%250a", "%250d", "%2509"),
            i,
        )
    return False


def _is_smuggled_token(tok: str, *, at_delim: bool, allow_plain_at_delim: bool) -> bool:
    if not tok or tok[-1] == ":":
        return False
    if tok[0] in ("-", "/"):
        return False
    if ":" in tok and tok.partition(":")[0].lower() in _BENIGN_SCHEMES:
        return False
    if "=" in tok and _SMUG_KEY_EQ_RE.match(tok):
        return False
    if ("r" in tok or "R" in tok) and "redacted" in tok.lower():
        return True
    if tok.isdigit():
        return False
    if at_delim and allow_plain_at_delim:
        return True
    if _SMUG_PLAIN_WORD_RE.match(tok):
        return False
    if tok.isascii():
        if _SMUG_ALPHA_RE.search(tok) is None:
            return False
        if _SMUG_SYM_OR_DIGIT_RE.search(tok) is not None:
            return True
        return _SMUG_UPPER_RE.search(tok, 1) is not None and _SMUG_LOWER_RE.search(tok) is not None
    if not any(c.isalpha() for c in tok):
        return False
    has_digit = any(c.isdigit() for c in tok)
    has_inner_upper = any(c.isupper() for c in tok[1:]) and any(c.islower() for c in tok)
    return has_digit or has_inner_upper or any(c in tok for c in ("_", "+", "/", "%", "=", ":"))


def _scan_smuggled_tail_end(
    text: str, folded: str, after_red: int, *, allow_plain_at_delim: bool, stop_chars: str,
) -> int:
    """Return end index of smuggled token(s) following `[REDACTED]<hws>`, or after_red."""
    n = len(text)
    cur = after_red
    while True:
        sp = _skip_hws_or_pct_space(folded, cur, n)
        if sp == cur or sp >= n or folded[sp] in "\n,;\"'()]}{<>":
            return cur
        if folded[sp] == "[" and not _redacted_marker_len(folded, sp):
            return cur
        j = sp
        while j < n:
            m_chunk = _SMUG_CHUNK_RE.match(folded, j)
            if m_chunk is not None:
                j = m_chunk.end()
                if j >= n:
                    break
            ch = folded[j]
            if ch == "[":
                mlen = _redacted_marker_len(folded, j)
                if mlen:
                    j += mlen
                    continue
                while j < n and folded[j] == "[":
                    j += 1
                continue
            if ch in stop_chars:
                break
            if ch == "%":
                if (
                    _encoded_stop_len(folded, j)
                    or folded.startswith(("%26", "%3b", "%23", "%2526", "%253b", "%2523"), j)
                ):
                    break
                j += 1
                continue
            j += 1
        if j == sp:
            return cur
        tok = text[sp:j]
        if _is_smuggled_token(
            tok,
            at_delim=_is_hard_tail_delim(folded, j, n),
            allow_plain_at_delim=allow_plain_at_delim,
        ):
            cur = j
            continue
        return cur


def _find_ppk_mac_end(text: str, start: int) -> int:
    n = len(text)
    m_sep = _PPK_SEP_RE.search(text, start)
    end_pos = m_sep.start() if m_sep is not None else n
    for q in ('"', "'"):
        qi = text.find(q, start, end_pos)
        if qi != -1:
            end_pos = qi
    return end_pos


def _ppk_prev_sep(text: str, pos: int, floor: int) -> tuple[int, int] | None:
    """Return (sep_start, sep_end) of the PPK line separator ending at pos (ignoring hws), or None."""
    i = pos
    while i > floor and text[i - 1] in " \t":
        i -= 1
    if i > floor and text[i - 1] == "\n":
        return (i - 1, i)
    if i >= floor + 4 and text[i - 4 : i] == "\\r\\n":
        return (i - 4, i)
    if i >= floor + 2 and text[i - 2 : i] in ("\\n", "\\r"):
        return (i - 2, i)
    return None


def _ppk_line_token_start(text: str, line_end: int, floor: int) -> int:
    """Return start index of trailing PPK base64 chunk before line_end, not crossing floor."""
    i = line_end
    while i > floor:
        ch = text[i - 1]
        if ch == "\n":
            break
        if i >= floor + 2 and text[i - 2 : i] in ("\\n", "\\r"):
            break
        if ch in " \t\"'":
            break
        i -= 1
    return i


def _redact_ppk_headerless(s: str, s_folded: str) -> str:
    has_priv = "private-lines:" in s_folded
    has_pub = "public-lines:" in s_folded
    has_mac = "private-mac:" in s_folded
    if not (has_priv or has_pub or has_mac):
        return s
    n = len(s)
    priv_f = _NeedleFinder(s_folded, "private-lines:") if has_priv else None
    pub_f = _NeedleFinder(s_folded, "public-lines:") if has_pub else None
    mac_f = _NeedleFinder(s_folded, "private-mac:") if has_mac else None
    out: list[str] = []
    last_emit = 0
    pos = 0
    sep_pos = -1
    sep_done = False
    dq_pos = -1
    dq_done = False
    sq_pos = -1
    sq_done = False
    while pos < n:
        if pub_f is None and priv_f is None:
            best_idx = mac_f.find_from(pos) if mac_f is not None else -1
            best_kind = "mac"
        else:
            best_idx = -1
            best_kind = ""
            for kind, finder in (("pub", pub_f), ("priv", priv_f), ("mac", mac_f)):
                if finder is None:
                    continue
                idx = finder.find_from(pos)
                if idx != -1 and (best_idx == -1 or idx < best_idx):
                    best_idx = idx
                    best_kind = kind
        if best_idx == -1:
            break
        if best_kind in ("pub", "priv"):
            kw_len = 13 if best_kind == "pub" else 14
            cur = best_idx + kw_len
            cm = _PPK_COUNT_RE.match(s, cur)
            if cm is None:
                pos = cur
                continue
            span_start = best_idx
            # Consume the counted PPK line block plus any contiguous follow-on PPK headers/lines/MAC.
            while True:
                count = min(int(cm.group(1)), 256)
                cur = cm.end()
                for _ in range(count):
                    if cur >= n:
                        break
                    if s_folded.startswith("private-mac:", cur):
                        break
                    m_blank = _PPK_BLANK_RE.match(s, cur)
                    if m_blank is not None:
                        break
                    m_sep = _PPK_SEP_RE.search(s, cur)
                    if m_sep is None:
                        cur = n
                        break
                    line_txt = s[cur : m_sep.start()]
                    if ":" in line_txt and _PPK_HDR_LINE_RE.match(line_txt) is None:
                        break
                    cur = m_sep.start()
                    sep_after = m_sep.end()
                    if _PPK_BLANK_RE.match(s, cur) is not None:
                        break
                    cur = sep_after
                # Trim trailing separator right before returning unless a PPK continuation follows.
                need_cont = False
                while cur < n:
                    m_sep = _PPK_SEP_RE.match(s, cur)
                    peek = m_sep.end() if m_sep is not None else cur
                    if peek >= n:
                        break
                    if s_folded.startswith("private-mac:", peek):
                        cur = _find_ppk_mac_end(s, peek + 12)
                        break
                    if s_folded.startswith("private-lines:", peek):
                        cm2 = _PPK_COUNT_RE.match(s, peek + 14)
                        if cm2 is not None:
                            cm = cm2
                            need_cont = True
                            break
                        cur = _find_ppk_mac_end(s, peek + 14)
                        break
                    if _PPK_HDR_LINE_RE.match(s, peek) is not None:
                        m_nxt = _PPK_SEP_RE.search(s, peek)
                        if m_nxt is None:
                            cur = n
                            break
                        cur = m_nxt.end()
                        continue
                    if mac_f is not None:
                        m_next = _PPK_SEP_RE.search(s, peek)
                        line_end = m_next.start() if m_next is not None else n
                        if _PPK_B64_LINE_RE.match(s[peek:line_end]) is not None:
                            cur = m_next.end() if m_next is not None else n
                            continue
                    break
                if need_cont:
                    continue
                break
            # Strip a single trailing separator so adjacent prose stays cleanly separated.
            for sep_len, sep_tok in ((4, "\\r\\n"), (2, "\\n"), (2, "\\r"), (1, "\n")):
                if cur >= span_start + sep_len and s[cur - sep_len : cur] == sep_tok:
                    cur -= sep_len
                    break
            out.append(s[last_emit:span_start])
            out.append("[REDACTED]")
            last_emit = cur
            pos = cur
            continue
        # Standalone Private-MAC: pull back over immediately preceding base64 key line(s).
        span_start = best_idx
        while True:
            prev_sep = _ppk_prev_sep(s, span_start, pos)
            if prev_sep is None:
                break
            sep_start, _ = prev_sep
            tok_start = _ppk_line_token_start(s, sep_start, pos)
            if tok_start < sep_start and _PPK_B64_LINE_RE.match(s[tok_start:sep_start]) is not None:
                span_start = tok_start
                continue
            break
        val_start = best_idx + 12
        while val_start < n and s[val_start] in " \t":
            val_start += 1
        if not sep_done and sep_pos < val_start:
            m_mac_sep = _PPK_SEP_RE.search(s, val_start)
            if m_mac_sep is None:
                sep_done = True
                sep_pos = -1
            else:
                sep_pos = m_mac_sep.start()
        end_pos = sep_pos if sep_pos != -1 else n
        if not dq_done and dq_pos < val_start:
            dq_pos = s.find('"', val_start)
            if dq_pos == -1:
                dq_done = True
        if not sq_done and sq_pos < val_start:
            sq_pos = s.find("'", val_start)
            if sq_pos == -1:
                sq_done = True
        if dq_pos != -1 and dq_pos < end_pos:
            end_pos = dq_pos
        if sq_pos != -1 and sq_pos < end_pos:
            end_pos = sq_pos
        if span_start == best_idx:
            # Without a preceding key line, only redact hex/token-like MAC values.
            tok_end = val_start
            while tok_end < end_pos and s[tok_end] not in " \t":
                tok_end += 1
            val = s[val_start:tok_end]
            if len(val) < 6 or (
                not _is_smuggled_token(val, at_delim=False, allow_plain_at_delim=False)
                and _PPK_HEX_RE.match(val) is None
            ):
                pos = tok_end if tok_end > val_start else val_start
                continue
            end_pos = tok_end
        out.append(s[last_emit:span_start])
        out.append("[REDACTED]")
        last_emit = end_pos
        pos = end_pos
    if last_emit == 0:
        return s
    out.append(s[last_emit:])
    return "".join(out)


def _redact_pem_der(text: str, folded: str) -> str:
    has_pem = "-----begin " in folded
    has_putty = "putty-user-key-file-" in folded
    has_ppk_hdrless = (
        "private-lines:" in folded or "public-lines:" in folded or "private-mac:" in folded
    )
    has_b64 = "MII" in text
    has_hex = "3082" in text
    if not (has_pem or has_putty or has_ppk_hdrless or has_b64 or has_hex):
        return text
    s = text
    if has_pem:
        begin_finder = _NeedleFinder(folded, "-----begin ")
        end_finder = _NeedleFinder(folded, "-----end ")
        out: list[str] = []
        pos = 0
        n = len(text)
        while pos < n:
            b = begin_finder.find_from(pos)
            if b == -1:
                break
            label_match = _PEM_LABEL_RE.match(folded, b + 11)
            if label_match is None:
                out.append(text[pos : b + 11])
                pos = b + 11
                continue
            hdr_end = label_match.end()
            e = end_finder.find_from(hdr_end)
            end_pos = -1
            while e != -1:
                end_label = _PEM_LABEL_RE.match(folded, e + 9)
                if end_label is not None:
                    end_pos = end_label.end()
                    break
                e = end_finder.find_from(e + 9)
            if end_pos == -1:
                m_blank = _PPK_BLANK_RE.search(text, hdr_end)
                end_pos = m_blank.start() if m_blank is not None else n
            out.append(text[pos:b])
            out.append("[REDACTED]")
            pos = end_pos
        out.append(text[pos:])
        s = "".join(out) if len(out) > 1 else text
    s_folded = folded if s is text else s.translate(_ASCII_LOWER_TRANS)
    if has_putty and "putty-user-key-file-" in s_folded:
        putty_finder = _NeedleFinder(s_folded, "putty-user-key-file-")
        mac_finder = _NeedleFinder(s_folded, "private-mac:")
        blank_pos = -1
        blank_done = False
        out = []
        last_emit = 0
        pos = 0
        n = len(s)
        while pos < n:
            b = putty_finder.find_from(pos)
            if b == -1:
                break
            ver_match = _PUTTY_VER_RE.match(s_folded, b + 20)
            if ver_match is None:
                pos = b + 20
                continue
            hdr_end = ver_match.end()
            if not blank_done and blank_pos < hdr_end:
                m_blank = _PPK_BLANK_RE.search(s, hdr_end)
                if m_blank is None:
                    blank_done = True
                    blank_pos = -1
                else:
                    blank_pos = m_blank.start()
            blank = blank_pos
            mac = mac_finder.find_from(hdr_end)
            if mac != -1 and (blank == -1 or mac < blank):
                end_pos = _find_ppk_mac_end(s, mac + 12)
            else:
                end_pos = blank if blank != -1 else n
            out.append(s[last_emit:b])
            out.append("[REDACTED]")
            last_emit = end_pos
            pos = end_pos
        if last_emit:
            out.append(s[last_emit:])
            s = "".join(out)
            s_folded = s.translate(_ASCII_LOWER_TRANS)
    if has_ppk_hdrless:
        updated = _redact_ppk_headerless(s, s_folded)
        if updated is not s:
            s = updated
    if "MII" in s:
        s = _DER_B64_RE.sub("[REDACTED]", s)
    if "3082" in s:
        s = _DER_HEX_RE.sub("[REDACTED]", s)
    return s


def _scan_quoted_end(text: str, start: int, quote: str) -> int:
    n = len(text)
    i = start + len(quote)
    if quote == '\\"':
        while i < n:
            if text[i] == "\\" and i + 1 < n:
                if text[i + 1] == '"':
                    return i + 2
                i += 2
                continue
            if text[i] == "\n":
                return i
            i += 1
        return n
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _consume_yaml_block_end(text: str, after_line_start: int, key_indent: int) -> int:
    n = len(text)
    i = after_line_start
    last_content_end = after_line_start
    while i < n:
        nl = text.find("\n", i)
        line_end = nl if nl != -1 else n
        line = text[i:line_end]
        stripped = line.lstrip(" \t")
        if not stripped:
            if nl == -1:
                break
            i = nl + 1
            continue
        indent = len(line) - len(stripped)
        if indent <= key_indent:
            break
        last_content_end = line_end
        if nl == -1:
            break
        i = nl + 1
    return last_content_end


def _is_already_redacted_before_sibling(text: str, val_start: int, val_end: int) -> int | None:
    if not text.startswith("[REDACTED]", val_start):
        return None
    after = val_start + 10
    if after == val_end:
        return after
    if after < val_end and text[after] in " \t":
        rest_start = after
        while rest_start < val_end and text[rest_start] in " \t":
            rest_start += 1
        if rest_start < val_end and _SIBLING_KEY_RE.match(text, rest_start):
            return after
    return None


def _header_redacted_keep_end(text: str, folded: str, val_start: int, val_end: int) -> int | None:
    if not text.startswith("[REDACTED]", val_start):
        return None
    after = val_start + 10
    if after >= val_end or text[after] not in " \t" or "\n" in text[val_start:val_end]:
        return None
    tail_end = _scan_smuggled_tail_end(
        text,
        folded,
        after,
        allow_plain_at_delim=False,
        stop_chars=" \t\n\",;)]}>&#",
    )
    k = tail_end
    while k < val_end and text[k] in " \t":
        k += 1
    if k >= val_end or _SIBLING_KEY_RE.match(text, k):
        return tail_end
    while k < val_end:
        w_start = k
        while k < val_end and text[k] not in " \t":
            k += 1
        word = text[w_start:k]
        if not _SMUG_PLAIN_WORD_RE.match(word) or word.lower() in _SCHEME_KEYWORDS:
            return None
        while k < val_end and text[k] in " \t":
            k += 1
        if k < val_end and _SIBLING_KEY_RE.match(text, k):
            return tail_end
    return tail_end


def _consume_header_unquoted_end(text: str, start: int, *, is_cookie: bool, in_json: bool) -> int:
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if ch == "\n":
            j = i + 1
            if j < n and text[j] in " \t":
                while j < n and text[j] in " \t":
                    j += 1
                if j < n and text[j] != "\n":
                    i = j
                    continue
            return i
        if ch == "\\" and i + 1 < n and text[i + 1] in ("r", "n"):
            return i
        if in_json and ch in (",", "}", "]"):
            return i
        if not is_cookie and ch == ";" and _KNOWN_HEADER_AFTER_SEMI_RE.match(text, i + 1):
            return i
        i += 1
    return n


def _redact_headers_and_kv(text: str, folded: str) -> str:
    if ":" not in text:
        return text
    has_redacted = "redacted" in folded
    colon_finder = _NeedleFinder(text, ":")
    out: list[str] = []
    last_emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        colon_idx = colon_finder.find_from(pos)
        if colon_idx == -1:
            break
        k = colon_idx
        while k > pos and text[k - 1] in " \t":
            k -= 1
        close_quote = ""
        if k >= pos + 2 and text[k - 2 : k] == '\\"':
            close_quote = '\\"'
            k -= 2
        elif k > pos and text[k - 1] in ('"', "'"):
            close_quote = text[k - 1]
            k -= 1
        if k <= pos or text[k - 1] not in _KV_KEY_LAST_CHARS:
            pos = colon_idx + 1
            continue
        name_start = k
        word_floor = max(0, k - 64)
        while name_start > word_floor and text[name_start - 1] in _KV_NAME_WORD_CHARS:
            name_start -= 1
        if name_start == k:
            pos = colon_idx + 1
            continue
        name_lower = folded[name_start:k]
        is_kv_match = name_lower in _KV_FAST_EXACT or (
            ("-" in name_lower or "_" in name_lower)
            and name_lower.endswith(_KV_FAST_SUFFIXES)
            and _KV_NAME_ONLY_RE.match(text, name_start, k) is not None
        )
        if not is_kv_match:
            # Handle the 4 header names that allow bounded internal spaces/tabs (`api key`, `x-api key`, etc.).
            if name_lower in ("key", "token") and name_start > 0 and text[name_start - 1] in " \t":
                sp_start = name_start
                sp_floor = max(0, name_start - 8)
                while sp_start > sp_floor and text[sp_start - 1] in " \t":
                    sp_start -= 1
                head_end = sp_start
                head_floor = max(0, head_end - 12)
                head_start = head_end
                while head_start > head_floor and text[head_start - 1] in _KV_NAME_WORD_CHARS:
                    head_start -= 1
                if (
                    head_start < head_end
                    and folded[head_start:head_end] in _KV_SPACED_KEY_HEADS
                    and _KV_NAME_ONLY_RE.match(text, head_start, k) is not None
                ):
                    name_start = head_start
                else:
                    pos = colon_idx + 1
                    continue
            else:
                pos = colon_idx + 1
                continue
        key_quote = ""
        if name_start >= 2 and text[name_start - 2 : name_start] == '\\"':
            key_quote = '\\"'
        elif name_start >= 1 and text[name_start - 1] in ('"', "'"):
            key_quote = text[name_start - 1]
        match_start = name_start - len(key_quote)
        if match_start < pos or (match_start > 0 and text[match_start - 1] not in _PREFIX_DELIMS):
            pos = colon_idx + 1
            continue
        name = text[name_start:k]
        is_header = _HEADER_KEY_SET_RE.match(name) is not None
        val_start = colon_idx + 1
        while val_start < n and text[val_start] in " \t":
            val_start += 1
        if key_quote != close_quote:
            if is_header and key_quote and not close_quote:
                if val_start >= n:
                    break
                q_end = _scan_quoted_end(text, val_start - len(key_quote), key_quote)
                # Stop at newline inside an unclosed header quote so subsequent lines survive.
                nl = text.find("\n", val_start, q_end)
                if nl != -1:
                    q_end = nl
                    has_close = False
                elif key_quote == '\\"':
                    has_close = q_end >= val_start + 2 and text[q_end - 2 : q_end] == '\\"'
                else:
                    has_close = q_end > val_start and text[q_end - 1] == key_quote
                val_end = q_end - len(key_quote) if has_close else q_end
                out.append(text[last_emit:val_start])
                if val_end > val_start:
                    out.append("[REDACTED]")
                if has_close:
                    out.append(key_quote)
                last_emit = q_end
                pos = q_end
                continue
            pos = name_start + 1
            continue
        if val_start >= n:
            break
        # Case A: YAML block scalar
        if not key_quote and (not is_header or text[val_start] in "|>"):
            bm = _YAML_BLOCK_HEAD_RE.match(text, val_start)
            if bm is not None:
                line_start = text.rfind("\n", 0, name_start) + 1
                key_line = text[line_start:name_start]
                key_indent = len(key_line) - len(key_line.lstrip(" \t"))
                if bm.group(0).endswith("\n"):
                    block_end = _consume_yaml_block_end(text, bm.end(), key_indent)
                else:
                    block_end = bm.end()
                out.append(text[last_emit:val_start])
                out.append("[REDACTED]")
                last_emit = block_end
                pos = block_end
                continue
        # Case B/C: quoted values (JSON-escaped or standard)
        if text.startswith('\\"', val_start):
            q_end = _scan_quoted_end(text, val_start, '\\"')
            out.append(text[last_emit:val_start])
            if q_end >= val_start + 4:
                out.append('\\"[REDACTED]\\"')
            else:
                out.append('\\"[REDACTED]')
            last_emit = q_end
            pos = q_end
            continue
        if text[val_start] in ('"', "'"):
            q = text[val_start]
            q_end = _scan_quoted_end(text, val_start, q)
            has_close = q_end > val_start + 1 and text[q_end - 1] == q
            # For HTTP headers with trailing obs-fold or cookie params after a quoted piece, fold them too.
            if is_header and not key_quote and has_close and q_end < n and text[q_end] not in ("\n", ",", "}", "]"):
                if text[q_end] == ";" and name.lower() in _HEADER_SEP_PREFIX_SET:
                    tail_end = _consume_header_unquoted_end(text, q_end, is_cookie=True, in_json=False)
                    out.append(text[last_emit:val_start])
                    out.append("[REDACTED]")
                    last_emit = tail_end
                    pos = tail_end
                    continue
                if text[q_end] in " \t":
                    rest = q_end
                    while rest < n and text[rest] in " \t":
                        rest += 1
                    if rest < n and text[rest] != "\n" and not _SIBLING_KEY_RE.match(text, rest):
                        tail_end = _consume_header_unquoted_end(
                            text, q_end, is_cookie=name.lower() in _HEADER_SEP_PREFIX_SET, in_json=False,
                        )
                        out.append(text[last_emit:val_start])
                        out.append("[REDACTED]")
                        last_emit = tail_end
                        pos = tail_end
                        continue
            if has_close and text[val_start + 1 : q_end - 1] == "[REDACTED]":
                pos = q_end
                continue
            out.append(text[last_emit:val_start])
            out.append(f"{q}[REDACTED]{q}" if has_close else f"{q}[REDACTED]")
            last_emit = q_end
            pos = q_end
            continue
        # Case D: unquoted value
        if is_header:
            val_end = _consume_header_unquoted_end(
                text,
                val_start,
                is_cookie=name.lower() in _HEADER_SEP_PREFIX_SET,
                in_json=bool(key_quote),
            )
        else:
            val_end = val_start
            while val_end < n:
                ch = text[val_end]
                if ch == "[":
                    if has_redacted:
                        mlen = _redacted_marker_len(folded, val_end)
                        if mlen:
                            val_end += mlen
                            continue
                    while val_end < n and folded[val_end] == "[":
                        val_end += 1
                    continue
                if ch in ("\n", ",", "}", "]"):
                    break
                if ch == "\\" and val_end + 1 < n and text[val_end + 1] in ("r", "n"):
                    break
                val_end += 1
        while val_end > val_start and text[val_end - 1] in " \t":
            val_end -= 1
        if val_end == val_start:
            # Empty value on line (e.g., `token:` followed by newline or EOF).
            pos = val_start
            continue
        keep_end = _is_already_redacted_before_sibling(text, val_start, val_end) if has_redacted else None
        if keep_end is None and has_redacted and is_header and not key_quote and name.lower() not in _HEADER_SEP_PREFIX_SET:
            keep_end = _header_redacted_keep_end(text, folded, val_start, val_end)
        if keep_end is not None:
            if keep_end == val_start + 10 and text[val_start:keep_end] == "[REDACTED]":
                pos = keep_end
                continue
            out.append(text[last_emit:val_start])
            out.append("[REDACTED]")
            last_emit = keep_end
            pos = keep_end
            continue
        out.append(text[last_emit:val_start])
        out.append("[REDACTED]")
        last_emit = val_end
        pos = val_end
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _consume_kv_param_list_end(text: str, start: int) -> int:
    n = len(text)
    i = start
    in_quote = ""
    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            i += 1
            continue
        if ch == "\n":
            j = i + 1
            if j < n and text[j] in " \t":
                while j < n and text[j] in " \t":
                    j += 1
                if j < n and text[j] != "\n":
                    i = j
                    continue
            return i
        if ch in (";", "}", "]"):
            return i
        if ch == "\\" and i + 1 < n and text[i + 1] in ("r", "n"):
            return i
        i += 1
    return n


def _redact_standalone_schemes(text: str, folded: str) -> str:
    if not any(kw in folded for kw in _SCHEME_KEYWORDS):
        return text
    has_redacted = "redacted" in folded
    out: list[str] = []
    last_emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        m = _STANDALONE_SCHEME_RE.search(text, pos)
        if m is None:
            break
        scheme = m.group("scheme").lower()
        val_start = m.end()
        if val_start >= n:
            break
        if scheme == "bearer":
            if text.startswith('\\"', val_start):
                q_end = _scan_quoted_end(text, val_start, '\\"')
                out.append(text[last_emit:val_start])
                out.append('\\"[REDACTED]\\"' if q_end >= val_start + 4 else '\\"[REDACTED]')
                last_emit = q_end
                pos = q_end
                continue
            if text[val_start] in ('"', "'"):
                q = text[val_start]
                q_end = _scan_quoted_end(text, val_start, q)
                has_close = q_end > val_start + 1 and text[q_end - 1] == q
                if has_close and text[val_start + 1 : q_end - 1] == "[REDACTED]":
                    pos = q_end
                    continue
                out.append(text[last_emit:val_start])
                out.append(f"{q}[REDACTED]{q}" if has_close else f"{q}[REDACTED]")
                last_emit = q_end
                pos = q_end
                continue
            end = val_start
            while end < n:
                ch = text[end]
                if ch == "[":
                    if has_redacted:
                        mlen = _redacted_marker_len(folded, end)
                        if mlen:
                            end += mlen
                            continue
                    while end < n and folded[end] == "[":
                        end += 1
                    continue
                if ch in " \t\n\"',;)]}>&#":
                    break
                end += 1
            if end == val_start:
                pos = val_start
                continue
            if (
                m.group("scheme").islower()
                and m.group("sep").strip(" \t") == ""
                and text[val_start:end] in _BEARER_PROSE_WORDS
            ):
                pos = end
                continue
            # Only swallow secret-shaped smuggled tokens after `Bearer [REDACTED] `, preserving prose like `for call`.
            tail_end = end
            red_len = _redacted_marker_len(folded, val_start) if has_redacted else 0
            if red_len and end == val_start + red_len:
                tail_end = _scan_smuggled_tail_end(
                    text,
                    folded,
                    end,
                    allow_plain_at_delim=False,
                    stop_chars=" \t\n\"',;)]}>&#",
                )
            if tail_end == end and text[val_start:end] == "[REDACTED]":
                pos = end
                continue
            out.append(text[last_emit:val_start])
            out.append("[REDACTED]")
            last_emit = tail_end
            pos = tail_end
            continue
        if scheme == "basic":
            if text.startswith('\\"', val_start) or text[val_start] in ('"', "'"):
                q = '\\"' if text.startswith('\\"', val_start) else text[val_start]
                q_end = _scan_quoted_end(text, val_start, q)
                out.append(text[last_emit:val_start])
                out.append(f"{q}[REDACTED]{q}" if q_end >= val_start + 2 * len(q) else f"{q}[REDACTED]")
                last_emit = q_end
                pos = q_end
                continue
            end = val_start
            while end < n:
                ch = text[end]
                if ch == "[":
                    if has_redacted:
                        mlen = _redacted_marker_len(folded, end)
                        if mlen:
                            end += mlen
                            continue
                    while end < n and folded[end] == "[":
                        end += 1
                    continue
                if ch in " \t\n\"',;)]}>&#":
                    break
                end += 1
            tok = text[val_start:end]
            red_len = _redacted_marker_len(folded, val_start) if has_redacted else 0
            if red_len and end == val_start + red_len:
                tail_end = _scan_smuggled_tail_end(
                    text,
                    folded,
                    end,
                    allow_plain_at_delim=False,
                    stop_chars=" \t\n\"',;)]}>&#",
                )
                if tail_end > end or tok != "[REDACTED]":
                    out.append(text[last_emit:val_start])
                    out.append("[REDACTED]")
                    last_emit = tail_end
                    pos = tail_end
                    continue
                pos = end
                continue
            should_redact = (
                len(tok) >= 8
                or any(ch in tok for ch in (":", "=", "+", "/"))
                or tok.lower().startswith(("[redacted]", "[[redacted]]"))
            )
            if should_redact and tok:
                out.append(text[last_emit:val_start])
                out.append("[REDACTED]")
                last_emit = end
                pos = end
                continue
            pos = val_start
            continue
        if scheme == "digest":
            if _AUTH_SCHEME_KV_RE.match(text, val_start):
                end = _consume_kv_param_list_end(text, val_start)
                out.append(text[last_emit:val_start])
                out.append("[REDACTED]")
                last_emit = end
                pos = end
                continue
            red_len = _redacted_marker_len(folded, val_start) if has_redacted else 0
            if red_len:
                after_red = val_start + red_len
                # Catch `Digest [REDACTED]"a", response="..."` and `Digest [REDACTED] username="a", ...`.
                tail_kv_start = after_red
                while tail_kv_start < n and text[tail_kv_start] in " \t,":
                    tail_kv_start += 1
                if (
                    (after_red < n and text[after_red] in ('"', "'"))
                    or (tail_kv_start < n and _AUTH_SCHEME_KV_RE.match(text, tail_kv_start))
                ):
                    end = _consume_kv_param_list_end(text, after_red)
                    out.append(text[last_emit:val_start])
                    out.append("[REDACTED]")
                    last_emit = end
                    pos = end
                    continue
                end = after_red
                while end < n:
                    ch = text[end]
                    if ch == "[":
                        mlen = _redacted_marker_len(folded, end)
                        if mlen:
                            end += mlen
                            continue
                        while end < n and folded[end] == "[":
                            end += 1
                        continue
                    if ch in " \t\n\"',;)]}>&#":
                        break
                    end += 1
                if end == after_red:
                    tail_end = _scan_smuggled_tail_end(
                        text,
                        folded,
                        end,
                        allow_plain_at_delim=False,
                        stop_chars=" \t\n\"',;)]}>&#",
                    )
                else:
                    tail_end = end
                if tail_end > end or text[val_start:end] != "[REDACTED]":
                    out.append(text[last_emit:val_start])
                    out.append("[REDACTED]")
                    last_emit = tail_end
                    pos = tail_end
                    continue
                pos = end
                continue
        if scheme == "hawk" and _HAWK_KV_RE.match(text, val_start):
            end = _consume_kv_param_list_end(text, val_start)
            out.append(text[last_emit:val_start])
            out.append("[REDACTED]")
            last_emit = end
            pos = end
            continue
        if scheme == "aws4-hmac-sha256":
            first_word_end = val_start
            while first_word_end < n and text[first_word_end] not in " \t\n,;\"'{}[]":
                first_word_end += 1
            tok = text[val_start:first_word_end]
            if "=" in tok or tok == "[REDACTED]" or tok.lower().startswith(("[redacted]", "[[redacted]]")):
                end = _consume_kv_param_list_end(text, val_start)
                out.append(text[last_emit:val_start])
                out.append("[REDACTED]")
                last_emit = end
                pos = end
                continue
        pos = val_start
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _redact_nocolon_headers(text: str, folded: str) -> str:
    if not any(tok in folded for tok in _NOCOLON_TRIGGERS):
        return text
    has_redacted = "redacted" in folded
    out: list[str] = []
    last_emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        m = _NOCOLON_HEADER_RE.search(text, pos)
        if m is None:
            break
        val_start = m.end()
        if val_start >= n:
            break
        red_len = _redacted_marker_len(folded, val_start) if has_redacted else 0
        if red_len:
            end = val_start + red_len
            while end < n:
                ch = text[end]
                if ch == "[":
                    mlen = _redacted_marker_len(folded, end)
                    if mlen:
                        end += mlen
                        continue
                    while end < n and folded[end] == "[":
                        end += 1
                    continue
                if ch in " \t\n\"',;)]}>&#":
                    break
                end += 1
            if end == val_start + red_len:
                tail_end = _scan_smuggled_tail_end(
                    text,
                    folded,
                    end,
                    allow_plain_at_delim=False,
                    stop_chars=" \t\n\"',;)]}>&#",
                )
            else:
                tail_end = end
            if tail_end > end or text[val_start:end] != "[REDACTED]":
                out.append(text[last_emit:val_start])
                out.append("[REDACTED]")
                last_emit = tail_end
                pos = tail_end
                continue
            pos = end
            continue
        end = val_start
        while end < n and text[end] not in " \t\n\"',;)]}>&#":
            end += 1
        tok = text[val_start:end]
        if tok and (
            _is_smuggled_token(tok, at_delim=False, allow_plain_at_delim=False)
            or (len(tok) >= 12 and tok.isascii() and tok.isalpha() and tok.isupper())
        ):
            out.append(text[last_emit:val_start])
            out.append("[REDACTED]")
            last_emit = end
            pos = end
            continue
        pos = end
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _uri_prefix_scheme(folded: str, delim_pos: int, kind: str) -> str | None:
    """Return scheme name before delimiter, '' for protocol-relative, or None to skip."""
    if delim_pos == 0:
        return ""
    if kind in ("raw", "esc"):
        if folded[delim_pos - 1] == ":":
            i = delim_pos - 1
            while i > 0 and (folded[i - 1].isalnum() or folded[i - 1] in "+.-"):
                i -= 1
            cand = folded[i : delim_pos - 1]
            return cand if _SCHEME_NAME_RE.match(cand) else None
        if folded[delim_pos - 1] in "= \t\n\"'([{<,;?&":
            return ""
        return None
    if kind == "pct1":
        if delim_pos >= 3 and folded[delim_pos - 3 : delim_pos] == "%3a":
            i = delim_pos - 3
            while i > 0 and (folded[i - 1].isalnum() or folded[i - 1] in "+.-"):
                i -= 1
            cand = folded[i : delim_pos - 3]
            return cand if _SCHEME_NAME_RE.match(cand) else None
        if delim_pos >= 3 and folded[delim_pos - 3 : delim_pos] == "%3d":
            return ""
        if folded[delim_pos - 1] in "= \t\n\"'([{<,;?&":
            return ""
        return None
    # pct2
    if delim_pos >= 5 and folded[delim_pos - 5 : delim_pos] == "%253a":
        i = delim_pos - 5
        while i > 0 and (folded[i - 1].isalnum() or folded[i - 1] in "+.-"):
            i -= 1
        cand = folded[i : delim_pos - 5]
        return cand if _SCHEME_NAME_RE.match(cand) else None
    if delim_pos >= 5 and folded[delim_pos - 5 : delim_pos] == "%253d":
        return ""
    if folded[delim_pos - 1] in "= \t\n\"'([{<,;?&":
        return ""
    return None


_ENC_STOP_3 = frozenset({"%2f", "%3f", "%23", "%5c", "%20", "%09", "%0a", "%0d"})
_ENC_STOP_5 = frozenset({"%252f", "%253f", "%2523", "%255c", "%2520", "%2509", "%250a", "%250d"})
_ENC_EQ_STOP_3 = frozenset({"%3d", "%26", "%3b"})
_ENC_EQ_STOP_5 = frozenset({"%253d", "%2526", "%253b"})


def _encoded_stop_len(folded: str, i: int) -> int:
    if folded[i] != "%":
        return 0
    if folded[i : i + 3] in _ENC_STOP_3:
        return 3
    if folded[i : i + 5] in _ENC_STOP_5:
        return 5
    return 0


def _encoded_eq_stop_len(folded: str, i: int) -> int:
    if folded[i] != "%":
        return 0
    if folded[i : i + 3] in _ENC_EQ_STOP_3:
        return 3
    if folded[i : i + 5] in _ENC_EQ_STOP_5:
        return 5
    return 0


def _redact_uri_userinfo(text: str, folded: str) -> str:
    present = [(needle, len(needle), kind) for needle, kind in _URI_DELIMS if needle in folded]
    if not present:
        return text
    has_redacted = "redacted" in folded
    has_pct = "%" in folded
    finders = [(_NeedleFinder(folded, needle), dlen, kind) for needle, dlen, kind in present]
    out: list[str] = []
    last_emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        best_idx = -1
        best_len = 0
        best_kind = ""
        for finder, dlen, kind in finders:
            idx = finder.find_from(pos)
            if idx != -1 and (best_idx == -1 or idx < best_idx):
                best_idx = idx
                best_len = dlen
                best_kind = kind
        if best_idx == -1:
            break
        scheme = _uri_prefix_scheme(folded, best_idx, best_kind)
        start = best_idx + best_len
        if scheme is None:
            pos = start
            continue
        lead_red_end = -1
        i = start
        if start < n:
            ch0 = folded[start]
            if ch0 == "[" and has_redacted:
                mlen = _redacted_marker_len(folded, start)
                if mlen:
                    lead_red_end = start + mlen
                    i = lead_red_end
            elif ch0 in " \t" or (
                has_pct and ch0 == "%" and folded.startswith(("%20", "%2520"), start)
            ):
                j = _skip_hws_or_pct_space(folded, start, n)
                if has_redacted and j < n and folded[j] == "[":
                    mlen = _redacted_marker_len(folded, j)
                    if mlen:
                        lead_red_end = j + mlen
                        i = lead_red_end
                    else:
                        i = j
                else:
                    i = j
        last_at = -1
        last_red_end = lead_red_end
        emitted_early = False
        while i < n:
            ch = folded[i]
            if ch == "[" and has_redacted:
                mlen = _redacted_marker_len(folded, i)
                if mlen:
                    i += mlen
                    last_red_end = i
                    continue
            sl_len = 0
            sp_jump = False
            if ch in _AUTH_STOP_CHARS:
                if ch == "/":
                    sl_len = 1
                elif ch in (" ", "\t"):
                    sp_jump = True
                elif ch == "\\" and folded.startswith(r"\/", i):
                    sl_len = 2
                else:
                    break
            elif ch == "%":
                stop_len = _encoded_stop_len(folded, i)
                if stop_len:
                    if folded.startswith(("%2f", "%252f"), i):
                        sl_len = stop_len
                    elif folded.startswith(("%20", "%2520"), i):
                        sp_jump = True
                    else:
                        break
                elif folded.startswith("%2540", i):
                    last_at = i
                    i += 5
                    continue
                elif folded.startswith("%40", i):
                    last_at = i
                    i += 3
                    continue
                else:
                    i += 1
                    continue
            elif ch == "@":
                last_at = i
                i += 1
                continue
            else:
                i += 1
                continue
            if sp_jump:
                is_colon_or_at_sp = (
                    (i > start and folded[i - 1] in (":", "@"))
                    or (has_pct and i >= start + 3 and folded[i - 3 : i] in ("%3a", "%40"))
                    or (has_pct and i >= start + 5 and folded[i - 5 : i] in ("%253a", "%2540"))
                )
                is_red_sp = last_red_end == i
                allow_plain_sp = last_at == -1 and "." not in folded[start:i]
                if is_colon_or_at_sp or is_red_sp or allow_plain_sp:
                    sp = _skip_hws_or_pct_space(folded, i, n)
                    if sp > i and sp < n:
                        j = sp
                        peek_at = -1
                        while j < n:
                            pj = folded[j]
                            if pj == "[" and has_redacted:
                                mlen = _redacted_marker_len(folded, j)
                                if mlen:
                                    j += mlen
                                    continue
                            if pj in _AUTH_STOP_CHARS:
                                break
                            if pj == "%":
                                if _encoded_stop_len(folded, j):
                                    break
                                if folded.startswith("%2540", j):
                                    peek_at = j
                                    j += 5
                                    continue
                                if folded.startswith("%40", j):
                                    peek_at = j
                                    j += 3
                                    continue
                            elif pj == "@":
                                peek_at = j
                            j += 1
                        if peek_at != -1:
                            last_at = peek_at
                            i = j
                            continue
                break
            sl_pos = i + sl_len
            while sl_pos < n:
                sc = folded[sl_pos]
                if sc == "/":
                    sl_pos += 1
                elif has_pct and sc == "%" and sl_pos + 2 < n and folded[sl_pos + 1] == "2":
                    if folded[sl_pos + 2] == "f":
                        sl_pos += 3
                    elif folded.startswith("%252f", sl_pos):
                        sl_pos += 5
                    else:
                        break
                else:
                    break
            if sl_pos >= n:
                break
            is_start_slash = i == start
            is_colon_slash = (
                (i > start and folded[i - 1] == ":")
                or (has_pct and i >= start + 3 and folded[i - 3 : i] == "%3a")
                or (has_pct and i >= start + 5 and folded[i - 5 : i] == "%253a")
            )
            is_at_slash = (
                (i > start and folded[i - 1] == "@")
                or (has_pct and i >= start + 3 and folded[i - 3 : i] == "%40")
                or (has_pct and i >= start + 5 and folded[i - 5 : i] == "%2540")
            )
            is_red_slash = (lead_red_end != -1 and last_at == -1) or last_red_end == i
            if is_start_slash or is_colon_slash or is_at_slash or is_red_slash:
                j = sl_pos
                peek_at = -1
                while j < n:
                    pj = folded[j]
                    if pj == "[" and has_redacted:
                        mlen = _redacted_marker_len(folded, j)
                        if mlen:
                            j += mlen
                            continue
                    if pj in _AUTH_STOP_CHARS:
                        break
                    if pj == "%":
                        if _encoded_stop_len(folded, j):
                            break
                        if folded.startswith("%2540", j):
                            peek_at = j
                            j += 5
                            continue
                        if folded.startswith("%40", j):
                            peek_at = j
                            j += 3
                            continue
                    elif pj == "@":
                        peek_at = j
                    j += 1
                if peek_at != -1:
                    last_at = peek_at
                    i = j
                    continue
                is_pct_slash = folded[i] == "%" and folded.startswith(("%2f", "%252f"), i)
                if (is_at_slash or (is_red_slash and is_pct_slash)) and j > sl_pos:
                    if _is_smuggled_token(text[sl_pos:j], at_delim=False, allow_plain_at_delim=False):
                        out.append(text[last_emit:start])
                        out.append("[REDACTED]")
                        last_emit = j
                        pos = j
                        emitted_early = True
                        break
            break
        if emitted_early:
            continue
        auth_end = i
        at_red_edge = (
            lead_red_end != -1
            and (
                i == lead_red_end
                or (i > start and folded[i - 1] in (":", "@"))
                or (has_pct and i >= start + 3 and folded[i - 3 : i] in ("%3a", "%40"))
                or (has_pct and i >= start + 5 and folded[i - 5 : i] in ("%253a", "%2540"))
            )
        )
        if at_red_edge:
            cur = i
            matched_tail = False
            consumed_at = False
            while True:
                sp = _skip_hws_or_pct_space(folded, cur, n)
                if sp == cur or sp >= n:
                    break
                sp2 = sp
                if not matched_tail and folded[sp2] == ":" and not folded.startswith("://", sp2):
                    sp2 = _skip_hws_or_pct_space(folded, sp2 + 1, n)
                if sp2 >= n:
                    break
                if folded[sp2] == "[":
                    if not (has_redacted and _redacted_marker_len(folded, sp2)):
                        break
                elif folded[sp2] in "\n?#\"'<>()[],;{}/":
                    break
                j = sp2
                peek_at = -1
                while j < n:
                    pj = folded[j]
                    if pj == "[" and has_redacted:
                        mlen = _redacted_marker_len(folded, j)
                        if mlen:
                            j += mlen
                            continue
                    if pj in _AUTH_STOP_CHARS or pj == "&":
                        break
                    if pj == "%":
                        if _encoded_stop_len(folded, j) or folded.startswith(
                            ("%26", "%3b", "%23", "%2526", "%253b", "%2523"), j,
                        ):
                            break
                        if folded.startswith("%2540", j):
                            peek_at = j
                            j += 5
                            continue
                        if folded.startswith("%40", j):
                            peek_at = j
                            j += 3
                            continue
                    elif pj == "@":
                        peek_at = j
                    j += 1
                if peek_at != -1:
                    out.append(text[last_emit:start])
                    out.append("[REDACTED]")
                    last_emit = peek_at
                    pos = peek_at
                    consumed_at = True
                    break
                if j > sp2:
                    tok = text[sp2:j]
                    if _is_smuggled_token(
                        tok,
                        at_delim=_is_hard_tail_delim(folded, j, n),
                        allow_plain_at_delim=(last_at == -1),
                    ):
                        cur = j
                        matched_tail = True
                        continue
                break
            if consumed_at:
                continue
            if matched_tail:
                out.append(text[last_emit:start])
                out.append("[REDACTED]")
                last_emit = cur
                pos = cur
                continue
        if last_at != -1:
            userinfo = text[start:last_at]
            keep_git_ssh = scheme in _SSH_SCHEMES and userinfo.lower() == "git"
            if not keep_git_ssh and userinfo != "[REDACTED]":
                out.append(text[last_emit:start])
                out.append("[REDACTED]")
                last_emit = last_at
                pos = last_at
                continue
        pos = auth_end
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _redact_bare_userinfo(text: str, folded: str) -> str:
    has_pct = "%" in folded
    if "@" not in text and (not has_pct or ("%40" not in folded and "%2540" not in folded)):
        return text
    has_redacted = "redacted" in folded
    out: list[str] = []
    last_emit = 0
    i = 0
    n = len(text)
    while i < n:
        ch = folded[i]
        lead_red_len = 0
        lead_slash_pos = -1
        if ch == "[":
            mlen = _redacted_marker_len(folded, i) if has_redacted else 0
            if mlen:
                after_m = i + mlen
                is_after_slash = after_m < n and (
                    folded[after_m] == "/"
                    or (has_pct and folded[after_m] == "%" and folded.startswith(("%2f", "%252f"), after_m))
                )
                is_after_colon_or_at = after_m < n and (
                    folded[after_m] in (":", "@")
                    or (has_pct and folded[after_m] == "%" and folded.startswith(("%3a", "%253a", "%40", "%2540"), after_m))
                )
                is_after_nonsep = after_m < n and folded[after_m] not in _BARE_SEP_CHARS and not (
                    has_pct
                    and folded[after_m] == "%"
                    and (_encoded_stop_len(folded, after_m) or _encoded_eq_stop_len(folded, after_m))
                )
                if is_after_slash or is_after_colon_or_at or is_after_nonsep:
                    lead_red_len = mlen
                elif after_m < n and (
                    folded[after_m] in " \t"
                    or (has_pct and folded[after_m] == "%" and folded.startswith(("%20", "%2520"), after_m))
                ):
                    sp = _skip_hws_or_pct_space(folded, after_m, n)
                    if sp < n and has_redacted and folded[sp] == "[" and _redacted_marker_len(folded, sp):
                        i = sp
                        continue
                    if sp < n and folded[sp] not in _BARE_SEP_CHARS:
                        j = sp
                        peek_at = -1
                        while j < n:
                            pj = folded[j]
                            if pj in _BARE_SEP_CHARS:
                                break
                            if has_pct and pj == "%":
                                if _encoded_stop_len(folded, j) or _encoded_eq_stop_len(folded, j):
                                    break
                                if folded.startswith("%2540", j):
                                    peek_at = j
                                    j += 5
                                    continue
                                if folded.startswith("%40", j):
                                    peek_at = j
                                    j += 3
                                    continue
                            elif pj == "@":
                                peek_at = j
                            j += 1
                        if peek_at > sp and _is_smuggled_token(
                            text[sp:peek_at], at_delim=False, allow_plain_at_delim=False,
                        ):
                            out.append(text[last_emit:i])
                            out.append("[REDACTED]")
                            last_emit = peek_at
                            i = peek_at
                            continue
                    i = sp
                    continue
                else:
                    i = after_m
                    continue
            else:
                while i < n and folded[i] == "[":
                    i += 1
                continue
        elif ch == "/" and (i == 0 or folded[i - 1] in _BARE_LEAD_SLASH_PREV):
            sl_pos = i + 1
            while sl_pos < n and folded[sl_pos] == "/":
                sl_pos += 1
            j = sl_pos
            peek_at = -1
            peek_at_end = -1
            while j < n:
                pj = folded[j]
                if pj in _BARE_SEP_CHARS:
                    break
                if has_pct and pj == "%":
                    if _encoded_stop_len(folded, j) or _encoded_eq_stop_len(folded, j):
                        break
                    if folded.startswith("%2540", j):
                        peek_at = j
                        peek_at_end = j + 5
                        j += 5
                        continue
                    if folded.startswith("%40", j):
                        peek_at = j
                        peek_at_end = j + 3
                        j += 3
                        continue
                elif pj == "@":
                    peek_at = j
                    peek_at_end = j + 1
                j += 1
            has_tgt = peek_at_end < j or (
                j < n and (folded[j] == "/" or (has_pct and folded[j] == "%" and folded.startswith(("%2f", "%252f"), j)))
            )
            if peek_at > sl_pos and has_tgt and _is_smuggled_token(
                text[sl_pos:peek_at], at_delim=False, allow_plain_at_delim=False,
            ):
                lead_slash_pos = sl_pos
                out.append(text[last_emit:sl_pos])
                out.append("[REDACTED]")
                last_emit = peek_at
                i = peek_at
                continue
            i = sl_pos
            continue
        elif ch in _BARE_SEP_CHARS:
            i += 1
            continue
        elif has_pct and ch == "%":
            st = _encoded_stop_len(folded, i) or _encoded_eq_stop_len(folded, i)
            if st:
                i += st
                continue
        if lead_slash_pos != -1:
            continue
        r_start = i
        if lead_red_len:
            i += lead_red_len
        last_red_end = i if lead_red_len else -1
        first_colon = -1
        first_colon_end = -1
        last_at = -1
        last_at_end = -1
        saw_slash_jump = False
        emitted_early = False
        while i < n:
            c = folded[i]
            if c == "[":
                mlen = _redacted_marker_len(folded, i) if has_redacted else 0
                if mlen:
                    i += mlen
                    last_red_end = i
                    continue
                i += 1
                continue
            sl_len = 0
            sp_jump = False
            if c in _BARE_SEP_CHARS:
                if c == "/":
                    sl_len = 1
                elif c in (" ", "\t"):
                    sp_jump = True
                else:
                    break
            elif has_pct and c == "%":
                stop_len = _encoded_stop_len(folded, i) or _encoded_eq_stop_len(folded, i)
                if stop_len:
                    if folded.startswith(("%2f", "%252f"), i):
                        sl_len = stop_len
                    elif folded.startswith(("%20", "%2520"), i):
                        sp_jump = True
                    else:
                        break
                elif folded.startswith("%2540", i):
                    last_at = i
                    last_at_end = i + 5
                    i += 5
                    continue
                elif folded.startswith("%40", i):
                    last_at = i
                    last_at_end = i + 3
                    i += 3
                    continue
                elif first_colon == -1 and folded.startswith("%253a", i):
                    first_colon = i
                    first_colon_end = i + 5
                    i += 5
                    continue
                elif first_colon == -1 and folded.startswith("%3a", i):
                    first_colon = i
                    first_colon_end = i + 3
                    i += 3
                    continue
                else:
                    i += 1
                    continue
            elif c == "@":
                last_at = i
                last_at_end = i + 1
                i += 1
                continue
            elif c == ":" and first_colon == -1:
                first_colon = i
                first_colon_end = i + 1
                i += 1
                continue
            else:
                mc = _BARE_PLAIN_CHUNK_RE.match(folded, i)
                i = mc.end() if mc is not None else i + 1
                continue
            if sp_jump:
                if lead_red_len and (
                    last_red_end == i
                    or (i > r_start and folded[i - 1] in (":", "@", "/"))
                    or (has_pct and i >= r_start + 3 and folded[i - 3 : i] in ("%3a", "%40", "%2f"))
                    or (has_pct and i >= r_start + 5 and folded[i - 5 : i] in ("%253a", "%2540", "%252f"))
                ):
                    sp = _skip_hws_or_pct_space(folded, i, n)
                    if sp > i and sp < n:
                        j = sp
                        peek_at = -1
                        peek_at_end = -1
                        while j < n:
                            pj = folded[j]
                            if pj in _BARE_SEP_CHARS:
                                break
                            if has_pct and pj == "%":
                                if _encoded_stop_len(folded, j) or _encoded_eq_stop_len(folded, j):
                                    break
                                if folded.startswith("%2540", j):
                                    peek_at = j
                                    peek_at_end = j + 5
                                    j += 5
                                    continue
                                if folded.startswith("%40", j):
                                    peek_at = j
                                    peek_at_end = j + 3
                                    j += 3
                                    continue
                            elif pj == "@":
                                peek_at = j
                                peek_at_end = j + 1
                            j += 1
                        if peek_at != -1:
                            last_at = peek_at
                            last_at_end = peek_at_end
                            saw_slash_jump = True
                            i = j
                            continue
                break
            sl_pos = i + sl_len
            while sl_pos < n:
                sc = folded[sl_pos]
                if sc == "/":
                    sl_pos += 1
                elif has_pct and sc == "%" and sl_pos + 2 < n and folded[sl_pos + 1] == "2":
                    if folded[sl_pos + 2] == "f":
                        sl_pos += 3
                    elif folded.startswith("%252f", sl_pos):
                        sl_pos += 5
                    else:
                        break
                else:
                    break
            if sl_pos >= n:
                break
            is_colon_slash = (
                (i > r_start and folded[i - 1] == ":")
                or (has_pct and i >= r_start + 3 and folded[i - 3 : i] == "%3a")
                or (has_pct and i >= r_start + 5 and folded[i - 5 : i] == "%253a")
            )
            # Leave `scheme://` (and encoded `scheme%3a%2f%2f`) to _redact_uri_userinfo so `[REDACTED]@` and `git@` stay intact.
            if (
                is_colon_slash
                and first_colon != -1
                and sl_pos > i + sl_len
                and folded[r_start:first_colon] in _BENIGN_SCHEMES
            ):
                break
            is_at_slash = (
                (i > r_start and folded[i - 1] == "@")
                or (has_pct and i >= r_start + 3 and folded[i - 3 : i] == "%40")
                or (has_pct and i >= r_start + 5 and folded[i - 5 : i] == "%2540")
            )
            is_red_slash = (bool(lead_red_len) and last_at == -1) or last_red_end == i
            is_pass_slash = (
                not is_colon_slash
                and first_colon != -1
                and last_at == -1
                and folded[r_start:first_colon] not in _BENIGN_SCHEMES
            )
            if is_colon_slash or is_at_slash or is_red_slash or is_pass_slash:
                j = _skip_hws_or_pct_space(folded, sl_pos, n) if (is_red_slash or is_at_slash or is_colon_slash) else sl_pos
                peek_at = -1
                peek_at_end = -1
                while j < n:
                    pj = folded[j]
                    if pj == "[" and has_redacted:
                        mlen = _redacted_marker_len(folded, j)
                        if mlen:
                            j += mlen
                            continue
                    if pj in _BARE_SEP_CHARS:
                        break
                    if has_pct and pj == "%":
                        if _encoded_stop_len(folded, j) or _encoded_eq_stop_len(folded, j):
                            break
                        if folded.startswith("%2540", j):
                            peek_at = j
                            peek_at_end = j + 5
                            j += 5
                            continue
                        if folded.startswith("%40", j):
                            peek_at = j
                            peek_at_end = j + 3
                            j += 3
                            continue
                    elif pj == "@":
                        peek_at = j
                        peek_at_end = j + 1
                    j += 1
                # Preserve `git@github.com:/@org/repo.git` and `host:8080/@alice`.
                if peek_at != -1 and not (
                    ((is_colon_slash and last_at != -1) or is_pass_slash) and peek_at == sl_pos
                ):
                    last_at = peek_at
                    last_at_end = peek_at_end
                    saw_slash_jump = True
                    i = j
                    continue
                if is_at_slash and j > sl_pos and _is_smuggled_token(
                    text[sl_pos:j], at_delim=False, allow_plain_at_delim=False,
                ):
                    out.append(text[last_emit:r_start])
                    out.append("[REDACTED]")
                    last_emit = j
                    i = j
                    emitted_early = True
                    break
            break
        if emitted_early:
            continue
        r_end = i
        has_target = last_at_end < r_end or (
            r_end < n
            and (
                folded[r_end] == "/"
                or (has_pct and folded[r_end] == "%" and folded.startswith(("%2f", "%252f"), r_end))
            )
        )
        if last_at != -1 and has_target:
            if first_colon != -1 and first_colon < last_at:
                prefix = folded[r_start:first_colon]
                # Preserve `mailto:user@host` and scheme-prefixed addresses without a password segment.
                if prefix not in _BENIGN_SCHEMES and first_colon_end < last_at:
                    out.append(text[last_emit:r_start])
                    out.append("[REDACTED]")
                    last_emit = last_at
                elif prefix in _BENIGN_SCHEMES and saw_slash_jump:
                    out.append(text[last_emit:first_colon_end])
                    out.append("[REDACTED]")
                    last_emit = last_at
            elif saw_slash_jump:
                out.append(text[last_emit:r_start])
                out.append("[REDACTED]")
                last_emit = last_at
            elif lead_red_len and r_start + lead_red_len < last_at:
                out.append(text[last_emit:r_start])
                out.append("[REDACTED]")
                last_emit = last_at
        elif last_at != -1 and lead_red_len and r_start + lead_red_len < last_at:
            tail_start = first_colon_end if (first_colon != -1 and first_colon < last_at) else r_start + lead_red_len
            if _is_smuggled_token(text[tail_start:last_at], at_delim=False, allow_plain_at_delim=False):
                out.append(text[last_emit:r_start])
                out.append("[REDACTED]")
                last_emit = last_at
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _is_secret_param_name(name_lower: str) -> bool:
    if name_lower in _ALL_PARAM_SET:
        return True
    if "_" in name_lower or "-" in name_lower:
        return name_lower.endswith(_SECRET_PARAM_SUFFIXES)
    return False


def _param_delim_before(folded: str, name_start: int) -> tuple[bool, bool]:
    """Return (valid_delim, is_query_delim) for the boundary ending at name_start."""
    if name_start == 0:
        return (True, False)
    prev = folded[name_start - 1]
    if prev in _PARAM_DELIM_CHARS:
        return (True, prev in _PARAM_QUERY_DELIMS)
    if name_start >= 3 and folded[name_start - 3] == "%":
        tok3 = folded[name_start - 3 : name_start]
        if tok3 in _PARAM_QUERY_DELIMS:
            return (True, True)
        if tok3 in ("%20", "%09", "%0a", "%0d"):
            return (True, False)
    if name_start >= 5 and folded[name_start - 5] == "%":
        tok5 = folded[name_start - 5 : name_start]
        if tok5 in _PARAM_QUERY_DELIMS:
            return (True, True)
        if tok5 in ("%2520", "%2509", "%250a", "%250d"):
            return (True, False)
    return (False, False)


def _redact_params(text: str, folded: str) -> str:
    has_raw_eq = "=" in text
    has_pct = "%" in folded
    has_p1 = has_pct and "%3d" in folded
    has_p2 = has_pct and "%253d" in folded
    if not (has_raw_eq or has_p1 or has_p2):
        return text
    has_redacted = "redacted" in folded
    finders: list[tuple[_NeedleFinder, int, bool]] = []
    if has_raw_eq:
        finders.append((_NeedleFinder(text, "="), 1, False))
    if has_p1:
        finders.append((_NeedleFinder(folded, "%3d"), 3, True))
    if has_p2:
        finders.append((_NeedleFinder(folded, "%253d"), 5, True))
    out: list[str] = []
    last_emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        best_idx = -1
        eq_len = 0
        eq_is_pct = False
        for finder, dlen, is_pct in finders:
            idx = finder.find_from(pos)
            if idx != -1 and (best_idx == -1 or idx < best_idx):
                best_idx = idx
                eq_len = dlen
                eq_is_pct = is_pct
        if best_idx == -1:
            break
        val_start = best_idx + eq_len
        if best_idx == pos or text[best_idx - 1] not in _PARAM_NAME_LAST_CHARS:
            pos = val_start
            continue
        name_start = best_idx
        floor = max(0, best_idx - 96)
        while name_start > floor and folded[name_start - 1] in _PARAM_NAME_CHARS:
            name_start -= 1
        if name_start < pos or name_start == best_idx:
            pos = val_start
            continue
        name_lower = folded[name_start:best_idx]
        if not _is_secret_param_name(name_lower):
            pos = val_start
            continue
        valid_delim, is_query_delim = _param_delim_before(folded, name_start)
        if not valid_delim or (name_lower in _QUERY_ONLY_PARAMS and not is_query_delim):
            pos = val_start
            continue
        if val_start >= n:
            break
        # Quoted env/config assignment values (`DB_PASSWORD="..."`, `export TOKEN='...'`, JSON-escaped).
        if not eq_is_pct and (text.startswith('\\"', val_start) or text[val_start] in ('"', "'")):
            wrap = '\\"' if text.startswith('\\"', val_start) else text[val_start]
            wlen = len(wrap)
            q_end = _scan_quoted_end(text, val_start, wrap)
            nl = text.find("\n", val_start + wlen, q_end)
            if wrap == '\\"':
                has_close = q_end >= val_start + 4 and text[q_end - 2 : q_end] == '\\"'
            else:
                has_close = q_end > val_start + wlen and text[q_end - 1] == wrap
            if not has_close and nl != -1:
                q_end = nl
            raw_val = text[val_start + wlen : q_end - wlen] if has_close else text[val_start + wlen : q_end]
            if not raw_val or (has_close and raw_val == "[REDACTED]"):
                pos = q_end
                continue
            out.append(text[last_emit:val_start])
            out.append(f"{wrap}[REDACTED]{wrap}" if has_close else f"{wrap}[REDACTED]")
            last_emit = q_end
            pos = q_end
            continue
        i = val_start
        saw_redacted = False
        while i < n:
            ch = folded[i]
            if ch == "[":
                if has_redacted:
                    mlen = _redacted_marker_len(folded, i)
                    if mlen:
                        saw_redacted = True
                        i += mlen
                        continue
                mb = _LBRACK_RUN_RE.match(folded, i)
                i = mb.end() if mb is not None else i + 1
                continue
            if ch in "&;# \t\n\"')]}>,":
                break
            if eq_is_pct and ch == "%":
                if folded.startswith(("%26", "%3b", "%23", "%20", "%0a", "%0d", "%09"), i):
                    break
                if folded.startswith(("%2526", "%253b", "%2523", "%2520", "%250a", "%250d", "%2509"), i):
                    break
            i += 1
        if i == val_start:
            pos = val_start
            continue
        if not saw_redacted:
            val_folded = folded[val_start:i]
            if (
                val_folded in (r"\/\/", "%2f%2f", "%252f%252f")
                or (len(val_folded) >= 2 and not val_folded.strip("/"))
            ):
                saw_redacted = True
            elif has_redacted:
                sp_after = _skip_hws_or_pct_space(folded, i, n)
                if sp_after > i and _redacted_marker_len(folded, sp_after):
                    saw_redacted = True
        if saw_redacted:
            i = _scan_smuggled_tail_end(
                text,
                folded,
                i,
                allow_plain_at_delim=True,
                stop_chars="&;# \t\n\"')]}>,",
            )
        elif text[val_start:i] == "[REDACTED]":
            pos = i
            continue
        out.append(text[last_emit:val_start])
        out.append("[REDACTED]")
        last_emit = i
        pos = i
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _scan_cli_arg_token(text: str, start: int) -> tuple[int, str]:
    """Scan one CLI argument token (quoted or unquoted), returning (end_pos, raw_value)."""
    n = len(text)
    if start >= n:
        return (start, "")
    if text.startswith('\\"', start):
        q_end = _scan_quoted_end(text, start, '\\"')
        raw = text[start + 2 : q_end - 2] if q_end >= start + 4 else text[start + 2 : q_end]
        return (q_end, raw)
    if text[start] in ('"', "'"):
        wrap = text[start]
        q_end = _scan_quoted_end(text, start, wrap)
        has_close = q_end > start + 1 and text[q_end - 1] == wrap
        raw = text[start + 1 : q_end - 1] if has_close else text[start + 1 : q_end]
        return (q_end, raw)
    end = start
    while end < n and text[end] not in " \t\n\"';)]},":
        end += 1
    return (end, text[start:end])


def _is_cli_nonsecret_next(raw_tok: str) -> bool:
    if not raw_tok or raw_tok.startswith("-"):
        return True
    if ":" in raw_tok and raw_tok.partition(":")[0].lower() in _BENIGN_SCHEMES:
        return True
    return False


def _redact_cli_flags(text: str, folded: str) -> str:
    if "-" not in text:
        return text
    has_redacted = "redacted" in folded
    out: list[str] = []
    last_emit = 0
    pos = 0
    n = len(text)
    while pos < n:
        m = _CLI_FLAG_RE.search(text, pos)
        if m is None:
            break
        flag = m.group("flag")
        sep = m.group("sep") or ""
        if not sep and flag not in ("-u", "-U"):
            pos = m.end()
            continue
        val_start = m.end()
        if val_start >= n or text[val_start] in " \t\n":
            pos = val_start
            continue
        saw_redacted = False
        if text.startswith('\\"', val_start):
            q_end = _scan_quoted_end(text, val_start, '\\"')
            raw_val = text[val_start + 2 : q_end - 2] if q_end >= val_start + 4 else text[val_start + 2 : q_end]
            wrap = '\\"'
            has_close = q_end >= val_start + 4
        elif text[val_start] in ('"', "'"):
            wrap = text[val_start]
            q_end = _scan_quoted_end(text, val_start, wrap)
            has_close = q_end > val_start + 1 and text[q_end - 1] == wrap
            raw_val = text[val_start + 1 : q_end - 1] if has_close else text[val_start + 1 : q_end]
        else:
            wrap = ""
            has_close = False
            q_end = val_start
            while q_end < n:
                ch = text[q_end]
                if ch == "[":
                    if has_redacted:
                        mlen = _redacted_marker_len(folded, q_end)
                        if mlen:
                            saw_redacted = True
                            q_end += mlen
                            continue
                    while q_end < n and folded[q_end] == "[":
                        q_end += 1
                    continue
                if ch in " \t\n\"';)]},":
                    break
                q_end += 1
            raw_val = text[val_start:q_end]
        if not raw_val:
            pos = val_start
            continue
        force_user_redact = False
        if flag in _CLI_USER_FLAGS:
            # Handle spaced `curl -u user: pw`, `curl -u [REDACTED]: pw`, and `curl -u user : pw`.
            if not wrap and raw_val.endswith(":"):
                sp = q_end
                while sp < n and text[sp] in " \t":
                    sp += 1
                if sp > q_end and sp < n:
                    nxt_end, nxt_raw = _scan_cli_arg_token(text, sp)
                    if not _is_cli_nonsecret_next(nxt_raw):
                        q_end = nxt_end
                        force_user_redact = True
            else:
                sp = q_end
                while sp < n and text[sp] in " \t":
                    sp += 1
                if sp < n and text[sp] == ":" and not text.startswith("://", sp):
                    sp2 = sp + 1
                    while sp2 < n and text[sp2] in " \t":
                        sp2 += 1
                    q_end = sp + 1
                    force_user_redact = True
                    if sp2 < n:
                        nxt_end, nxt_raw = _scan_cli_arg_token(text, sp2)
                        if not _is_cli_nonsecret_next(nxt_raw):
                            q_end = nxt_end
            if not force_user_redact and ":" not in raw_val and "[redacted]" not in raw_val.lower():
                pos = q_end
                continue
        if not wrap:
            if not saw_redacted:
                val_folded = folded[val_start:q_end]
                if (
                    val_folded in (r"\/\/", "%2f%2f", "%252f%252f")
                    or (len(val_folded) >= 2 and not val_folded.strip("/"))
                ):
                    saw_redacted = True
                elif has_redacted:
                    sp_after = _skip_hws_or_pct_space(folded, q_end, n)
                    if sp_after > q_end and _redacted_marker_len(folded, sp_after):
                        saw_redacted = True
            if saw_redacted:
                q_end = _scan_smuggled_tail_end(
                    text,
                    folded,
                    q_end,
                    allow_plain_at_delim=False,
                    stop_chars=" \t\n\"',;)]}>&#",
                )
            elif not force_user_redact and text[val_start:q_end] == "[REDACTED]":
                pos = q_end
                continue
        elif has_close and not force_user_redact and raw_val == "[REDACTED]":
            pos = q_end
            continue
        out.append(text[last_emit:val_start])
        if wrap and not force_user_redact:
            out.append(f"{wrap}[REDACTED]{wrap}" if has_close else f"{wrap}[REDACTED]")
        else:
            out.append("[REDACTED]")
        last_emit = q_end
        pos = q_end
    if last_emit == 0:
        return text
    out.append(text[last_emit:])
    return "".join(out)


def _sanitize_diagnostic(text: str) -> str:
    """Linear O(N) idempotent sanitizer for diagnostic/error strings."""
    if not text:
        return ""
    s = _strip_controls_pre_fold(text)
    folded = s.translate(_ASCII_LOWER_TRANS)
    for stage in (
        _collapse_double_redacted,
        _redact_pem_der,
        _redact_headers_and_kv,
        _redact_standalone_schemes,
        _redact_nocolon_headers,
        _redact_uri_userinfo,
        _redact_bare_userinfo,
        _redact_params,
        _redact_cli_flags,
    ):
        updated = stage(s, folded)
        if updated is not s:
            s = updated
            folded = s.translate(_ASCII_LOWER_TRANS)
    if s.count(".") >= 2 and ("M" in s or "N" in s or "O" in s):
        updated = _DISCORD_TOKEN_RE.sub("[REDACTED]", s)
        if updated is not s:
            s = updated
            folded = s.translate(_ASCII_LOWER_TRANS)
    changed_tok = False
    for needles, pat in _TOKEN_PREFIX_SPECS:
        if any(tok in s for tok in needles):
            updated = pat.sub("[REDACTED]", s)
            if updated is not s:
                s = updated
                changed_tok = True
    if changed_tok:
        folded = s.translate(_ASCII_LOWER_TRANS)
    for needles, pat in _FOLDED_TOKEN_SPECS:
        if any(tok in folded for tok in needles):
            updated = pat.sub("[REDACTED]", s)
            if updated is not s:
                s = updated
                folded = s.translate(_ASCII_LOWER_TRANS)
    if "[[" in s and "]]" in s:
        s = _collapse_double_redacted(s, folded)
    return s.replace("\n", " ").replace("\t", " ")


def _fmt_diag(value: Any, *, repr_value: bool = False, limit: int = _MAX_DIAG_LEN) -> str:
    if type(value) is str:
        clean = _sanitize_diagnostic(value)
    elif type(value) is Path or isinstance(value, Path):
        clean = _sanitize_diagnostic(str(value))
    elif type(value) is bool or value is None:
        return repr(value) if repr_value else str(value)
    elif type(value) is int:
        try:
            clean = str(value)
        except ValueError:
            clean = f"<int {value.bit_length()}b>"
    elif type(value) is float:
        clean = repr(value)
    else:
        return f"<{type(value).__name__}>"
    if len(clean) > limit:
        clean = clean[:limit] + "..."
    return repr(clean) if repr_value else clean


def _has_disallowed_control(text: str) -> bool:
    """Reject ASCII controls (including tab/LF/CR), C1, and Unicode Cc/Cf/Cs/Zl/Zp."""
    if _DISALLOWED_CTRL_RE.search(text) is not None:
        return True
    if not text.isascii():
        for ch in text:
            if unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
                return True
    return False


def _has_parent_segment(raw_path: str) -> bool:
    return ".." in raw_path.replace("\\", "/").split("/")


def _check_container_bounds(obj: Any, *, label: str) -> None:
    """Iteratively reject cycles, non-exact dict/list containers, non-str keys, depth/node bombs."""
    if type(obj) is not dict:
        raise CatalogValidationError(f"{label}: must be a table")
    stack: list[tuple[Any, int, frozenset[int]]] = [(obj, 0, frozenset({id(obj)}))]
    nodes = 0
    while stack:
        cur, depth, ancestors = stack.pop()
        nodes += 1
        if nodes > _MAX_NODES:
            raise CatalogValidationError(f"{label}: exceeds maximum node count ({_MAX_NODES})")
        if depth > _MAX_DEPTH:
            raise CatalogValidationError(f"{label}: exceeds maximum nesting depth ({_MAX_DEPTH})")
        if type(cur) is dict:
            for k, v in cur.items():
                if type(k) is not str:
                    raise CatalogValidationError(f"{label}: table keys must be strings")
                if _has_disallowed_control(k):
                    raise CatalogValidationError(f"{label}: table key contains disallowed control characters")
                if isinstance(v, (dict, list)):
                    if type(v) not in (dict, list):
                        raise CatalogValidationError(f"{label}: non-standard container type refused")
                    vid = id(v)
                    if vid in ancestors:
                        raise CatalogValidationError(f"{label}: cyclic structure refused")
                    stack.append((v, depth + 1, ancestors | {vid}))
        elif type(cur) is list:
            for item in cur:
                if isinstance(item, (dict, list)):
                    if type(item) not in (dict, list):
                        raise CatalogValidationError(f"{label}: non-standard container type refused")
                    iid = id(item)
                    if iid in ancestors:
                        raise CatalogValidationError(f"{label}: cyclic structure refused")
                    stack.append((item, depth + 1, ancestors | {iid}))


def _validate_optional_str_field(
    row: dict[str, Any], *, field: str, label: str, require_nonempty: bool = False,
    allow_controls: bool = False,
) -> None:
    val = row.get(field)
    if val is None:
        return
    if type(val) is not str:
        raise CatalogValidationError(f"{label}.{field} must be a string")
    if require_nonempty and not val.strip():
        raise CatalogValidationError(f"{label}.{field} must be a non-empty string")
    if not allow_controls and _has_disallowed_control(val):
        raise CatalogValidationError(f"{label}.{field}: control characters refused")


def _validate_platforms(row: dict[str, Any], *, label: str) -> None:
    platforms = row.get("platforms")
    if platforms is None:
        return
    if type(platforms) is not list or not all(
        type(p) is str and p in ("mac", "linux") for p in platforms
    ):
        raise CatalogValidationError(f"{label}: platforms must be drawn from ['linux', 'mac']")


def _validate_choice_field(row: dict[str, Any], *, cls: str, label: str, noun: str) -> None:
    if "chosen" in row and type(row["chosen"]) is not bool:
        raise CatalogValidationError(f"{label}: chosen must be a boolean")
    if cls in CHOICE_CLASSES and "chosen" not in row:
        raise CatalogValidationError(f"{label}: class {_fmt_diag(cls, repr_value=True)} requires an explicit chosen boolean")
    if cls == "hard" and row.get("chosen") is False:
        raise CatalogValidationError(f"{label}: hard {noun} cannot set chosen=false")


def effective_schema_parts(legacy: dict[str, Any]) -> dict[str, Any]:
    """Inline catalog subtrees using only the bounded evaluator's keywords."""
    _check_container_bounds(legacy, label="legacy install schema")
    props = legacy.get("properties")
    if type(props) is not dict:
        raise CatalogValidationError("legacy install schema: properties must be a table")
    for req in ("install", "component", "login", "key"):
        if type(props.get(req)) is not dict:
            raise CatalogValidationError(f"legacy install schema: properties.{req} must be a table")
    install_props = props["install"].get("properties")
    if type(install_props) is not dict:
        raise CatalogValidationError("legacy install schema: properties.install.properties must be a table")
    key_items = props["key"].get("items")
    if type(key_items) is not dict:
        raise CatalogValidationError("legacy install schema: properties.key.items must be a table")
    key_props = key_items.get("properties")
    if type(key_props) is not dict or "name" not in key_props:
        raise CatalogValidationError("legacy install schema: key items must define properties.name")
    key_req = key_items.get("required", [])
    if type(key_req) is not list or any(type(item) is not str for item in key_req):
        raise CatalogValidationError("legacy install schema: key items required must be an array of strings")
    install = copy.deepcopy(props["install"])
    install["properties"].update({
        "component": copy.deepcopy(props["component"]),
        "login": copy.deepcopy(props["login"]),
    })
    key = copy.deepcopy(key_items)
    key["properties"].pop("name")
    key["required"] = [name for name in key.get("required", []) if name != "name"]
    return {"install": install, "keys": {"type": "object", "additionalProperties": key}}


def project_catalog(legacy: dict[str, Any]) -> dict[str, Any]:
    """Project already validated legacy rows, rejecting identities before mapping."""
    validate_catalog_semantics(legacy, path=Path("install catalog"))
    install = copy.deepcopy(legacy["install"]) if legacy.get("install") is not None else {}
    for key in ("component", "login"):
        if key in legacy and legacy[key] is not None:
            install[key] = copy.deepcopy(legacy[key])
    key_rows = legacy["key"] if legacy.get("key") is not None else []
    keys = {
        row["name"]: copy.deepcopy({k: v for k, v in row.items() if k != "name"})
        for row in key_rows
    }
    return {"install": install, "keys": keys}


def catalog_from_effective(data: dict[str, Any]) -> dict[str, Any]:
    """Adapt effective metadata to existing Catalog consumers without new authority."""
    _check_container_bounds(data, label="effective catalog")
    out: dict[str, Any] = {"schema_version": 1}
    if "install" in data:
        install = data["install"]
        if type(install) is not dict:
            raise CatalogValidationError("install must be a table")
        for key in ("component", "login"):
            if key in install:
                out[key] = copy.deepcopy(install[key])
        jobs = {key: copy.deepcopy(install[key]) for key in ("jobs", "retired_jobs") if key in install}
        if jobs:
            out["install"] = jobs
    if "keys" in data:
        keys = data["keys"]
        if type(keys) is not dict:
            raise CatalogValidationError("keys must be a table")
        rows = []
        for name, metadata in keys.items():
            if (
                type(name) is not str or not name or name != name.strip()
                or _has_disallowed_control(name) or type(metadata) is not dict
            ):
                raise CatalogValidationError("keys identities must name metadata tables")
            if "name" in metadata:
                raise CatalogValidationError("keys metadata must not override its table identity")
            rows.append({"name": name, **copy.deepcopy(metadata)})
        if rows:
            out["key"] = rows
    return out


def validate_effective_catalog(data: dict[str, Any], *, path: Path) -> None:
    """Validate any provided domain without requiring unrelated missing domains."""
    validate_catalog_semantics(catalog_from_effective(data), path=path, require_components=False)


def _reject_duplicate_ids(rows: list[dict[str, Any]], *, key: str, label: str) -> None:
    seen: dict[str, int] = {}
    for i, row in enumerate(rows):
        if type(row) is not dict:
            raise CatalogValidationError(f"{label}[{i}]: must be a table")
        name = row.get(key)
        if type(name) is not str or not name or name != name.strip():
            raise CatalogValidationError(f"{label}[{i}]: missing {key}")
        if _has_disallowed_control(name):
            raise CatalogValidationError(f"{label}[{i}]: {key} contains disallowed control characters")
        if name in seen:
            raise CatalogValidationError(
                f"{label}: duplicate {key} {_fmt_diag(name, repr_value=True)} (entries {seen[name]} and {i})"
            )
        seen[name] = i


def _validate_argv_field(
    row: dict[str, Any],
    *,
    field: str,
    path: Path,
    index: int,
    row_kind: str = "component",
    row_id_key: str = "id",
) -> None:
    val = row.get(field)
    if val is None:
        return
    label = f"{_fmt_diag(path)}: {row_kind}[{index}] {row_id_key}={_fmt_diag(row.get(row_id_key), repr_value=True)}"
    if type(val) is not list or not val:
        raise CatalogValidationError(f"{label}: {field} must be a non-empty array of strings")
    for j, part in enumerate(val):
        if type(part) is not str or not part:
            raise CatalogValidationError(f"{label}.{field}[{j}] must be a non-empty string")
        if _has_disallowed_control(part):
            raise CatalogValidationError(f"{label}.{field}[{j}]: control characters refused")


def _validate_probe_output_fields(row: dict[str, Any], *, path: Path, index: int) -> None:
    """``probe_warn_exit`` (nonzero exit ints) needs ``probe_summary_re`` (a regex); both need a probe_argv."""
    label = f"{_fmt_diag(path)}: component[{index}] id={_fmt_diag(row.get('id'), repr_value=True)}"
    warn = row.get("probe_warn_exit")
    summary = row.get("probe_summary_re")
    if warn is not None:
        if (
            type(warn) is not list or not warn
            or any(type(x) is not int or not 1 <= x <= 255 for x in warn)
        ):
            raise CatalogValidationError(
                f"{label}: probe_warn_exit must be a non-empty array of exit codes 1-255"
            )
    if summary is not None:
        if type(summary) is not str or not summary:
            raise CatalogValidationError(f"{label}: probe_summary_re must be a non-empty string")
        if len(summary) > _MAX_PROBE_SUMMARY_RE_LEN:
            raise CatalogValidationError(
                f"{label}: probe_summary_re exceeds maximum length ({_MAX_PROBE_SUMMARY_RE_LEN})"
            )
        if _has_disallowed_control(summary):
            raise CatalogValidationError(f"{label}: probe_summary_re: control characters refused")
        try:
            re.compile(summary)
        except re.error as e:
            raise CatalogValidationError(
                f"{label}: probe_summary_re is not a valid regex: {_fmt_diag(str(e))}"
            ) from None
    if warn is not None and summary is None:
        raise CatalogValidationError(
            f"{label}: probe_warn_exit requires probe_summary_re "
            "(an advisory exit needs the tool's own summary line as evidence)"
        )
    if (warn is not None or summary is not None) and not row.get("probe_argv"):
        raise CatalogValidationError(
            f"{label}: probe_warn_exit / probe_summary_re require probe_argv"
        )


def _validate_probe_timeout(row: dict[str, Any], *, path: Path, index: int) -> None:
    """``probe_timeout_s`` (optional): a positive finite number of seconds for this row's probes."""
    if "probe_timeout_s" not in row:
        return
    val = row["probe_timeout_s"]
    label = f"{_fmt_diag(path)}: component[{index}] id={_fmt_diag(row.get('id'), repr_value=True)}"
    val_type = type(val)
    if val_type is int:
        valid = 0 < val <= MAX_PROBE_TIMEOUT_S
    elif val_type is float:
        valid = math.isfinite(val) and 0 < val <= MAX_PROBE_TIMEOUT_S
    else:
        valid = False
    if not valid:
        raise CatalogValidationError(
            f"{label}: probe_timeout_s must be a positive number of seconds "
            f"(at most {MAX_PROBE_TIMEOUT_S}), got {_fmt_diag(val, repr_value=True)}"
        )


def validate_catalog_semantics(
    data: dict[str, Any], *, path: Path, require_components: bool = True,
) -> None:
    path_diag = _fmt_diag(path)
    _check_container_bounds(data, label=path_diag)
    if "component" not in data:
        if require_components:
            raise CatalogValidationError(f"{path_diag}: component array is required and must be non-empty")
        components: list[dict[str, Any]] = []
    else:
        raw_components = data["component"]
        if type(raw_components) is not list or not raw_components:
            raise CatalogValidationError(f"{path_diag}: component array is required and must be non-empty")
        components = raw_components
    _reject_duplicate_ids(components, key="id", label=f"{path_diag} component")
    for i, row in enumerate(components):
        label = f"{path_diag}: component[{i}] id={_fmt_diag(row.get('id'), repr_value=True)}"
        cls = row.get("class")
        if type(cls) is not str or cls not in COMPONENT_CLASSES:
            raise CatalogValidationError(
                f"{label}: class must be one of {sorted(COMPONENT_CLASSES)}, got {_fmt_diag(cls, repr_value=True)}"
            )
        _validate_choice_field(row, cls=cls, label=label, noun="components")
        for field in ("install", "update", "probe", "summary", "source", "presence", "notes"):
            # component.summary may carry newlines or legacy escapes; display callers sanitize via _printable.
            _validate_optional_str_field(
                row, field=field, label=f"{path_diag}: component[{i}]",
                allow_controls=(field == "summary"),
            )
        _validate_platforms(row, label=label)
        _validate_argv_field(row, field="install_argv", path=path, index=i)
        _validate_argv_field(row, field="update_argv", path=path, index=i)
        _validate_argv_field(row, field="probe_argv", path=path, index=i)
        _validate_argv_field(row, field="system_argv", path=path, index=i)
        _validate_argv_field(row, field="system_argv_darwin", path=path, index=i)
        _validate_argv_field(row, field="system_argv_arch", path=path, index=i)
        _validate_probe_output_fields(row, path=path, index=i)
        _validate_probe_timeout(row, path=path, index=i)
        ns = row.get("needs_system")
        if ns is not None and type(ns) is not bool:
            raise CatalogValidationError(f"{label}: needs_system must be a boolean")
        if (row.get("system_argv") or row.get("system_argv_darwin") or row.get("system_argv_arch")) and not ns:
            raise CatalogValidationError(
                f"{label}: system_argv / system_argv_darwin / system_argv_arch require needs_system=true"
            )
        pp = row.get("paseo_plugin")
        if pp is not None:
            if type(pp) is not str or not pp.strip() or _has_disallowed_control(pp):
                raise CatalogValidationError(
                    f"{label}: paseo_plugin must be a non-empty string plugin id"
                )
            if row.get("install_argv"):
                raise CatalogValidationError(
                    f"{label}: paseo_plugin observe-only rows must not set install_argv "
                    "(doctor/apply never install or enable)"
                )
    if "key" in data and data["key"] is not None:
        keys = data["key"]
        if type(keys) is not list:
            raise CatalogValidationError(f"{path_diag}: key must be an array of tables")
        _reject_duplicate_ids(keys, key="name", label=f"{path_diag} key")
        for i, row in enumerate(keys):
            key_label = f"{path_diag}: key[{i}]"
            _validate_argv_field(
                row,
                field="verify_argv",
                path=path,
                index=i,
                row_kind="key",
                row_id_key="name",
            )
            comps = row.get("components")
            if comps is not None:
                if type(comps) is not list or any(
                    type(item) is not str or _has_disallowed_control(item) for item in comps
                ):
                    raise CatalogValidationError(f"{key_label}.components must be an array of strings")
            for field in ("create_url", "verify", "expiry", "notes"):
                _validate_optional_str_field(row, field=field, label=key_label)
    if "login" in data and data["login"] is not None:
        logins = data["login"]
        if type(logins) is not list:
            raise CatalogValidationError(f"{path_diag}: login must be an array of tables")
        _reject_duplicate_ids(logins, key="id", label=f"{path_diag} login")
        for i, row in enumerate(logins):
            login_label = f"{path_diag}: login[{i}]"
            for field in ("summary", "command", "notes"):
                _validate_optional_str_field(row, field=field, label=login_label)
    _validate_install_jobs(data, path=path)


def _validate_relative_plist(plist: Any, *, label: str) -> None:
    if (
        type(plist) is not str or not plist.strip() or plist != plist.strip()
        or _has_disallowed_control(plist)
        or plist.startswith(("/", "\\", "~"))
        or (len(plist) >= 2 and plist[1] == ":" and plist[0].isascii() and plist[0].isalpha())
        or _has_parent_segment(plist)
    ):
        raise CatalogValidationError(f"{label}: plist must be a relative path without ..")


def _validate_install_jobs(data: dict[str, Any], *, path: Path) -> None:
    path_diag = _fmt_diag(path)
    install = data.get("install")
    if install is None:
        return
    if type(install) is not dict:
        raise CatalogValidationError(f"{path_diag}: install must be a table")
    jobs: list[dict[str, Any]] = []
    if "jobs" in install and install["jobs"] is not None:
        raw_jobs = install["jobs"]
        if type(raw_jobs) is not list:
            raise CatalogValidationError(f"{path_diag}: install.jobs must be an array of tables")
        jobs = raw_jobs
    retired: list[dict[str, Any]] = []
    if "retired_jobs" in install and install["retired_jobs"] is not None:
        raw_retired = install["retired_jobs"]
        if type(raw_retired) is not list:
            raise CatalogValidationError(f"{path_diag}: install.retired_jobs must be an array of tables")
        retired = raw_retired
    if jobs:
        _reject_duplicate_ids(jobs, key="name", label=f"{path_diag} install.jobs")
    if retired:
        _reject_duplicate_ids(retired, key="name", label=f"{path_diag} install.retired_jobs")
    for i, row in enumerate(jobs):
        name = row.get("name")
        label = f"{path_diag}: install.jobs[{i}] name={_fmt_diag(name, repr_value=True)}"
        kind = row.get("kind")
        if type(kind) is not str or kind not in JOB_KINDS:
            raise CatalogValidationError(
                f"{label}: kind must be one of {sorted(JOB_KINDS)}, got {_fmt_diag(kind, repr_value=True)}"
            )
        owner = row.get("owner")
        if type(owner) is not str or not owner.strip() or _has_disallowed_control(owner):
            raise CatalogValidationError(f"{label}: owner required")
        cls = row.get("class")
        if type(cls) is not str or cls not in JOB_CLASSES:
            raise CatalogValidationError(
                f"{label}: class must be one of {sorted(JOB_CLASSES)}, got {_fmt_diag(cls, repr_value=True)}"
            )
        _validate_choice_field(row, cls=cls, label=label, noun="jobs")
        job_label = row.get("label")
        if job_label is not None and (
            type(job_label) is not str or not job_label.strip() or _has_disallowed_control(job_label)
        ):
            raise CatalogValidationError(f"{label}: label must be a non-empty string")
        for field in ("schedule", "command", "notes"):
            _validate_optional_str_field(row, field=field, label=label)
        _validate_platforms(row, label=label)
        if kind == "paseo":
            mode = row.get("mode")
            if type(mode) is not str or mode not in PASEO_MODES:
                raise CatalogValidationError(
                    f"{label}: paseo jobs require mode in {sorted(PASEO_MODES)}, got {_fmt_diag(mode, repr_value=True)}"
                )
            if job_label is None:
                raise CatalogValidationError(f"{label}: paseo jobs require label")
            for key in ("timezone", "provider", "cwd", "prompt"):
                val = row.get(key)
                if val is None:
                    continue
                if type(val) is not str or not val.strip() or _has_disallowed_control(val):
                    raise CatalogValidationError(
                        f"{label}: paseo {key} must be a non-empty string when set"
                    )
                if key == "cwd" and _has_parent_segment(val):
                    raise CatalogValidationError(f"{label}: paseo cwd must not contain ..")
        if kind == "ade-sched" and "plist" in row and row["plist"] is not None:
            _validate_relative_plist(row["plist"], label=label)
        sets = row.get("set")
        if sets is not None:
            if type(sets) is not list or not sets:
                raise CatalogValidationError(f"{label}: set must be a non-empty string array")
            for j, item in enumerate(sets):
                if type(item) is not str or _has_disallowed_control(item) or "=" not in item:
                    raise CatalogValidationError(f"{label}: set[{j}] must be KEY=VALUE")
                eq_key, _, _ = item.partition("=")
                if not eq_key or not eq_key.strip():
                    raise CatalogValidationError(f"{label}: set[{j}] must be KEY=VALUE")
    for i, row in enumerate(retired):
        label = f"{path_diag}: install.retired_jobs[{i}] name={_fmt_diag(row.get('name'), repr_value=True)}"
        kind = row.get("kind")
        if type(kind) is not str or kind not in JOB_KINDS:
            raise CatalogValidationError(
                f"{label}: kind must be one of {sorted(JOB_KINDS)}, got {_fmt_diag(kind, repr_value=True)}"
            )
        owner = row.get("owner")
        if type(owner) is not str or not owner.strip() or _has_disallowed_control(owner):
            raise CatalogValidationError(f"{label}: owner required")
        job_label = row.get("label")
        if type(job_label) is not str or not job_label.strip() or _has_disallowed_control(job_label):
            raise CatalogValidationError(f"{label}: label required")
        _validate_optional_str_field(row, field="notes", label=label)
