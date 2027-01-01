"""Offline #1268 predictor. It only writes a shadow plan; never runs pytest."""
from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import math
import os
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
POLICY = SCRIPTS / "pytest-shadow-policy.json"
SPEC = importlib.util.spec_from_file_location("shadow_evidence", SCRIPTS / "pytest-shadow-evidence.py")
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)
MAX_DIFF = 128 * 1024
MAX_BLOB = 128 * 1024
MAX_POLICY = 64 * 1024
MAX_SOURCE_BYTES = 1024 * 1024
MAX_CHANGES = 64
MAX_EDITED_LINES = 12
MAX_PATH_LEN = 512
MAX_POLICY_ENTRY_LEN = 256
MAX_JSON_DEPTH = 32
MAX_JSON_INT_DIGITS = 128
MAX_STDERR = 4096
MAX_DIAG = 2048
MAX_READ_CHUNK = 65536
RAW = re.compile(rb":([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) ([A-Z][0-9]{0,3})")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
BETWEEN_WORDS = re.compile(r"(?<=[A-Za-z]) {2,}(?=[A-Za-z])")
SAFE_SKILL = re.compile(r"skills/[a-z0-9-]+/SKILL\.md")
SAFE_TEST = re.compile(r"tests/test_[a-z0-9_]+\.py")
HEX40_RE = re.compile(r"[0-9a-f]{40}")
SAFE_REASON = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
CTRL_PATH_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
BIDI_OR_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
TOOL_ERRORS = (OSError, UnicodeError, ValueError, RecursionError, subprocess.SubprocessError)


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACT = _join("[RED", "ACTED]")
_REDACT_TOK = _join(r"\[{1,8}RED", r"ACTED\]{1,8}")
_REDACT_WORD_RE = re.compile(_join("RED", "ACTED"), re.IGNORECASE)
_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c|$)"
    r"|(?:\x1b[P^_X]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c|$)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[()*+\-./%#][0-~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x1b"
)
_ZW_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+")
_CTRL_KEEP_LF_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]+")
_KEY_BEGIN_RE = re.compile(
    _join(r"-{5}", "BEG", r"IN(?: [A-Z0-9_-]{1,32})? ", "PRIV", "ATE ", "KEY", r"(?: BLOCK)?-{5}")
)
_KEY_END_RE = re.compile(
    _join(r"-{5}", "EN", r"D(?: [A-Z0-9_-]{1,32})? ", "PRIV", "ATE ", "KEY", r"(?: BLOCK)?-{5}")
)
_PPK_HEADER_RE = re.compile(_join("PuTTY-User-", "Key-File", r"(?:-\d+)?:"))
_PPK_END_RE = re.compile(_join("Private-", r"MAC:[^\n]*"))
_PPK_TAIL_RE = re.compile(
    _join(r"(?:", "Private-", "Lines|", "Private-", r"MAC)[ \t]*:[ \t]*\S+(?:\n[A-Za-z0-9+/=]{8,})*")
)
_ENC_SLASH = r"(?:/|%2[fF]|%252[fF])"
_ENC_COLON = r"(?::|%3[aA]|%253[aA])"
_ENC_AT = r"(?:@|%40|%2540)"
_ENC_SEP = _join(_ENC_COLON, _ENC_SLASH, _ENC_SLASH)
_ENC_EQ = r"(?:=|%3[dD]|%253[dD])"
_ENC_WS = r"(?:[ \t]|%20|%2520)"
_ENC_LBR = r"(?:\[|%5[bB]|%255[bB])"
_ENC_RBR = r"(?:\]|%5[dD]|%255[dD])"
_ENC_REDACT = _join(_ENC_LBR, r"{1,8}RED", "ACTED", _ENC_RBR, r"{1,8}")
_ENC_REDACT_RE = re.compile(_ENC_REDACT, re.IGNORECASE)
_WEBHOOK_RE = re.compile(
    _join(
        r"(https?", _ENC_SEP, r"(?:",
        "hooks\\.", "slack(?:-gov)?\\.com", _ENC_SLASH, "services", _ENC_SLASH,
        r"|(?:ptb\.|canary\.)?dis", "cord(?:app)?\\.com", _ENC_SLASH, "api",
        "(?:", _ENC_SLASH, r"v\d+)?", _ENC_SLASH, "webhooks", _ENC_SLASH,
        r"|[^\s/'\"<>()\[\]{},;]+\.web", "hook\\.office\\.com", _ENC_SLASH, "webhookb2", _ENC_SLASH,
        r"|out", "look\\.office\\.com", _ENC_SLASH, "webhook", _ENC_SLASH,
        r"))[^\s'\"<>()\[\]{},;]+"
    ),
    re.IGNORECASE,
)
_SCHEME_SEP_RE = re.compile(_join(r"([A-Za-z][A-Za-z0-9+.-]{0,31})(", _ENC_SEP, r")"))
_AT_RE = re.compile(_ENC_AT)
_COLON_RE = re.compile(_ENC_COLON)
_SLASH_RE = re.compile(_ENC_SLASH)
_Q_HASH_RE = re.compile(r"[?#]|%3[fF]|%253[fF]|%23|%2523")
_SEG_SPLIT_RE = re.compile(r"""[\s"'<>(){},;&]""")
_SPACED_REDACTED_AT_RE = re.compile(
    _join(
        r"(", _ENC_REDACT, r")", _ENC_WS, r"+(?:(?!", _ENC_AT, r"|/|%2[fF]|%252[fF]|\?|#|%3[fF]|%253[fF]|%23|%2523|\s)\S)+(",
        _ENC_AT, r")"
    )
)
_BARE_SKIP_USERS = frozenset({
    "mailto", "tel", "sip", "sips", "xmpp", "news", "urn", "file",
    "email", "from", "to", "cc", "bcc", "reply-to", "author", "contact",
})
_SMUGGLE_STOP = (
    r"(?!(?:(?:ok|failed|error|invalid|expired|missing|denied|rejected|unauthorized|"
    r"forbidden|timeout|returned|received|for|from|with|on|in|at|line|file|not|is|was)"
    r"(?=[\s,;)'\"}\]]|%(?:20|2520|26|2526|23|2523|3[bB]|253[bB])|$)|(?:https?|ftp|ssh)://))"
)
_HDR_SMUGGLE_CHUNK = r"(?:[^\s,;)'\"}\]\\]+|\\(?!\"))+"
_PARAM_VAL_CHUNK = r"(?:[^\s&;#)'\"}\],%\\]+|%(?!26|2526|23|2523|3[bB]|253[bB])|\\(?!\"))+"
_PARAM_SMUGGLE_CHUNK = r"(?:[^\s&;#)'\"}\],%\\]+|%(?!20|2520|26|2526|23|2523|3[bB]|253[bB])|\\(?!\"))+"
_SLASH_SMUGGLE_CHUNK = r"(?:[^\s?#&,;)'\"}\]%\\]+|%(?!20|2520|26|2526|23|2523|3[bB]|253[bB])|\\(?!\"))+"
_HDR_SMUGGLE_TAIL = _join(
    r"(?:", _REDACT_TOK,
    r"|[ \t]+(?:(?://[ \t]*)?", _REDACT_TOK, r"|", _SMUGGLE_STOP, _HDR_SMUGGLE_CHUNK, r"))*"
)
_HDR_SMUGGLE_VAL = _join(r"(?://[ \t]*)?", _REDACT_TOK, _HDR_SMUGGLE_TAIL)
_ENC_SMUGGLE_TAIL = _join(
    r"(?:", _ENC_REDACT,
    r"|", _ENC_WS, r"+(?:(?:", _ENC_SLASH, _ENC_SLASH, _ENC_WS, r"*)?", _ENC_REDACT,
    r"|", _SMUGGLE_STOP, _PARAM_SMUGGLE_CHUNK, r"))*"
)
_ENC_SMUGGLE_VAL = _join(r"(?:", _ENC_SLASH, _ENC_SLASH, _ENC_WS, r"*)?", _ENC_REDACT, _ENC_SMUGGLE_TAIL)
_ENC_SMUGGLE_EQ_VAL = _join(_ENC_WS, r"*", _ENC_SMUGGLE_VAL)
_SLASH_SMUGGLE_TAIL = _join(
    r"(?:", _ENC_REDACT,
    r"|", _ENC_WS, r"+(?:(?:", _ENC_SLASH, _ENC_SLASH, _ENC_WS, r"*)?", _ENC_REDACT,
    r"|", _SMUGGLE_STOP, _SLASH_SMUGGLE_CHUNK, r"))*"
)
_HDR_ENC_SMUGGLE_CHUNK = r"(?:[^\s,;)'\"}\]%\\]+|%(?!20|2520|26|2526|23|2523|3[bB]|253[bB])|\\(?!\"))+"
_HDR_ENC_SMUGGLE_TAIL = _join(
    r"(?:", _ENC_REDACT,
    r"|", _ENC_WS, r"+(?:(?:", _ENC_SLASH, _ENC_SLASH, _ENC_WS, r"*)?", _ENC_REDACT,
    r"|", _SMUGGLE_STOP, _HDR_ENC_SMUGGLE_CHUNK, r"))*"
)
_HDR_ENC_SMUGGLE_VAL = _join(r"(?:", _ENC_SLASH, _ENC_SLASH, _ENC_WS, r"*)?", _ENC_REDACT, _HDR_ENC_SMUGGLE_TAIL)
_DIGEST_PARAM = _join(r"[A-Za-z][A-Za-z0-9_-]*[ \t]*=[ \t]*(?:\"[^\"\n]*\"|[^\s,\"\n]+)")
_DIGEST_RE = re.compile(
    _join(
        r"\b(Dig", r"est)([ \t]+)(?:",
        _DIGEST_PARAM, r"(?:[ \t]*,[ \t]*", _DIGEST_PARAM, r")*",
        r"|", _REDACT_TOK, r"(?:", _REDACT_TOK, r"|\"[^\"\n]*\"|[ \t]+(?:", _REDACT_TOK, r"|", _DIGEST_PARAM, r"|\"[^\"\n]*\"|", _SMUGGLE_STOP, r"[^\s,\"\n]+))*)"
    ),
    re.IGNORECASE,
)
_AUTH_HEADER_NAMES = _join(r"(?:Proxy-)?Authori", "zation")
_COOKIE_HEADER_NAMES = _join(r"(?:Set-)?Coo", "kie")
_AUTH_SCHEME_NAMES = _join(
    "(?:", "Bea", "rer|", "To", "ken|", "Ba", "sic|", "Dig", "est|",
    "OA", "uth|", "NT", "LM|", "Nego", "tiate|", "Api", "Key)"
)
_BENIGN_HEADER_WORDS = (
    r"(?:header|missing|required|invalid|empty|unset|is|was|not|value|"
    r"configured|provided|found|must|should|cannot|failed|error|denied|expired|check|needed)\b"
)
_AUTH_HEADER_COLON_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", _AUTH_HEADER_NAMES, r")((?:[ \t]*", _ENC_COLON, r"|[ \t]*=)", _ENC_WS, r"*)",
        r"(?:(", _AUTH_SCHEME_NAMES, r")(", _ENC_WS, r"+)(?:", _HDR_ENC_SMUGGLE_VAL, r"|", _HDR_ENC_SMUGGLE_CHUNK, r")",
        r"|", _HDR_ENC_SMUGGLE_VAL,
        r"|", _HDR_ENC_SMUGGLE_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_AUTH_HEADER_NOCOLON_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", _AUTH_HEADER_NAMES, r")([ \t]+)(?:",
        r"(", _AUTH_SCHEME_NAMES, r")([ \t]+)(?:", _HDR_SMUGGLE_VAL, r"|", _HDR_SMUGGLE_CHUNK, r")",
        r"|", _HDR_SMUGGLE_VAL,
        r"|(?!", _BENIGN_HEADER_WORDS, r")", _HDR_SMUGGLE_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_COOKIE_HEADER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", _COOKIE_HEADER_NAMES, r")",
        r"(?:([ \t]*:[ \t]*)[^\n]+|([ \t]+)(?:[A-Za-z0-9_.-]+=[^\n]+|", _HDR_SMUGGLE_VAL, r"))"
    ),
    re.IGNORECASE,
)
_API_KEY_NAMES = _join(
    "(?:",
    "X-API-", "Key|", "API-", "Key|",
    "X-Auth-", "Token|", "X-Access-", "Token|", "X-Refresh-", "Token|", "X-ID-", "Token|",
    "X-Session-", "Token|", "X-Session-", "Id|", "X-CSRF-", "Token|", "X-XSRF-", "Token|",
    "X-Secret-", "Key|", "X-Secret-", "Token|", "X-Private-", "Token|", "Private-", "Token|",
    "X-GitHub-", "Token|", "X-GitLab-", "Token|", "X-Stripe-", "Signature|",
    "X-Amz-Security-", "Token|", "X-Amz-", "Signature|", "X-Amz-", "Credential|",
    "X-Goog-Api-", "Key|", "X-Goog-", "Signature|",
    "X-Functions-", "Key|", "X-Master-", "Key|", "X-App-", "Key|",
    "Ocp-Apim-Subscription-", "Key|", "X-Vault-", "Token|", "X-Nomad-", "Token|", "X-Consul-", "Token",
    ")"
)
_API_KEY_COLON_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", _API_KEY_NAMES, r")([ \t]*[:=][ \t]*)(?:",
        _HDR_SMUGGLE_VAL, r"|\"[^\"\n]*\"|'[^'\n]*'|", _HDR_SMUGGLE_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_API_KEY_NOCOLON_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", _API_KEY_NAMES, r")([ \t]+)(?:",
        _HDR_SMUGGLE_VAL, r"|(?!", _BENIGN_HEADER_WORDS, r")", _HDR_SMUGGLE_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_BEARER_PROSE_STOP = (
    r"(?!(?:of|is|was|are|were|has|had|can|may|must|should|will|would|could|not|no|"
    r"for|from|with|to|in|on|at|by|as|or|and|but|the|a|an|that|this|header|scheme|"
    r"missing|required|invalid|empty|unset|expired|denied|failed|error|check|needed|"
    r"provided|found|configured|present|absent|enabled|disabled)\b(?![./+=:@-]))"
)
_BEARER_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", "Bea", "rer|", "OA", "uth|", "Api", "Key",
        r")(", _ENC_WS, r"+)(?:", _HDR_ENC_SMUGGLE_VAL, r"|", _BEARER_PROSE_STOP, _HDR_ENC_SMUGGLE_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_TOKEN_BASIC_CS_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", "(?i:", "To", "ken|", "Ba", "sic)",
        r")(", _ENC_WS, r"+)(?:",
        _HDR_ENC_SMUGGLE_VAL,
        r"|(?=[A-Za-z0-9+/=._-]*[0-9+/=._-])[A-Za-z0-9+/=._-]{6,}",
        r"|(?=[A-Za-z0-9+/=._-]*[A-Z])(?=[A-Za-z0-9+/=._-]*[a-z])[A-Za-z0-9+/=._-]{6,}",
        r"|[A-Z0-9+/=]{12,})"
    )
)
_CLI_FLAG_NAMES = _join(
    "(?:",
    "--", "access-token|", "--", "auth-token|", "--", "api-key|", "--", "apikey|",
    "--", "client-secret|", "--", "private-key|", "--", "refresh-token|", "--", "id-token|",
    "--", "session-token|", "--", "pass", "word|", "--", "pass", "wd|", "--", "pass|",
    "--", "pwd|", "--", "sec", "ret|", "--", "bea", "rer|", "--", "to", "ken|",
    "--", "auth|", "--", "coo", "kie|", "--", "proxy-user|", "--", "user",
    ")"
)
_CLI_FLAG_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(", _CLI_FLAG_NAMES, r")",
        r"(?:(", _ENC_EQ, r")(?:", _ENC_SMUGGLE_EQ_VAL, r"|\"[^\"\n]*\"|'[^'\n]*'|", _PARAM_VAL_CHUNK, r")",
        r"|([ \t]+)(?:", _ENC_SMUGGLE_VAL, r"|\"[^\"\n]*\"|'[^'\n]*'|(?!-)", _PARAM_VAL_CHUNK, r"))"
    ),
    re.IGNORECASE,
)
_CLI_FLAG_U_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_-])(-[uU])([ \t]*)(?:",
        r"\"(?:[^\"\n:]*:[^\"\n]*|", _REDACT_TOK, r"[^\"\n]*)\"",
        r"|'(?:[^'\n:]*:[^'\n]*|", _REDACT_TOK, r"[^'\n]*)'",
        r"|[^\s\"'&:;|)]+", _ENC_COLON, r"(?:", _ENC_SMUGGLE_VAL, r"|[^\s\"'&;)|]+)",
        r"|", _ENC_SMUGGLE_VAL, r")"
    )
)
_STRONG_PARAM_NAMES = _join(
    "(?:",
    "access_", "token|access-", "token|",
    "auth_", "token|auth-", "token|authori", "zation|",
    "api_", "key|api-", "key|api", "key|",
    "client_", "secret|client-", "secret|",
    "id_", "token|id-", "token|",
    "private_", "key|private-", "key|private_", "token|",
    "refresh_", "token|refresh-", "token|",
    "oauth_", "token|session_", "token|session-", "token|",
    "pass", "word|pass", "wd|pass", "phrase|pwd|",
    "sec", "ret|cred", "entials?|sig", "nature|",
    "bea", "rer|to", "ken|coo", "kie|set-", "cookie|sas",
    ")"
)
_STRICT_PARAM_NAMES = _join(
    "(?:",
    "session_", "id|session-", "id|session", "id|session|",
    "pass|auth|key|code|jwt|pat|sig|",
    "x-amz-", "credential|x-amz-security-", "token|x-amz-", "signature|",
    "x-goog-", "credential|x-goog-", "signature|",
    "aws_access_key_", "id|aws_secret_access_", "key|aws_session_", "token|",
    "sharedaccess", "signature|csrf", "token|csrf|xsrf",
    ")"
)
_PARAM_NAME_BOUNDARY = _join(
    r"(?:(?:(?<![A-Za-z0-9_])|(?<=_)|(?<=-))", _STRONG_PARAM_NAMES,
    r"|(?<![A-Za-z0-9_])", _STRICT_PARAM_NAMES, r")"
)
_PARAM_SECRET_RAW_RE = re.compile(
    _join(
        r"(", _PARAM_NAME_BOUNDARY, r")=(?:",
        _ENC_SMUGGLE_EQ_VAL,
        r"|[ \t]+", _PARAM_VAL_CHUNK,
        r"|", _PARAM_VAL_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_PARAM_NAME_ENC_BOUNDARY = _join(
    r"(?:(?:(?<![A-Za-z0-9_])|(?<=_)|(?<=-)|(?<=%26)|(?<=%3[fF])|(?<=%3[bB])|(?<=%2[fF])",
    r"|(?<=%2526)|(?<=%253[fF])|(?<=%253[bB])|(?<=%252[fF]))", _STRONG_PARAM_NAMES,
    r"|(?:(?<![A-Za-z0-9_])|(?<=%26)|(?<=%3[fF])|(?<=%3[bB])|(?<=%2[fF])",
    r"|(?<=%2526)|(?<=%253[fF])|(?<=%253[bB])|(?<=%252[fF]))", _STRICT_PARAM_NAMES, r")"
)
_PARAM_SECRET_RE = re.compile(
    _join(
        r"(", _PARAM_NAME_ENC_BOUNDARY, r")(", _ENC_EQ, r")(?:",
        _ENC_SMUGGLE_EQ_VAL,
        r"|", _ENC_WS, r"+", _PARAM_VAL_CHUNK,
        r"|", _PARAM_VAL_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_KV_STRONG_NAMES = _join(
    "(?:",
    "access_", "token|access-", "token|auth_", "token|auth-", "token|",
    "api_", "key|api-", "key|api", "key|",
    "client_", "secret|client-", "secret|id_", "token|id-", "token|",
    "private_", "key|private-", "key|private_", "token|",
    "refresh_", "token|refresh-", "token|oauth_", "token|",
    "session_", "token|session-", "token|",
    "pass", "word|pass", "wd|pass", "phrase|pwd|",
    "sec", "ret|cred", "entials?|to", "ken",
    ")"
)
_KV_COLON_RE = re.compile(
    _join(
        r"(?:(?<![A-Za-z0-9_])|(?<=_)|(?<=-))(", _KV_STRONG_NAMES, r")([ \t]*:[ \t]*)(?:",
        _HDR_SMUGGLE_VAL,
        r"|\\{1,4}\"[^\"\n\\]*\\{1,4}\"|\"[^\"\n]*\"|'[^'\n]*'|",
        _HDR_SMUGGLE_CHUNK, r")"
    ),
    re.IGNORECASE,
)
_JSON_KEY_NAMES = _join(
    "(?:",
    "access_", "token|access-", "token|auth_", "token|auth-", "token|authori", "zation|",
    "api_", "key|api-", "key|api", "key|api_", "token|api-", "token|",
    "client_", "secret|client-", "secret|id_", "token|id-", "token|",
    "private_", "key|private-", "key|private_", "token|",
    "refresh_", "token|refresh-", "token|session_", "token|session-", "token|",
    "oauth_", "token|pass", "word|pass", "wd|pass", "phrase|pwd|",
    "sec", "ret|cred", "entials?|to", "ken|coo", "kie|set-", "cookie|",
    "x-api-", "key|x-auth-", "token|bea", "rer|sas|sig", "nature|",
    "aws_access_key_", "id|aws_secret_access_", "key|aws_session_", "token|",
    "csrf_", "token|xsrf_", "token",
    ")"
)
_JSON_KEY_OPEN_RE = re.compile(
    _join(
        r"(\\{0,8}\")(?:[A-Za-z0-9_-]{0,64}[_-])?", _JSON_KEY_NAMES, r"\1[ \t]*:[ \t]*\1"
    ),
    re.IGNORECASE,
)
_SLASH_SMUGGLE_RE = re.compile(
    _join(r"(", _ENC_SLASH, _ENC_SLASH, r")", _ENC_WS, r"*", _ENC_REDACT, _SLASH_SMUGGLE_TAIL)
)
_TOKEN_PREFIX_RE = re.compile(
    _join(
        r"(?<![A-Za-z0-9_])(?:",
        "ey", r"J[A-Za-z0-9_-]{8,}\.", "ey", r"J[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
        r"|(?:gh", "p_|gh", "o_|gh", "u_|gh", "s_|gh", "r_|github", "_pat_)[A-Za-z0-9_]{6,}",
        r"|(?:sk", "-ant-|sk", "-proj-|sk", "_live_|sk", "_test_|rk", "_live_|rk", "_test_)[A-Za-z0-9_-]{6,}",
        r"|sk", r"-[A-Za-z0-9_-]{12,}",
        r"|(?:AK", "IA|AS", "IA|AG", "PA|AI", "DA|AR", "OA|AN", r"PA)[A-Z0-9]{12,}",
        r"|AI", r"za[0-9A-Za-z_-]{16,}",
        r"|ya", r"29\.[0-9A-Za-z._-]{8,}",
        r"|GO", r"CSPX-[0-9A-Za-z_-]{6,}",
        r"|(?:xo", "xb-|xo", "xp-|xo", "xa-|xo", "xr-|xo", "xe-|xa", r"pp-)[0-9A-Za-z-]{6,}",
        r"|(?:gl", "pat-|gl", "dt-|gl", r"rtr-)[0-9A-Za-z._-]{6,}",
        r"|(?:np", "m_|py", "pi-|wh", "sec_|do", "p_v1_|do", r"o_v1_)[0-9A-Za-z._-]{6,}",
        r"|hf", r"_[0-9A-Za-z]{16,}",
        r"|SG", r"\.[0-9A-Za-z_-]{12,}\.[0-9A-Za-z_-]{12,}",
        r")"
    )
)


class GitCommandError(evidence.EvidenceError):
    """Fixed reason code plus a sanitized internal diagnostic string."""

    def __init__(self, reason: str, diagnostic: str = ""):
        super().__init__(reason)
        self.diagnostic = diagnostic


def _redact_key_blocks(text: str) -> str:
    out: list[str] = []
    pos = 0
    while pos < len(text):
        m = _KEY_BEGIN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos:m.start()])
        out.append(_REDACT)
        end_m = _KEY_END_RE.search(text, m.end())
        if end_m is None:
            return "".join(out)
        pos = end_m.end()
    text = "".join(out)

    out = []
    pos = 0
    while pos < len(text):
        m = _PPK_HEADER_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos:m.start()])
        out.append(_REDACT)
        next_hdr = _PPK_HEADER_RE.search(text, m.end())
        limit = next_hdr.start() if next_hdr is not None else len(text)
        end_m = _PPK_END_RE.search(text, m.end(), limit)
        if end_m is None:
            pos = limit
        else:
            pos = end_m.end()
    text = "".join(out)
    return _PPK_TAIL_RE.sub(_REDACT, text)


def _pick_userinfo_at(auth_part: str) -> re.Match[str] | None:
    at_matches = list(_AT_RE.finditer(auth_part))
    if not at_matches:
        return None
    # Pick rightmost @ before host slash, unless slash is part of an empty
    # authority, redacted/at-slash smuggling, or a non-port password.
    first_slash = _SLASH_RE.search(auth_part)
    if first_slash is None:
        return at_matches[-1]
    before_slash = [m for m in at_matches if m.start() < first_slash.start()]
    if before_slash:
        if before_slash[-1].end() == first_slash.start() and len(at_matches) > len(before_slash):
            return at_matches[-1]
        return before_slash[-1]
    after_slash = at_matches[-1]
    if first_slash.start() == 0:
        return after_slash
    if _ENC_REDACT_RE.fullmatch(auth_part[:first_slash.start()]):
        return after_slash
    userinfo = auth_part[:after_slash.start()]
    col = _COLON_RE.search(userinfo)
    if col is not None:
        pw_prefix = userinfo[col.end():]
        if not re.fullmatch(r"\d+(?:/|%2[fF]|%252[fF])", pw_prefix):
            return after_slash
    elif all(ch in "/" for ch in userinfo) and userinfo:
        return after_slash
    elif _SLASH_RE.sub("", userinfo) == "" and userinfo:
        return after_slash
    return None


def _redact_userinfo_segment(seg: str) -> str:
    if _AT_RE.search(seg) is None:
        return seg
    scheme_m = _SCHEME_SEP_RE.search(seg)
    if scheme_m is not None:
        prefix = seg[:scheme_m.end()]
        rest = seg[scheme_m.end():]
        qh = _Q_HASH_RE.search(rest)
        auth_end = qh.start() if qh is not None else len(rest)
        auth_part = rest[:auth_end]
        tail = rest[auth_end:]
        chosen = _pick_userinfo_at(auth_part)
        if chosen is not None and chosen.start() > 0:
            return prefix + _REDACT + auth_part[chosen.start():] + tail
        return seg

    if seg.startswith("//"):
        rest = seg[2:]
        qh = _Q_HASH_RE.search(rest)
        auth_end = qh.start() if qh is not None else len(rest)
        auth_part = rest[:auth_end]
        tail = rest[auth_end:]
        chosen = _pick_userinfo_at(auth_part)
        if chosen is not None and chosen.start() > 0:
            return "//" + _REDACT + auth_part[chosen.start():] + tail
        return seg

    # Bare userinfo: user:pass@host or @/-smuggled user@/<secret>@host (raw or 1x/2x pct-encoded).
    qh = _Q_HASH_RE.search(seg)
    head = seg[:qh.start()] if qh is not None else seg
    tail = seg[qh.start():] if qh is not None else ""
    first_slash = _SLASH_RE.search(head)
    slash_pos = first_slash.start() if first_slash is not None else len(head)
    at_matches = list(_AT_RE.finditer(head))
    if not at_matches:
        return seg
    if first_slash is not None and len(at_matches) >= 2:
        before_slash = [m for m in at_matches if m.start() < slash_pos]
        if (before_slash and before_slash[-1].end() == slash_pos
                and at_matches[-1].start() > slash_pos):
            return _REDACT + head[at_matches[-1].start():] + tail
    chosen = None
    for m in reversed(at_matches):
        if m.start() <= slash_pos:
            chosen = m
            break
    if chosen is None:
        if first_slash is not None:
            col = _COLON_RE.search(head, 0, slash_pos)
            if col is not None and col.start() > 0 and col.end() == slash_pos:
                user = head[:col.start()]
                if (re.fullmatch(r"[A-Za-z0-9._%+~-]+", user)
                        and user.lower() not in _BARE_SKIP_USERS):
                    return _REDACT + head[at_matches[-1].start():] + tail
        return seg
    userinfo = head[:chosen.start()]
    col = _COLON_RE.search(userinfo)
    if col is None or col.start() == 0 or col.end() >= len(userinfo):
        return seg
    user = userinfo[:col.start()]
    if not re.fullmatch(r"[A-Za-z0-9._%+~-]+", user):
        return seg
    if user.lower() in _BARE_SKIP_USERS:
        return seg
    return _REDACT + head[chosen.start():] + tail


def _redact_userinfo(text: str) -> str:
    if _AT_RE.search(text) is None:
        return text
    if "redacted" in text.lower():
        text = _SPACED_REDACTED_AT_RE.sub(lambda m: m.group(1) + m.group(2), text)
    out: list[str] = []
    pos = 0
    for sep in _SEG_SPLIT_RE.finditer(text):
        if sep.start() > pos:
            out.append(_redact_userinfo_segment(text[pos:sep.start()]))
        out.append(sep.group(0))
        pos = sep.end()
    if pos < len(text):
        out.append(_redact_userinfo_segment(text[pos:]))
    return "".join(out)


def _redact_json_kv(text: str) -> str:
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _JSON_KEY_OPEN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        out.append(text[pos:m.end()])
        out.append(_REDACT)
        delim = m.group(1)
        bs_needed = len(delim) - 1
        nl = text.find("\n", m.end())
        line_end = n if nl == -1 else nl
        i = m.end()
        closed = False
        while i < line_end:
            ch = text[i]
            if ch == "\\":
                j = i
                while j < line_end and text[j] == "\\":
                    j += 1
                bs_count = j - i
                if j < line_end and text[j] == '"':
                    if (bs_needed == 0 and bs_count % 2 == 0) or (bs_needed > 0 and bs_count == bs_needed):
                        out.append(delim)
                        pos = j + 1
                        closed = True
                        break
                    i = j + 1
                    continue
                i = j
                continue
            if ch == '"':
                if bs_needed == 0:
                    out.append(delim)
                    pos = i + 1
                    closed = True
                    break
                pos = i
                closed = True
                break
            i += 1
        if not closed:
            pos = line_end
    return "".join(out)


def _collapse_redact_brackets(text: str) -> str:
    if "redacted" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    for m in _REDACT_WORD_RE.finditer(text):
        if m.start() < pos:
            continue
        left = m.start()
        while left > pos and text[left - 1] == "[":
            left -= 1
        right = m.end()
        while right < n and text[right] == "]":
            right += 1
        lcount = m.start() - left
        rcount = right - m.end()
        if lcount >= 2 and rcount >= 2:
            reduce_by = min(lcount, rcount) - 1
            out.append(text[pos:left])
            out.append("[" * (lcount - reduce_by))
            out.append(text[m.start():m.end()])
            out.append("]" * (rcount - reduce_by))
            pos = right
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _auth_header_sub(m: re.Match[str]) -> str:
    if m.group(3):
        return f"{m.group(1)}{m.group(2)}{m.group(3)}{m.group(4)}{_REDACT}"
    return f"{m.group(1)}{m.group(2)}{_REDACT}"


def _cookie_header_sub(m: re.Match[str]) -> str:
    sep = m.group(2) if m.group(2) is not None else m.group(3)
    return f"{m.group(1)}{sep}{_REDACT}"


def _cli_flag_sub(m: re.Match[str]) -> str:
    sep = m.group(2) if m.group(2) is not None else m.group(3)
    return f"{m.group(1)}{sep}{_REDACT}"


def _param_secret_sub(m: re.Match[str]) -> str:
    return f"{m.group(1)}{m.group(2)}{_REDACT}"


def _truncate_sanitized(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    cut = max_len - 3
    search_end = min(len(text), cut + len(_REDACT) - 1)
    idx = text.rfind(_REDACT, 0, search_end)
    if idx != -1 and idx < cut < idx + len(_REDACT):
        cut = idx
    return text[:cut] + "..."


_TOKEN_PREFIX_MARKERS = ("_", "-", ".", "AK", "AS", "AG", "AI", "AR", "AN")
_API_KEY_MARKERS = ("-key", "-token", "-id", "-signature", "-credential")
_KV_KEY_MARKERS = ("pass", "pwd", "secret", "token", "key", "cred")
_JSON_KEY_MARKERS = ("key", "token", "secret", "pass", "pwd", "auth", "cookie", "cred", "bearer", "sas", "sig")
_KEY_BLOCK_MARKERS = ("-----", _join("putty-user-", "key"), _join("private-", "lines"), _join("private-", "mac"))


def sanitize_diagnostic(text: object, max_len: int | None = MAX_DIAG) -> str:
    """Redact credentials and strip ANSI/control bytes in strictly O(N) time."""
    if text is None:
        return ""
    if isinstance(text, (bytes, bytearray)):
        s = bytes(text).decode("utf-8", errors="replace")
    elif isinstance(text, str):
        s = text
    else:
        s = str(text)
    if not s.isascii():
        s = SURROGATE_RE.sub("\ufffd", s)
        s = _ZW_BIDI_RE.sub("", s)
    if "\x1b" in s or any(ch in s for ch in "\x90\x98\x9b\x9d\x9e\x9f"):
        s = _ANSI_RE.sub("", s)
    if "\r" in s:
        s = s.replace("\r\n", "\n").replace("\r", "\n")
    if not s.isascii() or not s.isprintable():
        s = _CTRL_KEEP_LF_RE.sub("", s)
    low = s.lower()
    if any(tok in low for tok in _KEY_BLOCK_MARKERS):
        s = _redact_key_blocks(s)
        low = s.lower()
    if "slack" in low or "cord" in low or "office.com" in low:
        s = _WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACT, s)
        low = s.lower()
    if "@" in s or "%40" in s or "%2540" in s:
        s = _redact_userinfo(s)
        low = s.lower()
    has_ws = " " in s or "\t" in s
    has_pct = "%" in s
    has_enc_ws = has_ws or (has_pct and ("%20" in s or "%2520" in s))
    if has_ws and "digest" in low:
        s = _DIGEST_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", s)
    if "authorization" in low:
        s = _AUTH_HEADER_COLON_RE.sub(_auth_header_sub, s)
        if has_ws:
            s = _AUTH_HEADER_NOCOLON_RE.sub(_auth_header_sub, s)
    if "cookie" in low:
        s = _COOKIE_HEADER_RE.sub(_cookie_header_sub, s)
    if "-" in s and any(tok in low for tok in _API_KEY_MARKERS):
        s = _API_KEY_COLON_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", s)
        if has_ws:
            s = _API_KEY_NOCOLON_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", s)
    if has_enc_ws and ("bearer" in low or "oauth" in low or "apikey" in low):
        s = _BEARER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", s)
    if has_enc_ws and ("token" in low or "basic" in low):
        s = _TOKEN_BASIC_CS_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", s)
    if "--" in s:
        s = _CLI_FLAG_RE.sub(_cli_flag_sub, s)
    if "-u" in s or "-U" in s:
        s = _CLI_FLAG_U_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", s)
    if has_pct and ("%3d" in low or "%253d" in low or "=" in s):
        s = _PARAM_SECRET_RE.sub(_param_secret_sub, s)
    elif "=" in s:
        s = _PARAM_SECRET_RAW_RE.sub(lambda m: f"{m.group(1)}={_REDACT}", s)
    if '"' in s and ":" in s and any(tok in low for tok in _JSON_KEY_MARKERS):
        s = _redact_json_kv(s)
    if ":" in s and any(tok in low for tok in _KV_KEY_MARKERS):
        s = _KV_COLON_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_REDACT}", s)
    if "redacted" in low and ("//" in s or (has_pct and ("%2f%2f" in low or "%252f%252f" in low))):
        s = _SLASH_SMUGGLE_RE.sub(lambda m: f"{m.group(1)}{_REDACT}", s)
    if any(tok in s for tok in _TOKEN_PREFIX_MARKERS):
        s = _TOKEN_PREFIX_RE.sub(_REDACT, s)
    s = _collapse_redact_brackets(s)
    if max_len is not None:
        return _truncate_sanitized(s, max_len)
    return s


def _safe_reason(exc: evidence.EvidenceError, fallback: str = "unreadable-input-or-git") -> str:
    msg = str(exc)
    return msg if SAFE_REASON.fullmatch(msg) else fallback


def need(ok, reason):
    evidence.require(ok, reason)


def _validate_cli_path(path, reason: str = "invalid-path") -> Path:
    need(isinstance(path, (str, os.PathLike)), reason)
    raw = os.fspath(path)
    need(isinstance(raw, str) and bool(raw) and not CTRL_PATH_RE.search(raw)
         and not SURROGATE_RE.search(raw), reason)
    return Path(raw)


def _validate_sha(value, reason: str = "invalid-sha") -> str:
    need(isinstance(value, str) and bool(HEX40_RE.fullmatch(value)) and int(value, 16) != 0, reason)
    return value


def _validate_git_args(args) -> list[str]:
    need(isinstance(args, (list, tuple)) and bool(args), "invalid-git-args")
    cleaned: list[str] = []
    for arg in args:
        need(isinstance(arg, str) and not CTRL_PATH_RE.search(arg)
             and not SURROGATE_RE.search(arg), "invalid-git-args")
        cleaned.append(arg)
    return cleaned


def _read_regular_bytes(path, limit: int) -> bytes:
    target = _validate_cli_path(path, "invalid-path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise evidence.EvidenceError("non-regular-input") from exc
        raise
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode), "non-regular-input")
        need(st.st_size <= limit, "oversized-input")
        buf = bytearray()
        while True:
            to_read = min(MAX_READ_CHUNK, limit + 1 - len(buf))
            try:
                chunk = os.read(fd, to_read)
            except (BlockingIOError, InterruptedError):
                continue
            if not chunk:
                break
            buf.extend(chunk)
            need(len(buf) <= limit, "oversized-input")
        return bytes(buf)
    finally:
        os.close(fd)


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    depth = 0
    in_string = False
    escape = False
    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            need(depth <= max_depth, "json-depth-limit")
        elif ch in "}]":
            depth -= 1
            need(depth >= 0, "invalid-json")


def _reject_json_constant(_value: str):
    raise evidence.EvidenceError("invalid-json")


def _parse_json_int(raw: str) -> int:
    need(len(raw.lstrip("-")) <= MAX_JSON_INT_DIGITS, "invalid-json")
    return int(raw)


def _parse_json_float(raw: str) -> float:
    need(len(raw) <= MAX_JSON_INT_DIGITS, "invalid-json")
    value = float(raw)
    need(math.isfinite(value), "invalid-json")
    return value


def _check_json_no_surrogates(obj) -> None:
    stack = [obj]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            need(SURROGATE_RE.search(current) is None, "invalid-json")
        elif isinstance(current, list):
            stack.extend(current)
        elif isinstance(current, dict):
            for key, value in current.items():
                need(isinstance(key, str) and SURROGATE_RE.search(key) is None, "invalid-json")
                stack.append(value)


def _read_json_input(path, max_bytes: int = evidence.MAX_INPUT, max_depth: int = MAX_JSON_DEPTH):
    data = _read_regular_bytes(path, max_bytes)
    text = data.decode("utf-8", errors="strict")
    need(SURROGATE_RE.search(text) is None, "invalid-json")
    _check_json_depth(text, max_depth=max_depth)
    parsed = json.loads(
        text,
        object_pairs_hook=evidence.no_duplicate_keys,
        parse_constant=_reject_json_constant,
        parse_int=_parse_json_int,
        parse_float=_parse_json_float,
    )
    _check_json_no_surrogates(parsed)
    return parsed


def _fsync_dir(parent: Path) -> None:
    if not hasattr(os, "O_DIRECTORY"):
        return
    dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EOPNOTSUPP):
            raise
    finally:
        os.close(dir_fd)


def _write_private_json_exclusive(path, payload_obj) -> None:
    target = _validate_cli_path(path, "invalid-path")
    raw = os.fspath(target)
    need(not raw.endswith("/") and target.name not in {"", ".", ".."}, "invalid-path")
    encoded = json.dumps(payload_obj, sort_keys=True, allow_nan=False).encode("utf-8")
    need(len(encoded) <= evidence.MAX_INPUT, "oversized-output")
    parent = target.parent
    tmp_path: str | None = None
    fd = -1
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".shadow-plan-", suffix=".tmp", dir=parent)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as out:
            fd = -1
            out.write(encoded)
            out.flush()
            os.fsync(out.fileno())
        if os.link in os.supports_follow_symlinks:
            os.link(tmp_path, target, follow_symlinks=False)
        else:
            os.link(tmp_path, target)
        try:
            os.unlink(tmp_path)
            tmp_path = None
        except OSError:
            pass
        _fsync_dir(parent)
    except OSError as exc:
        if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP):
            flags = (
                os.O_CREAT | os.O_EXCL | os.O_WRONLY
                | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            )
            out_fd = os.open(target, flags, 0o600)
            if hasattr(os, "fchmod"):
                os.fchmod(out_fd, 0o600)
            with os.fdopen(out_fd, "wb") as out:
                out.write(encoded)
                out.flush()
                os.fsync(out.fileno())
            _fsync_dir(parent)
            return
        raise
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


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


def git(root, args, limit, deadline=None):
    # A capped live pipe avoids loading an unbounded diff/blob. No external
    # diff commands, git replacement objects, interactive prompts, or shell interpolation.
    repo = _validate_cli_path(root, "invalid-path")
    cleaned = _validate_git_args(args)
    need(type(limit) is int and limit >= 0, "invalid-git-args")
    own_deadline = time.monotonic() + 4
    if deadline is not None:
        need(isinstance(deadline, (int, float)) and math.isfinite(deadline), "git-timeout")
        deadline = min(deadline, own_deadline)
    else:
        deadline = own_deadline
    need(deadline > time.monotonic(), "git-timeout")
    env = os.environ | {"GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0"}
    proc = subprocess.Popen(
        ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *cleaned],
        cwd=repo, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=env, shell=False, close_fds=True, start_new_session=(os.name == "posix"),
    )
    try:
        need(proc.stdout is not None and proc.stderr is not None, "git-failed")
        out_fd = proc.stdout.fileno()
        err_fd = proc.stderr.fileno()
        if hasattr(os, "set_blocking"):
            os.set_blocking(out_fd, False)
            os.set_blocking(err_fd, False)
        data = bytearray()
        err_data = bytearray()
        with selectors.DefaultSelector() as watcher:
            watcher.register(proc.stdout, selectors.EVENT_READ, "stdout")
            watcher.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while watcher.get_map():
                left = deadline - time.monotonic()
                need(left > 0, "git-timeout")
                events = watcher.select(left)
                need(bool(events), "git-timeout")
                for key, _ in events:
                    stream = key.fileobj
                    fd = stream.fileno()
                    try:
                        if key.data == "stdout":
                            chunk = os.read(fd, min(8192, limit + 1 - len(data)))
                        else:
                            chunk = os.read(fd, 8192)
                    except (BlockingIOError, InterruptedError):
                        continue
                    if not chunk:
                        watcher.unregister(stream)
                        continue
                    if key.data == "stdout":
                        data.extend(chunk)
                        need(len(data) <= limit, "git-output-limit")
                    elif len(err_data) < MAX_STDERR:
                        err_data.extend(chunk[:MAX_STDERR - len(err_data)])
        try:
            code = proc.wait(timeout=max(0.01, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise evidence.EvidenceError("git-timeout") from exc
        if code != 0:
            err_text = bytes(err_data).decode("utf-8", errors="replace")
            raise GitCommandError("git-failed", diagnostic=sanitize_diagnostic(err_text))
        return bytes(data)
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.returncode is None:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                pass


def source_version():
    h = hashlib.sha256(b"ade-shadow-predictor-v1\0")
    for path in (Path(__file__), POLICY, SCRIPTS / "pytest-shadow-evidence.py"):
        data = _read_regular_bytes(path, MAX_SOURCE_BYTES)
        h.update(len(data).to_bytes(8, "big") + data)
    return "sha256-" + h.hexdigest()


def load_policy():
    obj = _read_json_input(POLICY, max_bytes=MAX_POLICY)
    evidence.shape(obj, {"schema", "family", "skill_paths", "test_files"})
    need(evidence.integer(obj["schema"], 1, 1) and obj["family"] == "vm-container-skill-spacing",
         "invalid-policy")
    for key, pattern in (("skill_paths", SAFE_SKILL), ("test_files", SAFE_TEST)):
        entries = obj[key]
        need(isinstance(entries, list) and 0 < len(entries) <= MAX_CHANGES, "invalid-policy")
        need(all(isinstance(s, str) and len(s) <= MAX_POLICY_ENTRY_LEN and pattern.fullmatch(s)
                 for s in entries), "invalid-policy")
        need(len(set(entries)) == len(entries), "invalid-policy")
    return obj


def diff_paths(data):
    need(isinstance(data, (bytes, bytearray)), "malformed-diff")
    if not data:
        return []
    need(data.endswith(b"\0"), "truncated-diff")
    fields = data[:-1].split(b"\0")
    result = []
    i = 0
    while i < len(fields):
        header = RAW.fullmatch(fields[i])
        need(bool(header) and len(result) < MAX_CHANGES, "malformed-diff")
        mode_a, mode_b, blob_a, blob_b, status = (part.decode("ascii") for part in header.groups())
        renamed = status.startswith(("R", "C"))
        count = 2 if renamed else 1
        need(i + count < len(fields), "truncated-diff")
        try:
            paths = [field.decode("utf-8", errors="strict") for field in fields[i + 1:i + 1 + count]]
        except UnicodeDecodeError as exc:
            raise evidence.EvidenceError("invalid-diff-path") from exc
        need(all(path and len(path) <= MAX_PATH_LEN and path.isprintable()
                 and not path.startswith(("/", "-")) and not BIDI_OR_CTRL_RE.search(path)
                 and all(p not in {"", ".", ".."} for p in path.split("/")) for path in paths),
             "invalid-diff-path")
        result.append((status, paths, mode_a, mode_b, blob_a, blob_b))
        i += 1 + count
    return result


def prose(lines):
    """Preserve frontmatter, fenced/indented blocks, and Markdown line structure."""
    need(lines[0:1] == ["---"] and "---" in lines[1:], "unknown-markdown")
    header_end = lines.index("---", 1)
    eligible = set()
    fence = None
    for index, line in enumerate(lines[header_end + 1:], start=header_end + 1):
        marker = FENCE.fullmatch(line)
        if fence is not None:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not marker[2].strip()):
                fence = None
            continue
        if marker:
            fence = marker[1]
            continue
        if (re.match(r"^[A-Za-z]", line) and line == line.rstrip()
                and line.isprintable() and "``" not in line and line.count("`") % 2 == 0):
            eligible.add(index)
    need(fence is None, "unknown-markdown")
    return eligible


def prose_tokens(line):
    pieces = line.split("`")
    # Inline commands stay byte-identical. No edits to bracket markup, raw
    # HTML or escaped syntax, even if they look like whitespace changes.
    need(all(not re.search(r"[\[\]<>\\]", text) for text in pieces[::2]), "unsafe-markdown-edit")
    return tuple(BETWEEN_WORDS.sub(" ", text) if i % 2 == 0 else text
                 for i, text in enumerate(pieces))


def spacing_only(before, after):
    need(isinstance(before, str) and isinstance(after, str), "unknown-markdown")
    need(SURROGATE_RE.search(before) is None and SURROGATE_RE.search(after) is None, "unknown-markdown")
    need(before.endswith("\n") and after.endswith("\n") and "\r" not in before + after,
         "unknown-markdown")
    old, new = before.split("\n"), after.split("\n")
    need(len(old) == len(new), "non-spacing-edit")
    changes = [i for i, (a, b) in enumerate(zip(old, new, strict=True)) if a != b]
    need(0 < len(changes) <= MAX_EDITED_LINES, "non-spacing-edit")
    need(set(changes) <= (prose(old) & prose(new)), "non-prose-edit")
    need(all(prose_tokens(old[i]) == prose_tokens(new[i]) for i in changes), "non-spacing-edit")


def tracked_clean(root, deadline=None):
    need(not git(root, ["status", "--porcelain", "--untracked-files=no",
                        "--ignore-submodules=none", "-z"], 1024, deadline),
         "dirty-checkout")


def verified_diff(root, identity, deadline=None):
    tested = _validate_sha(identity["tested_sha"], "invalid-tested-sha")
    try:
        head = git(root, ["rev-parse", "--verify", "HEAD"], 128, deadline).decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise evidence.EvidenceError("wrong-checkout") from exc
    need(head == tested, "wrong-checkout")
    need(identity["event"] == "pull_request", "pr-only")
    tracked_clean(root, deadline)
    base = _validate_sha(identity["pr_base_sha"], "missing-comparison-base")
    submitted = _validate_sha(identity["pr_head_sha"], "missing-comparison-base")
    try:
        parents = git(root, ["rev-list", "--parents", "--max-count=1", tested], 256, deadline).decode("ascii").split()
    except UnicodeDecodeError as exc:
        raise evidence.EvidenceError("unverified-merge-parents") from exc
    need(parents == [tested, base, submitted], "unverified-merge-parents")
    for parent in (base, submitted):
        try:
            resolved = git(root, ["rev-parse", "--verify", parent + "^{commit}"], 128, deadline).decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise evidence.EvidenceError("missing-parent") from exc
        need(resolved == parent, "missing-parent")
    return git(root, ["diff", "--no-ext-diff", "--no-textconv", "--no-relative", "--ignore-submodules=none",
                      "--raw", "--abbrev=40",
                      "--find-renames", "-z", base, tested, "--"], MAX_DIFF, deadline)


def select(catalog, identity, files):
    evidence.shape(catalog, {"schema", "identity", "complete", "node_ids"})
    need(evidence.integer(catalog["schema"], 1, 1) and catalog["identity"] == identity
         and catalog["complete"] is True, "catalog-provenance")
    nodes = catalog["node_ids"]
    need(isinstance(nodes, list) and 0 < len(nodes) <= evidence.MAX_COLLECTED, "catalog-size")
    need(all(evidence.valid_node(node) for node in nodes) and len(set(nodes)) == len(nodes),
         "catalog-malformed-ids")
    file_set = set(files)
    selected, modules = [], set()
    for node in nodes:
        module, separator, invocation = node.partition("::")
        if module in file_set:
            need(bool(separator and invocation), "catalog-malformed-ids")
            selected.append(node)
            modules.add(module)
    need(modules == file_set and 0 < len(selected) <= evidence.MAX_SELECTED
         and len(selected) < len(nodes), "catalog-mapping-incomplete")
    return sorted(selected), len(nodes) - len(selected)


def plan(root, identity, catalog):
    try:
        evidence.validate_identity(identity)
    except evidence.EvidenceError as exc:
        return {"plan": "unknown", "reason": _safe_reason(exc)}, None
    identity_copy = identity.copy()
    prediction = {"schema": 1, "identity": identity_copy, "plan": "full", "selected": [], "exclusions": {}}
    try:
        repo = _validate_cli_path(root, "invalid-path")
        need(identity_copy["selector_version"] == source_version(), "selector-version-mismatch")
        policy = load_policy()
        skill_paths = set(policy["skill_paths"])
        deadline = time.monotonic() + 4
        diff = verified_diff(repo, identity_copy, deadline)
        items = diff_paths(diff)
        need(bool(items), "empty-diff")
        seen_paths = set()
        for status, paths, mode_a, mode_b, blob_a, blob_b in items:
            need(status == "M" and len(paths) == 1 and mode_a == mode_b == "100644",
                 "non-regular-modification")
            need(paths[0] in skill_paths and paths[0] not in seen_paths, "unmapped-path")
            seen_paths.add(paths[0])
            _validate_sha(blob_a, "malformed-diff")
            _validate_sha(blob_b, "malformed-diff")
            before = git(repo, ["cat-file", "blob", blob_a], MAX_BLOB, deadline).decode("utf-8", errors="strict")
            after = git(repo, ["cat-file", "blob", blob_b], MAX_BLOB, deadline).decode("utf-8", errors="strict")
            spacing_only(before, after)
        need(git(repo, ["rev-parse", "--verify", "HEAD"], 128, deadline).decode("ascii").strip()
             == identity_copy["tested_sha"], "checkout-changed")
        tracked_clean(repo, deadline)
        selected, omitted = select(catalog, identity_copy, policy["test_files"])
        prediction.update(plan="select", selected=selected, exclusions={"outside-family": omitted})
        return {
            "plan": "select", "scope": policy["family"], "selected_count": len(selected),
            "omitted_count": omitted, "identity": identity_copy,
            "diff_sha256": hashlib.sha256(diff).hexdigest(),
        }, prediction
    except evidence.EvidenceError as exc:
        return {"plan": "full", "reason": _safe_reason(exc), "identity": identity_copy}, prediction
    except TOOL_ERRORS:
        return {"plan": "full", "reason": "unreadable-input-or-git", "identity": identity_copy}, prediction


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--identity", type=Path)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--private-prediction", type=Path)
    args = parser.parse_args()
    if args.version:
        try:
            print(source_version())
        except TOOL_ERRORS:
            print(json.dumps({"plan": "unknown", "reason": "unreadable-version-input"}, allow_nan=False))
        return
    try:
        repo = _validate_cli_path(args.repo, "invalid-path")
        need(args.identity is not None, "missing-identity")
        identity = _read_json_input(args.identity)
        catalog = _read_json_input(args.catalog) if args.catalog else None
        public, prediction = plan(repo, identity, catalog)
        if prediction is not None and args.private_prediction:
            _write_private_json_exclusive(args.private_prediction, prediction)
    except evidence.EvidenceError as exc:
        public = {"plan": "unknown", "reason": _safe_reason(exc)}
    except TOOL_ERRORS:
        public = {"plan": "unknown", "reason": "unreadable-input-or-git"}
    print(json.dumps(public, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
