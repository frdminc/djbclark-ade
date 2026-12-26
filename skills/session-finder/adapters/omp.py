"""omp adapter: <agent dir>/sessions/<slug>/<timestamp>_<id>.jsonl (added 2026-10-31; stores, keys and liveness reworked 2026-11-03).

Line 1 is a `title` record, then a `session` record (id, cwd), then `message` records whose
`message.role` is user/assistant and whose content is a list of blocks (`text`, `thinking`,
`toolCall`). Tool results, thinking and custom records are not indexed.

Stores (all indexed, one history): the default agent directory `~/.omp/agent/sessions` and every named profile,
`~/.omp/profiles/<name>/agent/sessions` (both bucketed by project). The environment variables that relocate a store
(`PI_CODING_AGENT_DIR`, `PI_CODING_AGENT_SESSION_DIR`, `--session-dir`) are NOT followed: Pi reads the same variables
(adapters/pi.py), so a store they name may hold Pi sessions, which must not be indexed, or resumed, as omp. `PI_CONFIG_DIR` and the
profile variables are not followed either (a name, not a path; every profile under `~/.omp/profiles` is indexed anyway).

Keys are `omp:<absolute session file>`: ids repeat across stores and an id taken from a file name collides (`daily.jsonl` in two
projects). The native id comes from a canonical `<ISO timestamp>_<id>` file name, else from the header (`jsonl_session`), and the old
`omp:<id>` row (and, for a noncanonical name, the `omp:<file name>` row) is retired once the file is indexed. The resume hint is `omp --resume=<id>` only for a canonical file of the default
store; any other store gets `omp --resume=<absolute file>`, which needs no profile or directory variable in the caller's environment.

Liveness is exact: `live_among` asks `omp session lease --json -- <ids>` (the lease a running omp holds on every session it writes,
shared by all profiles). A missing `omp`, a failing call or a malformed answer returns every id as unknown, which history prints as
LIVE?; the adapter never reports ended without an answer.
"""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import unicodedata

_SHARED_DIR = str(Path(__file__).resolve().parent.parent)
if _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)  # the shared reader lives beside session-history.py
from jsonl_session import HEADER_MAX, SID, STAMP

AGENT = "omp"
RESUME_USES_KEY = True


def _default_config() -> Path:
    try:
        return Path.home() / ".omp"
    except (OSError, RuntimeError):
        return Path(os.sep, "nonexistent", ".omp")


CONFIG = _default_config()
ROOT = CONFIG / "agent" / "sessions"
LEASE_TIMEOUT = 10
LEASE_BATCH = 200
MAX_LEASE_STDOUT_BYTES = 4 * 1024 * 1024
RECORD_BYTES = 8 * 1024 * 1024
TRANSCRIPT_BYTES = 128 * 1024 * 1024
TRANSCRIPT_RECORDS = 100_000
MESSAGE_CHARS = 256 * 1024
TRANSCRIPT_CHARS = 16 * 1024 * 1024
HEADER_LINES = 4
MAX_PROFILES = 1_024
MAX_BUCKETS_PER_STORE = 10_000
MAX_FILES_PER_BUCKET = 10_000
MAX_TOTAL_FILES = 100_000

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | _O_CLOEXEC


def _join(*parts: str) -> str:
    return "".join(parts)


_REDACTED = _join("[", "REDAC", "TED", "]")
_REDACTED_KEY = _join("[", "REDAC", "TED", "-KEY", "]")

_ANSI_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|\x90|\x98|\x9e|\x9f)[^\x1b\x9c]*(?:\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?"
    r"|\x1b[ -/]*[@-~]?"
)
_WS_CTRL_RE = re.compile(r"[\t\r\n\u2028\u2029]+")
_CTRL_STRIP_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890-\u0891\u08e2"
    r"\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\ud800-\udfff\ufeff\ufff9-\ufffb"
    r"\U000110bd\U000110cd\U00013430-\U0001343f"
    r"\U0001bca0-\U0001bca3\U0001d173-\U0001d17a"
    r"\U000e0001\U000e0020-\U000e007f]+"
)

_PEM_BEGIN = _join("-----", "BEGIN ")
_PEM_END = _join("-----", "END ")
_PRIVATE_KEY_TAG = _join("PRIVATE", " KEY")
_PEM_RE = re.compile(
    _join(
        _PEM_BEGIN, r"[A-Z0-9 ]{0,40}", _PRIVATE_KEY_TAG, r"(?: BLOCK)?-----",
        r"(?:[^-]|-(?!----)){0,65536}(?:",
        _PEM_END, r"[A-Z0-9 ]{0,40}", _PRIVATE_KEY_TAG, r"(?: BLOCK)?-----)?",
    )
)
_PPK_SEP = r"(?:\\{1,2}r\\{1,2}n|\\{1,2}[nr]|\r?\n|\r)"
_PPK_HDR_NAMES = r"(?:Private|Public|Encryption|Comment|Key-Derivation|Argon2|PuTTY)"
_PPK_LINE_BODY = _join(
    r"(?!", _PPK_HDR_NAMES, r"(?:-[A-Za-z0-9-]+)?\s*:)[A-Za-z0-9+/=]+"
)
_PPK_FULL_RE = re.compile(
    _join(
        r"(?i)PuTTY-User-", r"Key-File-[0-9]+:[^\r\n\\]*",
        r"(?:", _PPK_SEP,
        r"(?:Private-(?:MAC|Hash)\s*:\s*[^\r\n\\ ]+|",
        r"(?:Encryption|Comment|Key-Derivation|Argon2-(?:Memory|Passes|Parallelism|Salt)|",
        r"Public-Lines|Private-Lines|ssh-[a-z0-9-]+):[^\r\n\\]*|",
        _PPK_LINE_BODY, r"))+",
    )
)
_PPK_HEADERLESS_RE = re.compile(
    _join(
        r"(?i)(?:(?:Public-Lines\s*:\s*\d+(?:", _PPK_SEP, _PPK_LINE_BODY, r")+", _PPK_SEP, r")?",
        r"(?:Encryption\s*:\s*(?:none|aes256-cbc)", _PPK_SEP, r")?",
        r"(?:Comment\s*:[^\r\n\\]*", _PPK_SEP, r")?",
        r"(?:Key-Derivation\s*:[^\r\n\\]*", _PPK_SEP,
        r"(?:Argon2-(?:Memory|Passes|Parallelism|Salt)\s*:[^\r\n\\]*", _PPK_SEP, r")*)?",
        r"Private-Lines\s*:\s*\d+(?:", _PPK_SEP, _PPK_LINE_BODY, r")+",
        r"(?:", _PPK_SEP, r"Private-(?:MAC|Hash)\s*:\s*[^\r\n\\ ]+)?)",
    )
)
_PPK_PUBLIC_RE = re.compile(
    _join(
        r"(?i)Public-Lines\s*:\s*\d+(?:", _PPK_SEP, _PPK_LINE_BODY, r")+",
        r"(?:", _PPK_SEP,
        r"(?:Private-(?:MAC|Hash)\s*:\s*[^\r\n\\ ]+|Private-Lines\s*:[^\r\n\\]*))*",
    )
)
_PPK_MAC_RE = re.compile(
    r"(?i)(?:(?<=\\[nr])|(?<![A-Za-z0-9-]))(Private-(?:MAC|Hash)|Argon2-Salt)(\s*:\s*)(?!\[REDACTED)[0-9a-fA-F]{16,128}"
)
_PPK_KDF_RE = re.compile(
    _join(
        r"(?i)(Encryption\s*:\s*(?:none|aes256-cbc)|Key-Derivation\s*:\s*Argon2[a-z0-9-]*)",
        r"(?:", _PPK_SEP,
        r"(?:Private-(?:MAC|Hash)\s*:\s*[^\r\n\\ ]+|",
        r"(?:Argon2-(?:Memory|Passes|Parallelism|Salt)|Public-Lines|Private-Lines|Comment)\s*:[^\r\n\\]*|",
        _PPK_LINE_BODY, r"))+",
    )
)

_DER_PKCS8_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])(?:"
    r"MII[A-Za-z0-9+/=_-]{77,}"
    r"|MI[E-H][A-Za-z0-9+/]AgEA[A-Za-z0-9+/=_-]{72,}"
    r"|M[C-H][A-Za-z0-9+/]CAQ[A-Za-z0-9+/=_-]{73,}"
    r"|MC4CAQAw[A-Za-z0-9+/=_-]{48,}"
    r"|308[12][0-9a-fA-F]{2,4}020100[0-9a-fA-F]{68,}"
    r")(?![A-Za-z0-9+/=_-])"
)

_SLACK_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:https?://)?hooks\.slack", r"(?:-gov)?\.com/(?:services|workflows|triggers)/)",
        r"(?!\[REDACTED)[A-Za-z0-9_/-]{4,}",
    )
)
_SLACK_API_HOOK_RE = re.compile(
    _join(
        r"(?i)((?:https?://)?[a-z0-9-]+\.slack", r"\.com/api/hooks/)",
        r"(?!\[REDACTED)[A-Za-z0-9_/-]{4,}",
    )
)
_DISCORD_WEBHOOK_RE = re.compile(
    _join(
        r"(?i)((?:https?://(?:(?:canary|ptb)\.)?discord", r"(?:app)?\.com)?",
        r"(?:/api(?:/v\d+)?)?/webhooks/[0-9]{1,22}/)",
        r"(?!\[REDACTED)[A-Za-z0-9_-]{8,}",
    )
)
_DISCORD_REL_WEBHOOK_RE = re.compile(
    r"(?i)(\bwebhooks/[0-9]{1,22}/)(?!\[REDACTED)[A-Za-z0-9_-]{8,}"
)

_RED_PREFIX = _join("[", "REDAC", "TED")
_AT_TOKEN_RE = re.compile(r"(?i)%2540|%40|@")
_SCHEME_START_RE = re.compile(
    r"(?i)(?:^|(?<=[^A-Za-z0-9+.-]))([a-z][a-z0-9+.-]{0,31})(?::|%253a|%3a)(?://|%252f%252f|%2f%2f)"
)
_PCT_COLON_RE = re.compile(r"(?i)%253a|%3a|:")
_PCT_SLASH_RE = re.compile(r"(?i)%252f|%2f|/")
_PROTO_REL_RE = re.compile(r"(?i)(?:^|(?<=[^A-Za-z0-9+.-]))(?::|%253a|%3a)?(?:/|%252f|%2f){2,}")
_BENIGN_HOST_RE = re.compile(
    r"^(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24})"
    r"(?::\d{1,5})?$"
)
_HOST_PORT_ONLY_RE = re.compile(
    r"(?i)^(?:localhost|\d{1,3}(?:\.\d{1,3}){3}|"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24}):\d{1,5}$"
)
_AUTH_HARD_STOP = frozenset(" \t\r\n\"'<>?&#;()")
_HOST_STOP = _AUTH_HARD_STOP | frozenset(",)")
_BARE_EMAIL_PREFIXES = frozenset({
    "from", "to", "cc", "bcc", "reply-to", "sender", "email",
    "contact", "author", "owner", "maintainer", "mailto", "error",
})

_ENC_BRACKET_RE = re.compile(r"\bENC\[[A-Za-z0-9_]+,data:[^\]]+\]")
_ENC_VER_RE = re.compile(
    r"(?i)\b(enc(?:1|2|_?v[0-9]+))([:=])(?!\[REDACTED)[A-Za-z0-9+/=._-]{12,}"
)

_DIGEST_KV = r"(?:username|realm|nonce|uri|response|opaque|qop|nc|cnonce|algorithm|userhash)"
_DIGEST_PAIR = _join(_DIGEST_KV, r"=(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)")
_DIGEST_STANDALONE_RE = re.compile(
    _join(r"(?i)\b(Digest)(\s+)", _DIGEST_PAIR, r"(?:\s*,\s*", _DIGEST_PAIR, r")*")
)

_AUTH_HEADER_WORD = _join("author", "ization")
_PROXY_AUTH_WORD = _join("proxy-", _AUTH_HEADER_WORD)
_COOKIE_WORD = _join("cook", "ie")
_SET_COOKIE_WORD = _join("set-", _COOKIE_WORD)
_ANSI_TRIGGERS = ("\x1b", "\x90", "\x98", "\x9b", "\x9c", "\x9d", "\x9e", "\x9f")
_ASCII_CTRL_TRANS = str.maketrans("", "", "".join(chr(c) for c in (*range(0, 9), 11, 12, *range(14, 32), 127)))

_HEADER_SCHEME_ALT = r"(?:Bearer|Basic|Digest|Token|ApiKey|Bot|Negotiate|NTLM)"
_HEADER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9-])(",
        _PROXY_AUTH_WORD, r"|", _AUTH_HEADER_WORD,
        r"|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-session-token",
        r"|x-goog-api-key|x-amz-security-token|private-token",
        r"|x-ovh-consumer|x-ovh-signature|x-ovh-application",
        r")(\s*(?::|%253a|%3a))",
        r"(?!\s*(?:(?:%2520|%20)\s*)*(?:\[REDACTED|", _HEADER_SCHEME_ALT, r"(?:\s+|%2520|%20)\[REDACTED))",
        r"(\s*(?:%2520|%20)?)",
        r"(?:(", _HEADER_SCHEME_ALT, r")(\s+|%2520|%20))?",
        r"([^\r\n\"'&;]+)",
    )
)
_COOKIE_HEADER_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9-])(", _SET_COOKIE_WORD, r"|", _COOKIE_WORD,
        r")(\s*(?::|%253a|%3a))",
        r"(?!\s*(?:(?:%2520|%20)\s*)*\[REDACTED)",
        r"(\s*(?:%2520|%20)?)([^\r\n\"']+)",
    )
)

_BEARER_PROSE_WORDS = frozenset({
    "token", "tokens", "auth", "authentication", "authorization", "header", "headers",
    "scheme", "credential", "credentials", "value", "values", "mode", "flow", "key",
    "keys", "string", "prefix", "format", "type", "only", "required", "missing",
    "invalid", "expired", "failed", "denied", "rejected", "empty", "none", "null",
    "omitted", "provided", "supplied", "present", "absent", "expected", "accepted",
    "supported", "enabled", "disabled", "configured", "configuration", "set", "unset",
    "found", "integration", "instructions",
    "is", "was", "are", "were", "be", "been", "must", "should", "may", "can", "will",
    "not", "or", "and", "for", "to", "from", "with", "without", "in", "on", "of",
})
_BEARER_STANDALONE_RE = re.compile(
    r"(?i)\b(Bearer|Basic)(\s+|%2520|%20)(?!\[REDACTED)([A-Za-z0-9._~+/=-]{6,})"
)

_OVH_SIG_STANDALONE_RE = re.compile(r"\$1\$[0-9a-fA-F]{32,64}(?![0-9a-fA-F])")

_TOKEN_PATTERNS = (
    _join(r"(?i:AGE-SECRET-", r"KEY-1)[0-9A-Za-z]{20,}"),
    _join(r"gh", r"[pousr]_[A-Za-z0-9_]{20,}"),
    _join(r"github_", r"pat_[A-Za-z0-9_]{20,}"),
    _join(r"gl", r"(?:pat|oas|dt|ptt|cbt|rt|soat|ft)-[A-Za-z0-9_-]{16,}"),
    _join(r"sk-", r"ant-[A-Za-z0-9_-]{12,}"),
    _join(r"sk-", r"(?:proj|svcacct|admin|org)-[A-Za-z0-9_-]{12,}"),
    _join(r"sk-", r"or-v1-[0-9a-fA-F]{32,}"),
    _join(r"sk-", r"[A-Za-z0-9_-]{20,}"),
    _join(r"xox", r"[abceoprs]-[A-Za-z0-9-]{10,}"),
    _join(r"xapp", r"-\d-[A-Za-z0-9-]+"),
    _join(r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)", r"[0-9A-Z]{16}"),
    _join(r"AI", r"za[0-9A-Za-z_-]{30,}"),
    _join(r"ya", r"29\.[0-9A-Za-z_-]{20,}"),
    _join(r"GOC", r"SPX-[0-9A-Za-z_-]{16,}"),
    _join(r"1/", r"/[0-9A-Za-z_-]{20,}"),
    _join(r"(?:sk|rk)", r"_(?:live|test)_[0-9A-Za-z]{16,}"),
    _join(r"wh", r"sec_[0-9A-Za-z_-]{16,}"),
    _join(r"hf", r"_[A-Za-z0-9]{20,}"),
    _join(r"npm", r"_[A-Za-z0-9]{20,}"),
    _join(r"py", r"pi-[A-Za-z0-9_-]{20,}"),
    _join(r"ruby", r"gems_[0-9a-f]{32,}"),
    _join(r"cio", r"[A-Za-z0-9]{20,}"),
    _join(r"do", r"[por]_v1_[0-9a-f]{32,}"),
    _join(r"SK", r"[0-9a-f]{32}"),
    _join(r"SG", r"\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
    _join(r"mail", r"gun-[A-Za-z0-9_-]{20,}"),
    _join(r"lin_", r"api_[A-Za-z0-9]{20,}"),
    _join(r"ntn", r"_[A-Za-z0-9]{20,}"),
    _join(r"secr", r"et_[A-Za-z0-9]{20,}"),
    _join(r"AT", r"ATT3x[A-Za-z0-9_-]{20,}"),
    _join(r"da", r"pi[0-9a-f]{24,}"),
    _join(r"hv", r"[sbr]\.[A-Za-z0-9_-]{20,}"),
    r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{30,}",
    _join(r"dp", r"\.(?:st|pt|sa|sc|audit)\.[A-Za-z0-9_-]{20,}"),
    _join(r"pscale_", r"(?:tkn|pw|oauth)_[A-Za-z0-9_-]{20,}"),
    _join(r"sbp", r"_[0-9a-f]{20,}"),
    _join(r"sb_", r"secret_[A-Za-z0-9_-]{16,}"),
    _join(r"ver", r"cel_[A-Za-z0-9_-]{20,}"),
    _join(r"vcp", r"_[A-Za-z0-9_-]{20,}"),
    _join(r"nfp", r"_[A-Za-z0-9_-]{20,}"),
    _join(r"cf", r"[au]t_[A-Za-z0-9_-]{20,}"),
    _join(r"PM", r"AK-[0-9a-f]{24}-[0-9a-f]{34}"),
    _join(r"tskey", r"-(?:auth|api|client|webhook)-[A-Za-z0-9_-]{12,}"),
    _join(r"re", r"_[A-Za-z0-9_]{20,}"),
    _join(r"pp", r"lx-[A-Za-z0-9]{20,}"),
    _join(r"xai", r"-[A-Za-z0-9]{20,}"),
    _join(r"gsk", r"_[A-Za-z0-9]{20,}"),
    _join(r"r8", r"_[A-Za-z0-9]{20,}"),
    _join(r"fw", r"_[A-Za-z0-9]{20,}"),
    _join(r"shp", r"(?:at|ca|pa|ss)_[0-9a-f]{20,}"),
    _join(r"ops", r"_[A-Za-z0-9_-]{30,}"),
    _join(r"gl", r"sa_[A-Za-z0-9_]{20,}"),
    _join(r"glc", r"_[A-Za-z0-9_=+/]{20,}"),
    _join(r"sntry", r"[su]_[A-Za-z0-9_=+/]{20,}"),
    _join(r"CCI", r"PAT_[A-Za-z0-9_-]{20,}"),
    _join(r"bkua", r"_[0-9a-f]{20,}"),
    _join(r"figd", r"_[A-Za-z0-9_-]{20,}"),
    _join(r"fo1", r"_[A-Za-z0-9_-]{20,}"),
    _join(r"fm", r"[12]_[A-Za-z0-9_-]{20,}"),
    _join(r"napi", r"_[A-Za-z0-9_-]{20,}"),
    _join(r"rnd", r"_[A-Za-z0-9_-]{20,}"),
    _join(r"dckr_", r"[po]at_[A-Za-z0-9_-]{20,}"),
    _join(r"sq0", r"(?:atp|csp)-[A-Za-z0-9_-]{20,}"),
    _join(r"NR", r"AK-[A-Z0-9]{20,}"),
    _join(r"pat", r"-(?:na1|eu1)-[0-9a-f-]{20,}"),
    _join(r"pat", r"[A-Za-z0-9]{14}\.[0-9a-f]{32,}"),
    _join(r"EAAA", r"[A-Za-z0-9_-]{40,}"),
    _join(r"eyJ", r"[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    _join(r"\d{8,12}", r":AA[A-Za-z0-9_-]{30,}"),
    _join(r"[MN]", r"[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}"),
    _join(r"[0-9a-f]{32}", r"-us\d{1,2}"),
    _join(r"key", r"-[0-9a-f]{32}"),
)
_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:" + "|".join(_TOKEN_PATTERNS) + r")(?![A-Za-z0-9])"
)

_PW_WORD = _join("pass", "word")
_PWD_WORD = _join("pass", "wd")
_PPH_WORD = _join("pass", "phrase")

_CLI_FLAGS = (
    "api-key", "apikey", "api_key",
    "auth-token", "access-token", "refresh-token", "id-token", "session-token",
    "bearer-token", "oauth2-bearer", "bearer", "token",
    "client-secret", "app-secret", "api-secret", "webhook-secret", "signing-secret", "secret",
    "private-key", _PW_WORD, _PWD_WORD, _PPH_WORD,
    _AUTH_HEADER_WORD, "auth", "credentials", "credential", "pat",
    "gh-token", "github-token", "gitlab-token", "slack-token",
    "openai-key", "anthropic-key", "hf-token", "npm-token", "pypi-token",
    "aws-secret-access-key", "aws-session-token", _COOKIE_WORD,
    "consumer-key", "application-secret", "ovh-consumer-key", "ovh-app-secret", "ovh-signature",
)
_CLI_FLAG_RE = re.compile(
    _join(
        r"(?i)(?<![A-Za-z0-9_-])(--(?:", "|".join(_CLI_FLAGS), r"))",
        r"(?:(=)(\"[^\"]*\"|'[^']*'|[^\s,;\"')\]}]+)|(\s+)(?!--)(\"[^\"]*\"|'[^']*'|[^\s,;\"')\]}]+))",
    )
)
_SHELL_SEG_SPLIT_RE = re.compile(r"(&&|\|\||[;|\n])")
_CURL_CMD_RE = re.compile(r"^(?:\S*/)?(?:curl|wget)$", re.IGNORECASE)
_PASS_TOOL_RE = re.compile(r"^(?:\S*/)?(?:sshpass|mysql|mysqldump|mariadb|unzip|zip|7z|7za|redis-cli|plink)$", re.IGNORECASE)

_KV_KEY_SET = frozenset({
    "api_key", "apikey", "access_key", "secret_key", "private_key",
    "private_key_id", "signing_key", "encryption_key", "master_key",
    "auth_key", "service_key", "webhook_key", "client_secret",
    "app_secret", "api_secret", "webhook_secret", "signing_secret",
    "auth_token", "access_token", "refresh_token", "id_token",
    "session_token", "bearer_token", "api_token", "bot_token",
    "oauth_token", "csrf_token", "jwt", "token", "secret",
    _PW_WORD, _PWD_WORD, _PPH_WORD, "credential", "credentials",
    _COOKIE_WORD, _SET_COOKIE_WORD.replace("-", "_"),
    _PROXY_AUTH_WORD.replace("-", "_"), _AUTH_HEADER_WORD,
    "x_api_key", "x_auth_token", "x_access_token", "x_csrf_token",
    "x_goog_api_key", "x_amz_security_token", "private_token",
    "x_ovh_consumer", "x_ovh_signature", "x_ovh_application",
    "ovh_consumer_key", "ovhconsumerkey", "consumer_key", "consumerkey",
    "ovh_application_secret", "ovh_app_secret", "application_secret",
    "applicationsecret", "ovh_application_key", "application_key",
    _join("ovh_", "app_key"), _join("ovh", "appkey"),
    _join("ovh_", "cons_key"), _join("ovh", "conskey"),
    "applicationkey", "ovh_sig", "ovh_signature", "ovhsignature",
    "sig", "signature", "accountkey", "sharedaccesskey",
    "sharedaccesssignature", "aws_secret_access_key", "aws_session_token",
    "database_url", "dsn",
})
_KV_KEY_SUFFIXES = (
    "_api_key", "_access_key", "_secret_key", "_private_key",
    "_client_secret", "_app_secret", "_api_secret", "_webhook_secret",
    "_signing_secret", "_auth_token", "_access_token", "_refresh_token",
    "_id_token", "_session_token", "_bearer_token", "_api_token",
    "_bot_token", "_oauth_token", "_csrf_token", "_consumer_key",
    "_application_secret", "_application_key",
    _join("_ovh_", "app_key"), _join("_ovh_", "cons_key"),
    "_ovh_sig", "_signature",
    "_token", "_secret", "_" + _PW_WORD, "_" + _PWD_WORD, "_" + _PPH_WORD,
)
_KV_SCHEME_WORDS = frozenset({"bearer", "basic", "digest", "token", "apikey", "bot", "negotiate", "ntlm"})
_KV_FAST_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Za-z][A-Za-z0-9_-]{1,48})"
    r"((?:\\?[\"'])?\s*(?:=|:(?!//)|%253[dD]|%3[dD]))"
    r"(?!\s*(?:\\?[\"'])?\[REDACTED)"
    r"(\s*)"
    r"(?:\\\"([^\\\"]+)\\\"|\"([^\"]+)\"|'([^']+)'|"
    r"((?:[^\s\"'&,;)\]}>%]+|%(?!26|2526)[0-9a-fA-F]{2})+))"
)


_SMUG_STOPWORDS = frozenset({
    "ok", "end", "err", "error", "fail", "failed", "failure", "done",
    "and", "or", "in", "on", "at", "to", "for", "from", "with", "without",
    "is", "was", "are", "were", "be", "been", "not", "no", "yes", "none",
    "null", "true", "false", "empty", "missing", "invalid", "expired",
    "tail", "next", "sent", "set", "unset", "found", "line", "file",
    "path", "url", "uri", "host", "port", "user", "name", "code", "status",
    "exit", "http", "https", "returned", "received", "rejected", "denied",
    "accepted", "required", "optional", "omitted", "provided", "supplied",
    "present", "absent", "expected", "unknown", "safely", "cleanly",
})
_PROSE_SAFE_WORDS = _BEARER_PROSE_WORDS | _SMUG_STOPWORDS | frozenset({
    "correct", "incorrect", "wrong", "redacted", "hidden", "masked",
    "stored", "saved", "loaded", "read", "fetched", "blank", "unavailable",
    "needed", "used", "rotated", "revoked", "too", "a", "an", "the",
    "kept", "here", "there", "this", "that", "your", "my", "our", "their",
    "valid", "good", "bad", "old", "new", "short", "long", "weak", "strong",
})
_PROSE_SECRET_RE = re.compile(
    _join(
        r"(?i)\b(",
        _PW_WORD, r"|", _PWD_WORD, r"|", _PPH_WORD,
        r"|pw|token|secret|api[-_ ]?key|credential)",
        r"(\s+(?:is|was|equals)(?:\s*:)?\s+)",
        r"(?!\[REDACTED)",
        r"(\"[^\"]+\"|'[^']+'|[^\s,;\"')\]}]+)",
    )
)
_RED_TOK_RE = re.compile(_join(r"\[", r"REDAC", r"TED(?:-KEY)?\]"))
_SMUG_LEAD_EQ_RE = re.compile(r"[ \t]*=[ \t]*")
_SMUG_CLI_WORD_RE = re.compile(_join(r"(?i)--(?:", "|".join(_CLI_FLAGS), r")$"))
_SMUG_SCHEME_WORD_RE = re.compile(r"(?i)(Bearer|Basic)$")
_SMUG_KEY_WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,48}$")
_SMUG_STOP_SCAN_CHARS = frozenset(" \t\r\n;,)'\"<>(")
_SMUG_WS_BEFORE_KV_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])([A-Za-z][A-Za-z0-9_-]{1,48})\s*(?:=|:(?!//)|%253d|%3d)\s*$"
)
_SMUG_WS_BEFORE_SCHEME_RE = re.compile(
    r"(?i)(?:^|(?<=[^A-Za-z0-9+.-]))(?:[a-z][a-z0-9+.-]{0,31}(?::|%253a|%3a))?(?:/|%252f|%2f){2,}\s*=?\s*$"
)


def _reject_nonfinite(token: str) -> None:
    raise ValueError(sanitize_diagnostic(f"non-finite JSON constant: {token}"))


def _has_invalid_id_char(value: str) -> bool:
    return any(
        ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or 0xD800 <= ord(ch) <= 0xDFFF
        or (ord(ch) > 0x9F and unicodedata.category(ch) in ("Cf", "Zl", "Zp"))
        for ch in value
    )


def _has_nonport_colon(segment: str) -> bool:
    if not _PCT_COLON_RE.search(segment):
        return False
    return _HOST_PORT_ONLY_RE.fullmatch(segment) is None


def _is_benign_host_segment(segment: str) -> bool:
    if not segment or segment != segment.lower():
        return False
    return _BENIGN_HOST_RE.fullmatch(segment) is not None


def _is_secret_like_segment(segment: str) -> bool:
    if not segment or segment.startswith(_RED_PREFIX):
        return False
    return len(segment) >= 6 and (
        len(segment) >= 10
        or any(ch.isdigit() or ch.isupper() or ch in "_+=~%" for ch in segment)
    )


def _peek_post_at(text: str, at_end: int, limit_end: int) -> tuple[int, str, bool]:
    n = min(limit_end, len(text))
    stop = at_end
    while stop < n and text[stop] not in _HOST_STOP:
        stop += 1
    slash_m = _PCT_SLASH_RE.search(text, at_end, stop)
    if slash_m is None:
        if stop == limit_end and limit_end < len(text) and text[limit_end] not in _HOST_STOP:
            return at_end, "", True
        host = text[at_end:stop]
        if not host or host.startswith(_RED_PREFIX) or _is_benign_host_segment(host):
            return at_end, "", False
        if _is_secret_like_segment(host):
            return stop, _REDACTED, False
        return at_end, "", False
    if slash_m.start() == at_end:
        if stop == limit_end and limit_end < len(text) and text[limit_end] not in _HOST_STOP:
            return at_end, "", True
        seg_start = slash_m.end()
        seg_slash = _PCT_SLASH_RE.search(text, seg_start, stop)
        seg_end = seg_slash.start() if seg_slash else stop
        seg = text[seg_start:seg_end]
        if _is_secret_like_segment(seg):
            return seg_end, text[at_end:seg_start] + _REDACTED, False
        return at_end, "", False
    host = text[at_end:slash_m.start()]
    if host.startswith(_RED_PREFIX) or _is_benign_host_segment(host):
        return at_end, "", False
    has_next_at = stop == limit_end and limit_end < len(text) and text[limit_end] not in _HOST_STOP
    if _is_secret_like_segment(host):
        return slash_m.start(), _REDACTED, has_next_at
    return at_end, "", has_next_at


def _scan_smuggled_red_prefix(text: str, floor: int, seg_start: int) -> tuple[int, str] | None:
    """Detect '<scheme:// | //= | secret_kv=> [REDACTED] [<S>]' immediately before seg_start."""
    if seg_start <= floor or text[seg_start - 1] not in " \t/=":
        return None
    j = seg_start
    saw_red = False
    while j > floor:
        j_saved = j
        while j > floor and text[j - 1] in " \t/=":
            j -= 1
        if j - floor >= 10 and text[j - 1] == "]":
            if text.endswith(_RED_PREFIX + "]", floor, j):
                j -= len(_RED_PREFIX) + 1
                saw_red = True
                continue
            if text.endswith(_RED_PREFIX + "-KEY]", floor, j):
                j -= len(_RED_PREFIX) + 5
                saw_red = True
                continue
        j = j_saved
        break
    if not saw_red:
        return None
    lead = text[floor:j]
    sm = _SMUG_WS_BEFORE_SCHEME_RE.search(lead)
    if sm:
        raw_pfx = sm.group(0).rstrip(" \t=")
        return floor + sm.start(), raw_pfx
    km = _SMUG_WS_BEFORE_KV_RE.search(lead)
    if km and _is_secret_kv_key(km.group(1)):
        sm_outer = _SMUG_WS_BEFORE_SCHEME_RE.search(lead[:km.start()])
        if sm_outer:
            raw_pfx = sm_outer.group(0).rstrip(" \t=")
            return floor + sm_outer.start(), raw_pfx
        return j, ""
    return None


def _classify_userinfo_prefix(
    text: str, floor: int, seg_start: int, at_start: int, at_end: int
) -> tuple[int, str] | None:
    chunk = text[seg_start:at_start]
    # 1. Scheme with :// (raw or percent-encoded, mixed encodings allowed).
    scheme_m = None
    for m in _SCHEME_START_RE.finditer(chunk):
        scheme_m = m
    if scheme_m is not None:
        after = chunk[scheme_m.end():]
        if after:
            if after.lower() == "git":
                return None
            if after == _RED_PREFIX + "]" or after == _RED_PREFIX + "-KEY]":
                return seg_start + scheme_m.start(), scheme_m.group(0)
            sm = _PCT_SLASH_RE.search(after)
            if sm is None or sm.start() == 0:
                return seg_start + scheme_m.start(), scheme_m.group(0)
            before_slash = after[:sm.start()]
            if before_slash.startswith(_RED_PREFIX) or _has_nonport_colon(before_slash):
                return seg_start + scheme_m.start(), scheme_m.group(0)
            # Benign host followed by '/': fall through to check trailing path segment only.

    # 2. Space-smuggled '//=' / 'scheme://' / 'secret_key=' + [REDACTED] before chunk.
    if chunk:
        smug = _scan_smuggled_red_prefix(text, floor, seg_start)
        if smug is not None:
            rep_start, pfx = smug
            return rep_start, pfx

    # 3. Protocol-relative '//' / '///' / '://' / '//=' (only when not preceded by a host).
    if chunk:
        pm = _PROTO_REL_RE.match(chunk)
        if pm is not None:
            after = chunk[pm.end():]
            if after and after.lower() != "git":
                return seg_start, pm.group(0)

    # 4. '[REDACTED]@...' or '[REDACTED]/<S>@...'
    if chunk.startswith(_RED_PREFIX + "]") or chunk.startswith(_RED_PREFIX + "-KEY]"):
        red_len = len(_RED_PREFIX) + (1 if chunk.startswith(_RED_PREFIX + "]") else 5)
        tail = chunk[red_len:]
        if not tail or tail.startswith(("/", "%2f", "%2F", "%252f", "%252F")):
            return seg_start, ""

    # 5. Check earlier slash-delimited segments for non-port colons ('u:<S>/x@host', '/u:<S>/x@host', ':<S>/x@host').
    colon_start = scheme_m.end() if scheme_m is not None else 0
    if _PCT_COLON_RE.search(chunk, colon_start) is not None:
        seg_pos = colon_start
        for sm in _PCT_SLASH_RE.finditer(chunk, colon_start):
            seg = chunk[seg_pos:sm.start()]
            if seg:
                cm = _PCT_COLON_RE.search(seg)
                if cm is not None:
                    user = seg[:cm.start()]
                    secret = seg[cm.end():]
                    if (
                        secret
                        and user.lower() not in _BARE_EMAIL_PREFIXES
                        and not user.startswith(_RED_PREFIX)
                        and _has_nonport_colon(seg)
                    ):
                        return seg_start + seg_pos, ""
            seg_pos = sm.end()

    # 6. Trailing segment after last logical '/' (if any).
    last_slash_end = 0
    for sm in _PCT_SLASH_RE.finditer(chunk):
        last_slash_end = sm.end()
    tail = chunk[last_slash_end:]
    if not tail:
        return None
    if tail.lower() == "git":
        return None
    if tail == _RED_PREFIX + "]" or tail == _RED_PREFIX + "-KEY]":
        return seg_start + last_slash_end, ""

    # 5a. '@/' (raw or percent-encoded).
    if _PCT_SLASH_RE.match(text, at_end):
        colon_m = _PCT_COLON_RE.search(tail)
        if colon_m is not None:
            user = tail[:colon_m.start()]
            if user.lower() in _BARE_EMAIL_PREFIXES or user.startswith(_RED_PREFIX):
                return None
            return seg_start + last_slash_end, ""
        if tail.lower() not in _BARE_EMAIL_PREFIXES:
            return seg_start + last_slash_end, ""
        return None

    # 5b. Single '/' (slash_only_pw_bare*): '/<S>@host', '/:<S>@host', '/u:<S>@host', 'u/<S>@host'.
    if last_slash_end > 0:
        slash_m = _PCT_SLASH_RE.search(chunk)
        if slash_m is not None and _PCT_SLASH_RE.search(chunk, slash_m.end()) is None:
            prefix = chunk[:slash_m.start()]
            if prefix:
                cm = _PCT_COLON_RE.search(prefix)
                pfx_head = prefix[:cm.start()] if cm is not None else prefix
                pfx_ok = (
                    pfx_head.lower() not in _BARE_EMAIL_PREFIXES
                    and not _is_benign_host_segment(prefix)
                )
            else:
                pfx_ok = True
            if pfx_ok and (_has_nonport_colon(tail) or _is_secret_like_segment(tail)):
                return seg_start + last_slash_end, ""

    # 5c. Non-port colon in tail: ':<S>@host', 'u:<S>@host', 'host/a:<S>@host'.
    colon_m = _PCT_COLON_RE.search(tail)
    if colon_m is not None:
        user = tail[:colon_m.start()]
        secret = tail[colon_m.end():]
        if user.lower() in _BARE_EMAIL_PREFIXES or user.startswith(_RED_PREFIX):
            return None
        if not user and secret:
            return seg_start + last_slash_end, ""
        if user and secret and _has_nonport_colon(tail):
            return seg_start + last_slash_end, ""
    return None


def _redact_userinfo(text: str) -> str:
    matches = list(_AT_TOKEN_RE.finditer(text))
    if not matches:
        return text
    n = len(text)
    out: list[str] = []
    out_pos = 0
    scan_floor = 0
    active_userinfo = False
    last_red_idx = -1
    changed = False
    red_at = _REDACTED + "@"
    for idx, m in enumerate(matches):
        at_start, at_end = m.start(), m.end()
        next_limit = matches[idx + 1].start() if idx + 1 < len(matches) else n
        if active_userinfo:
            gap = text[scan_floor:at_start]
            if not any(ch in _AUTH_HARD_STOP for ch in gap):
                # Do not collapse across a benign host followed by '/': e.g. @example.com/@alice
                slash_m = _PCT_SLASH_RE.search(gap)
                if slash_m is not None and slash_m.start() > 0 and _is_benign_host_segment(gap[:slash_m.start()]):
                    active_userinfo = False
                else:
                    if last_red_idx >= 0:
                        del out[last_red_idx:]
                        out.append(red_at)
                    changed = True
                    rep_end, rep_text, cont = _peek_post_at(text, at_end, next_limit)
                    if rep_end > at_end:
                        out.append(rep_text)
                        out_pos = rep_end
                    else:
                        out_pos = at_end
                    scan_floor = out_pos
                    active_userinfo = cont
                    continue
            else:
                active_userinfo = False

        seg_start = at_start
        while seg_start > scan_floor and text[seg_start - 1] not in _AUTH_HARD_STOP:
            seg_start -= 1
        decision = _classify_userinfo_prefix(text, scan_floor, seg_start, at_start, at_end)
        if decision is None:
            scan_floor = at_end
            continue
        rep_start, pfx = decision
        if rep_start < out_pos:
            # Never walk backward over already-emitted text.
            scan_floor = at_end
            continue
        out.append(text[out_pos:rep_start])
        if pfx:
            out.append(pfx)
        last_red_idx = len(out)
        out.append(red_at)
        if text[rep_start:at_end] != pfx + red_at:
            changed = True
        rep_end, rep_text, cont = _peek_post_at(text, at_end, next_limit)
        if rep_end > at_end:
            out.append(rep_text)
            if text[at_end:rep_end] != rep_text:
                changed = True
            out_pos = rep_end
        else:
            out_pos = at_end
        scan_floor = out_pos
        active_userinfo = cont
    if not changed:
        return text
    out.append(text[out_pos:])
    return "".join(out)


def _redact_prose_secret(match: re.Match[str]) -> str:
    lead, sep, raw_val = match.group(1), match.group(2), match.group(3)
    if raw_val.startswith('"') and raw_val.endswith('"') and len(raw_val) >= 2:
        inner = raw_val[1:-1]
        if inner.strip().lower() in _PROSE_SAFE_WORDS or inner.startswith(_RED_PREFIX):
            return match.group(0)
        return f'{lead}{sep}"{_REDACTED}"'
    if raw_val.startswith("'") and raw_val.endswith("'") and len(raw_val) >= 2:
        inner = raw_val[1:-1]
        if inner.strip().lower() in _PROSE_SAFE_WORDS or inner.startswith(_RED_PREFIX):
            return match.group(0)
        return f"{lead}{sep}'{_REDACTED}'"
    stripped = raw_val.rstrip(".")
    trail = raw_val[len(stripped):]
    if not stripped or stripped.lower() in _PROSE_SAFE_WORDS or stripped.startswith(_RED_PREFIX):
        return match.group(0)
    return f"{lead}{sep}{_REDACTED}{trail}"


def _check_word_boundary(text: str, start: int, allow_hyphen_underscore: bool) -> bool:
    if start == 0:
        return True
    ch = text[start - 1]
    if ch.isascii() and ch.isalnum():
        low_pfx = text[max(0, start - 5):start].lower()
        return low_pfx.endswith(("%20", "%2520", "%3a", "%253a"))
    if allow_hyphen_underscore and ch in "_-":
        return False
    return True


def _match_key_before_sep(
    text: str, floor: int, sep_start: int, sep_raw: str, raw_after: str, allow_colon_slash: bool
) -> tuple[int, str, str, bool] | None:
    """Match CLI flag, Bearer/Basic, or secret KV key ending at sep_start."""
    if sep_raw == ":" and not allow_colon_slash and raw_after.startswith("//"):
        return None
    ws_l = sep_start
    while ws_l > floor and text[ws_l - 1] in " \t":
        ws_l -= 1
    win_start = max(floor, ws_l - 64)
    window = text[win_start:ws_l]
    extra = any(ch in raw_after for ch in "/=[")
    cm = _SMUG_CLI_WORD_RE.search(window)
    if cm is not None:
        abs_start = win_start + cm.start()
        if _check_word_boundary(text, abs_start, True):
            full_sep = text[ws_l:sep_start] + sep_raw
            if "=" in full_sep:
                return abs_start, cm.group(0), "=", extra
            if full_sep or (raw_after and raw_after[0] in " \t"):
                return abs_start, cm.group(0), " ", extra
    bm = _SMUG_SCHEME_WORD_RE.search(window)
    if bm is not None:
        abs_start = win_start + bm.start()
        if _check_word_boundary(text, abs_start, False):
            full_sep = text[ws_l:sep_start] + sep_raw
            low_sep = full_sep.lower()
            if "=" in full_sep:
                return abs_start, bm.group(1), "=", extra
            if ":" in full_sep or "%3d" in low_sep or "%253d" in low_sep:
                norm = ": " if ":" in full_sep else full_sep
                return abs_start, bm.group(1), norm, extra
            if full_sep or (raw_after and raw_after[0] in " \t"):
                norm = full_sep if low_sep in ("%20", "%2520") else " "
                return abs_start, bm.group(1), norm, extra
    if sep_raw:
        km = _SMUG_KEY_WORD_RE.search(window)
        if km is not None:
            abs_start = win_start + km.start()
            if _check_word_boundary(text, abs_start, False) and _is_secret_kv_key(km.group(0)):
                full_sep = text[ws_l:sep_start] + sep_raw
                low_full = full_sep.lower()
                if (
                    (full_sep.endswith(":") or low_full.endswith(("%3a", "%253a")))
                    and raw_after
                    and raw_after[0] in " \t"
                ):
                    full_sep += " "
                if low_full in ("%20", "%2520"):
                    return None
                return abs_start, km.group(0), full_sep, extra
    return None


def _collapse_smuggled_redacted(text: str) -> str:
    n = len(text)
    pos = 0
    out: list[str] = []
    changed = False
    scanned_no_dbl_floor = 0
    dbl_slash_run_end = -1
    while pos < n:
        rm = _RED_TOK_RE.search(text, pos)
        if rm is None:
            break
        red_start, red_end = rm.start(), rm.end()
        red_tok = rm.group(0)
        j = red_start
        while j > pos and text[j - 1] in " \t/=[":
            j -= 1
        raw_after_q = text[j:red_start]
        quote = ""
        q_pos = j
        if j - pos >= 2 and text[j - 2:j] in ('\\"', "\\'"):
            quote = text[j - 2:j]
            q_pos = j - 2
        elif j - pos >= 1 and text[j - 1] in ('"', "'"):
            quote = text[j - 1]
            q_pos = j - 1
        if quote:
            j_pre = q_pos
            while j_pre > pos and text[j_pre - 1] in " \t/=[":
                j_pre -= 1
            raw_before_q = text[j_pre:q_pos]
        else:
            j_pre = j
            raw_before_q = raw_after_q
            raw_after_q = ""

        rep_start = -1
        head = ""
        consumed_extra = False
        keep_if_noop = False
        is_dbl_slash = False

        # Trigger A/B/C: CLI flag, Bearer/Basic, or secret KV key.
        eq_m = _SMUG_LEAD_EQ_RE.match(raw_before_q)
        sep_matched = None
        if eq_m is not None:
            sep_matched = _match_key_before_sep(
                text, pos, j_pre, eq_m.group(0), raw_before_q[eq_m.end():] + raw_after_q, True
            )
        elif j_pre > pos and text[j_pre - 1] == ":":
            sep_matched = _match_key_before_sep(
                text, pos, j_pre - 1, ":", raw_before_q + raw_after_q, False
            )
        else:
            low_tail = text[max(pos, j_pre - 10):j_pre].lower()
            enc_sep = ""
            for cand in ("%253a%2520", "%253a", "%253d", "%2520", "%3a%20", "%3a", "%3d", "%20"):
                if low_tail.endswith(cand):
                    enc_sep = text[j_pre - len(cand):j_pre]
                    break
            if enc_sep:
                sep_matched = _match_key_before_sep(
                    text, pos, j_pre - len(enc_sep), enc_sep, raw_before_q + raw_after_q, False
                )
            else:
                sep_matched = _match_key_before_sep(
                    text, pos, j_pre, "", raw_before_q + raw_after_q, False
                )
        if sep_matched is not None:
            rep_start, key, norm_sep, consumed_extra = sep_matched
            head = f"{key}{norm_sep}{quote}{red_tok}"
        else:
            eq_idx = raw_before_q.find("=")
            # Trigger D: '=//[REDACTED] [REDACTED] <S>' (including non-secret key prefixes).
            if eq_idx >= 0 and (
                "//" in raw_before_q[eq_idx + 1:] or (quote and "//" in raw_after_q)
            ):
                rep_start = j_pre + eq_idx
                dbl_in_before = raw_before_q.find("//", eq_idx + 1)
                if dbl_in_before >= 0:
                    rest_after = raw_before_q[dbl_in_before + 2:] + raw_after_q
                else:
                    dbl_in_after = raw_after_q.find("//")
                    rest_after = raw_after_q[dbl_in_after + 2:]
                consumed_extra = any(ch in rest_after for ch in "/=[")
                head = f"=//{quote}{red_tok}"
                keep_if_noop = True
                is_dbl_slash = True
            # Trigger E1: '//[...=[REDACTED]] <S>' directly inside raw_before_q.
            elif (dbl_idx := raw_before_q.find("//")) >= 0:
                eq_after = raw_before_q.find("=", dbl_idx + 2)
                if eq_after >= 0:
                    rep_start = j_pre + eq_after
                    rest_after = raw_before_q[eq_after + 1:] + raw_after_q
                    head = f"={quote}{red_tok}"
                else:
                    rep_start = j_pre + dbl_idx
                    rest_after = raw_before_q[dbl_idx + 2:] + raw_after_q
                    head = f"//{quote}{red_tok}"
                consumed_extra = any(ch in rest_after for ch in "/=[")
                keep_if_noop = True
                is_dbl_slash = True
            # Trigger E2: '//...=[REDACTED] <S>' with non-whitespace token between '//' and '='.
            elif eq_idx >= 0:
                stop_floor = max(pos, scanned_no_dbl_floor)
                scan_p = j_pre
                found_dbl = False
                hit_stop = False
                while scan_p > stop_floor:
                    if text[scan_p - 1] in _SMUG_STOP_SCAN_CHARS:
                        hit_stop = True
                        break
                    if scan_p >= 2 and text[scan_p - 2:scan_p] == "//":
                        found_dbl = True
                        break
                    scan_p -= 1
                if not found_dbl and not hit_stop:
                    if stop_floor == pos and pos == dbl_slash_run_end:
                        found_dbl = True
                    else:
                        scanned_no_dbl_floor = red_end
                if found_dbl:
                    rep_start = j_pre + eq_idx
                    rest_after = raw_before_q[eq_idx + 1:] + raw_after_q
                    consumed_extra = any(ch in rest_after for ch in "/=[")
                    head = f"={quote}{red_tok}"
                    keep_if_noop = True
                    is_dbl_slash = True

        if rep_start < 0:
            out.append(text[pos:red_end])
            pos = red_end
            continue

        j_fwd = red_end
        last_consumed = j_fwd
        saw_sep = False
        while j_fwd < n:
            k = j_fwd
            while k < n:
                if text[k] in " \t/=":
                    if text[k] in "/=":
                        consumed_extra = True
                    saw_sep = True
                    k += 1
                    continue
                if text[k] == "%":
                    if text.startswith("20", k + 1):
                        saw_sep = True
                        k += 3
                        continue
                    if text.startswith("2520", k + 1):
                        saw_sep = True
                        k += 5
                        continue
                break
            if k < n and text[k] == "]":
                p = k + 1
                while p < n and text[p] in " \t/=":
                    p += 1
                if p < n and text[p] not in "\"',;)}]":
                    consumed_extra = True
                    saw_sep = True
                    j_fwd = p
                    last_consumed = k + 1
                    continue
            if text.startswith(_RED_PREFIX + "]", k):
                consumed_extra = True
                saw_sep = True
                j_fwd = k + len(_RED_PREFIX) + 1
                last_consumed = j_fwd
                continue
            if text.startswith(_RED_PREFIX + "-KEY]", k):
                consumed_extra = True
                saw_sep = True
                j_fwd = k + len(_RED_PREFIX) + 5
                last_consumed = j_fwd
                continue
            j_fwd = k
            break
        if saw_sep and j_fwd < n:
            end_tok = j_fwd
            while end_tok < n and text[end_tok] not in " \t\r\n,;\"')}]":
                end_tok += 1
            tok = text[j_fwd:end_tok]
            tok_core = tok.rstrip(".")
            low_core = tok_core.lower()
            lhs, eq, rhs = tok_core.partition("=")
            looks_kv = bool(
                eq and rhs and not tok_core.endswith("=")
                and lhs and lhs == lhs.lower()
                and lhs.replace("-", "").replace("_", "").isalnum()
            )
            skip_tok = (
                not tok_core
                or tok_core.startswith(("--", _RED_PREFIX, "http://", "https://"))
                or tok_core.endswith(":")
                or looks_kv
                or (not consumed_extra and low_core in _SMUG_STOPWORDS)
            )
            if not skip_tok:
                last_consumed = j_fwd + len(tok_core)
        if keep_if_noop and not consumed_extra and last_consumed == red_end:
            out.append(text[pos:red_end])
            pos = red_end
            if is_dbl_slash:
                dbl_slash_run_end = red_end
            continue
        out.append(text[pos:rep_start])
        out.append(head)
        if text[rep_start:last_consumed] != head:
            changed = True
        pos = last_consumed
        if is_dbl_slash:
            dbl_slash_run_end = last_consumed
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _looks_like_bearer_secret(scheme: str, token: str) -> bool:
    low = token.lower()
    if low in _BEARER_PROSE_WORDS or token.startswith("[REDACTED"):
        return False
    if scheme.lower() == "basic":
        if len(token) >= 8 and (any(ch in "+/=0123456789" for ch in token) or (token != low and token != token.upper())):
            return True
        return False
    if len(token) >= 20:
        return True
    if len(token) >= 6 and (any(ch.isdigit() or ch in "._~+/=-" for ch in token) or (token != low and len(token) >= 12)):
        return True
    return False


def _redact_standalone_bearer(match: re.Match[str]) -> str:
    scheme, sep, token = match.group(1), match.group(2), match.group(3)
    if not _looks_like_bearer_secret(scheme, token):
        return match.group(0)
    return scheme + sep + _REDACTED


def _redact_cli_flag(match: re.Match[str]) -> str:
    flag = match.group(1)
    if match.group(2) is not None:
        val = match.group(3)
        if val.strip("\"'").startswith("[REDACTED"):
            return match.group(0)
        if val.startswith('"') and val.endswith('"'):
            return f'{flag}="{_REDACTED}"'
        if val.startswith("'") and val.endswith("'"):
            return f"{flag}='{_REDACTED}'"
        return f"{flag}={_REDACTED}"
    sep, val = match.group(4), match.group(5)
    if val.strip("\"'").startswith("[REDACTED"):
        return match.group(0)
    if val.startswith('"') and val.endswith('"'):
        return f'{flag}{sep}"{_REDACTED}"'
    if val.startswith("'") and val.endswith("'"):
        return f"{flag}{sep}'{_REDACTED}'"
    return f"{flag}{sep}{_REDACTED}"


_CLI_TRAIL_CHARS = ".,;)]}\"'"
_CLI_LEAD_CHARS = "\"'([{"


def _peel_cli_value_bounds(segment: str, start: int, end: int) -> tuple[str, str, str]:
    raw = segment[start:end]
    for q in ('\\"', "\\'", '"', "'"):
        if raw.startswith(q):
            lead = q
            inner = raw[len(q):]
            suffix_parts: list[str] = []
            while inner and inner[-1] in _CLI_TRAIL_CHARS:
                if len(q) == 2 and inner.endswith(q):
                    break
                if len(q) == 1 and inner[-1] == q:
                    break
                suffix_parts.append(inner[-1])
                inner = inner[:-1]
            if inner.endswith(q):
                trail = q + "".join(reversed(suffix_parts))
                inner = inner[:-len(q)]
            else:
                trail = "".join(reversed(suffix_parts))
            return lead, inner, trail
    trail_start = len(raw)
    while trail_start > 0:
        if trail_start >= 2 and raw[trail_start - 2:trail_start] in ('\\"', "\\'"):
            trail_start -= 2
            continue
        if raw[trail_start - 1] in _CLI_TRAIL_CHARS:
            trail_start -= 1
            continue
        break
    return "", raw[:trail_start], raw[trail_start:]


def _scan_quoted_value_end(segment: str, start: int, quote: str) -> int:
    n = len(segment)
    qlen = len(quote)
    pos = start + qlen
    while pos < n:
        if qlen == 1 and segment[pos] == "\\" and pos + 1 < n:
            pos += 2
            continue
        if segment.startswith(quote, pos):
            end = pos + qlen
            while end < n and segment[end] in _CLI_TRAIL_CHARS:
                end += 1
            return end
        pos += 1
    return n


def _is_reset_cmd(word: str) -> bool:
    return word.lower() in ("git", "ssh", "scp", "sftp", "psql", "mkdir")


def _extract_cmd_name(raw: str) -> str:
    stripped = raw.strip(_CLI_LEAD_CHARS + _CLI_TRAIL_CHARS + ",;:")
    if _CURL_CMD_RE.match(stripped) or _PASS_TOOL_RE.match(stripped) or _is_reset_cmd(stripped):
        return stripped
    if "=" in raw and not raw.startswith("--"):
        rhs = raw.split("=", 1)[1].lstrip(_CLI_LEAD_CHARS).rstrip(_CLI_TRAIL_CHARS + ",;:")
        if _CURL_CMD_RE.match(rhs) or _PASS_TOOL_RE.match(rhs) or _is_reset_cmd(rhs):
            return rhs
    return stripped


def _redact_shell_segment_flags(segment: str) -> str:
    n = len(segment)
    if n == 0:
        return segment
    is_curl = False
    is_pass_tool = False
    out: list[str] = []
    pos = 0
    i = 0
    while i < n:
        while i < n and segment[i].isspace():
            i += 1
        if i >= n:
            break
        start = i
        while i < n and not segment[i].isspace():
            i += 1
        end = i
        raw = segment[start:end]
        cmd = _extract_cmd_name(raw)
        if _CURL_CMD_RE.match(cmd):
            is_curl = True
            is_pass_tool = False
            continue
        if _PASS_TOOL_RE.match(cmd):
            is_pass_tool = True
            is_curl = False
            continue
        if _is_reset_cmd(cmd):
            is_curl = False
            is_pass_tool = False
            continue
        if not (is_curl or is_pass_tool):
            continue
        flag_tok = raw.strip(_CLI_LEAD_CHARS + _CLI_TRAIL_CHARS)
        redact_next = False
        att_prefix = ""
        if is_curl and flag_tok in ("-u", "--user"):
            redact_next = True
        elif is_curl and flag_tok.startswith("--user="):
            att_prefix = raw[:raw.index("=") + 1]
        elif is_curl and flag_tok.startswith("-u") and len(flag_tok) > 2:
            att_prefix = raw[:raw.find("-u") + 2]
        elif is_pass_tool and flag_tok in ("-p", "-P"):
            redact_next = True
        elif is_pass_tool and flag_tok.startswith(("-p", "-P")) and len(flag_tok) > 2:
            att_prefix = raw[:raw.find(flag_tok[:2]) + 2]
        if att_prefix:
            val_start = start + len(att_prefix)
            val_end = end
            for q in ('\\"', "\\'", '"', "'"):
                if segment.startswith(q, val_start):
                    val_end = _scan_quoted_value_end(segment, val_start, q)
                    break
            lead, core, trail = _peel_cli_value_bounds(segment, val_start, val_end)
            if core and not core.startswith(_RED_PREFIX):
                out.append(segment[pos:val_start])
                out.append(lead + _REDACTED + trail)
                pos = val_end
            i = max(i, val_end)
            continue
        if redact_next:
            j = i
            while j < n and segment[j].isspace():
                j += 1
            if j >= n:
                break
            nxt_start = j
            nxt_end = j
            for q in ('\\"', "\\'", '"', "'"):
                if segment.startswith(q, nxt_start):
                    nxt_end = _scan_quoted_value_end(segment, nxt_start, q)
                    break
            else:
                while nxt_end < n and not segment[nxt_end].isspace():
                    nxt_end += 1
            nxt_raw = segment[nxt_start:nxt_end]
            if nxt_raw.startswith("--"):
                i = nxt_start
                continue
            lead, core, trail = _peel_cli_value_bounds(segment, nxt_start, nxt_end)
            if core and not core.startswith(_RED_PREFIX):
                rep_end = nxt_end
                rep_trail = trail
                if is_curl and core.endswith(":"):
                    k = nxt_end
                    while k < n and segment[k].isspace():
                        k += 1
                    if k < n:
                        k_end = k
                        for q in ('\\"', "\\'", '"', "'"):
                            if segment.startswith(q, k):
                                k_end = _scan_quoted_value_end(segment, k, q)
                                break
                        else:
                            while k_end < n and not segment[k_end].isspace():
                                k_end += 1
                        _, k_core, k_trail = _peel_cli_value_bounds(segment, k, k_end)
                        if k_core and not k_core.startswith(("-", _RED_PREFIX, "http://", "https://")):
                            rep_end = k_end
                            rep_trail = k_trail
                out.append(segment[pos:nxt_start])
                out.append(lead + _REDACTED + rep_trail)
                pos = rep_end
                i = rep_end
                continue
            i = nxt_end
            continue
    if not out:
        return segment
    out.append(segment[pos:])
    return "".join(out)


def _redact_cli_short_flags(text: str) -> str:
    lower = text.lower()
    if not any(name in lower for name in ("curl", "wget", "sshpass", "mysql", "mariadb", "unzip", "zip", "7z", "redis-cli", "plink")):
        return text
    parts = _SHELL_SEG_SPLIT_RE.split(text)
    for idx in range(0, len(parts), 2):
        parts[idx] = _redact_shell_segment_flags(parts[idx])
    return "".join(parts)


def _is_secret_kv_key(key: str) -> bool:
    norm = key.lower().replace("-", "_")
    if norm in _KV_KEY_SET:
        return True
    if "_" in norm and norm.endswith(_KV_KEY_SUFFIXES):
        return True
    return False


def _redact_kv(match: re.Match[str]) -> str:
    key, sep = match.group(1), match.group(2) + match.group(3)
    if not _is_secret_kv_key(key):
        return match.group(0)
    norm = key.lower().replace("-", "_")
    if match.group(4) is not None:
        return f'{key}{sep}\\"{_REDACTED}\\"'
    if match.group(5) is not None:
        return f'{key}{sep}"{_REDACTED}"'
    if match.group(6) is not None:
        return f"{key}{sep}'{_REDACTED}'"
    val = match.group(7)
    if norm.endswith(_AUTH_HEADER_WORD) and val.lower() in _KV_SCHEME_WORDS:
        rest = match.string[match.end():].lstrip()
        if rest.startswith("[REDACTED") or rest.lower().startswith(("%20[redacted", "%2520[redacted")):
            return match.group(0)
    return f"{key}{sep}{_REDACTED}"


def _redact_header(match: re.Match[str]) -> str:
    name, colon, ws, scheme = match.group(1), match.group(2), match.group(3), match.group(4)
    if scheme:
        return f"{name}{colon}{ws}{scheme}{match.group(5)}{_REDACTED}"
    return f"{name}{colon}{ws}{_REDACTED}"


def sanitize_diagnostic(value: object) -> str:
    """Return a single-line, ANSI/BiDi/control-stripped, secret-redacted diagnostic string in linear time."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (bytes, bytearray, memoryview)):
        text = bytes(value).decode("utf-8", errors="replace")
    else:
        text = str(value)
    if any(ch in text for ch in _ANSI_TRIGGERS):
        text = _ANSI_RE.sub("", text)
    if not text.isascii():
        text = _CTRL_STRIP_RE.sub("", text)
    text = text.translate(_ASCII_CTRL_TRANS)

    if "-----" in text:
        text = _PEM_RE.sub(_REDACTED_KEY, text)
    low = text.lower()
    if (
        "putty-" in low or "private-lines" in low or "public-lines" in low
        or "private-mac" in low or "private-hash" in low or "argon2-" in low
        or "key-derivation" in low or "encryption:" in low
    ):
        text = _PPK_FULL_RE.sub(_REDACTED_KEY, text)
        text = _PPK_HEADERLESS_RE.sub(_REDACTED_KEY, text)
        text = _PPK_PUBLIC_RE.sub(_REDACTED_KEY, text)
        text = _PPK_KDF_RE.sub(_REDACTED_KEY, text)
        text = _PPK_MAC_RE.sub(lambda m: m.group(1) + m.group(2) + _REDACTED, text)
    if "\n" in text or "\r" in text or "\t" in text or "\u2028" in text or "\u2029" in text:
        text = _WS_CTRL_RE.sub(" ", text)
    low = text.lower()

    if "M" in text or "308" in text:
        text = _DER_PKCS8_RE.sub(_REDACTED_KEY, text)

    if "slack" in low:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)
        text = _SLACK_API_HOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)
    if "webhooks/" in low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)
        text = _DISCORD_REL_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED, text)

    if "@" in text or "%40" in low or "%2540" in low:
        text = _redact_userinfo(text)

    if "enc" in low:
        text = _ENC_BRACKET_RE.sub(_join("ENC[", _REDACTED, "]"), text)
        text = _ENC_VER_RE.sub(lambda m: m.group(1) + m.group(2) + _REDACTED, text)

    if "digest" in low:
        text = _DIGEST_STANDALONE_RE.sub(lambda m: m.group(1) + m.group(2) + _REDACTED, text)
    if _AUTH_HEADER_WORD in low or "x-" in low or "private-token" in low:
        text = _HEADER_RE.sub(_redact_header, text)
    if _COOKIE_WORD in low:
        text = _COOKIE_HEADER_RE.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + _REDACTED, text)
    if "bearer" in low or "basic" in low:
        text = _BEARER_STANDALONE_RE.sub(_redact_standalone_bearer, text)

    if "$1$" in text:
        text = _OVH_SIG_STANDALONE_RE.sub(_REDACTED, text)
    text = _TOKEN_RE.sub(_REDACTED, text)
    if "--" in text:
        text = _CLI_FLAG_RE.sub(_redact_cli_flag, text)
    text = _redact_cli_short_flags(text)
    if "=" in text or ":" in text or "%3d" in low or "%253d" in low:
        text = _KV_FAST_RE.sub(_redact_kv, text)
    if " is" in low or " was" in low or " equals" in low:
        text = _PROSE_SECRET_RE.sub(_redact_prose_secret, text)
    if _RED_PREFIX in text:
        text = _collapse_smuggled_redacted(text)
    return text


def _validate_path(path: object) -> str:
    try:
        path_str = os.fspath(path)
    except TypeError as exc:
        raise ValueError(sanitize_diagnostic(f"invalid session path: {exc}")) from exc
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        raise ValueError(sanitize_diagnostic("invalid session path"))
    return path_str


@contextmanager
def _directory(path: str | Path, *, dir_fd: int | None = None):
    if dir_fd is not None and (not isinstance(path, str) or not path or "\x00" in path):
        raise ValueError(sanitize_diagnostic("invalid directory name"))
    fd = os.open(path, _DIR_FLAGS, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _open_regular(path: str | Path, *, dir_fd: int | None = None):
    if dir_fd is not None and (not isinstance(path, str) or not path or "\x00" in path):
        raise ValueError(sanitize_diagnostic("invalid file name"))
    fd = os.open(path, _FILE_FLAGS, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        return os.fdopen(fd, "rb"), st
    except BaseException:
        os.close(fd)
        raise


def _header_id_from_stream(fh, lines: int = HEADER_LINES) -> str:
    for _ in range(lines):
        raw = fh.readline(HEADER_MAX + 1)
        if not raw or len(raw) > HEADER_MAX:
            return ""
        try:
            entry = json.loads(raw.decode("utf-8"), parse_constant=_reject_nonfinite)
        except (ValueError, RecursionError):
            return ""
        if isinstance(entry, dict) and entry.get("type") == "session":
            sid = entry.get("id")
            return sid if isinstance(sid, str) and SID.fullmatch(sid) else ""
    return ""


def _sid_for_file(path: Path, fh) -> str:
    timestamp, separator, sid = path.stem.partition("_")
    if separator and STAMP.fullmatch(timestamp) and SID.fullmatch(sid):
        return sid
    return _header_id_from_stream(fh, HEADER_LINES)


def RESUME(key, cwd):
    if not isinstance(key, str) or not key.startswith("omp:/") or _has_invalid_id_char(key):
        return ""
    path = Path(key[4:])
    stamp, separator, sid = path.stem.partition("_")
    try:
        root_resolved = ROOT.resolve()
    except (OSError, RuntimeError, ValueError):
        root_resolved = None
    if (
        root_resolved is not None
        and separator
        and STAMP.fullmatch(stamp)
        and SID.fullmatch(sid)
        and path.parent.parent == root_resolved
    ):
        return shlex.join(["omp", f"--resume={sid}"])
    return shlex.join(["omp", f"--resume={path}"])


def _text(content, limit=None):
    if limit is None:
        limit = MESSAGE_CHARS
    if isinstance(content, str):
        stripped = content.strip()
        if len(stripped) > limit:
            raise ValueError(sanitize_diagnostic("omp message exceeds character budget"))
        return stripped
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    pending_parts: list[str] = []
    seen_nonws = False
    content_len = 0
    pending_ws = 0
    last_rs = 0
    for b in content:
        if not (isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)):
            continue
        t = b["text"]
        lstripped = t.lstrip()
        if not lstripped:
            if seen_nonws:
                pending_ws += 1 + len(t)
                pending_parts.append(t)
            continue
        ls = len(t) - len(lstripped)
        rstripped = t.rstrip()
        rs = len(rstripped)
        if not seen_nonws:
            content_len = rs - ls
            if content_len > limit:
                raise ValueError(sanitize_diagnostic("omp message exceeds character budget"))
            parts.append(t[ls:])
            last_rs = rs - ls
            pending_ws = len(t) - rs
            seen_nonws = True
        else:
            content_len += pending_ws + 1 + rs
            if content_len > limit:
                raise ValueError(sanitize_diagnostic("omp message exceeds character budget"))
            if pending_parts:
                parts.extend(pending_parts)
                pending_parts.clear()
            parts.append(t)
            last_rs = rs
            pending_ws = len(t) - rs
    if not parts:
        return ""
    parts[-1] = parts[-1][:last_rs]
    return "\n".join(parts)


def _read(path):
    path_str = _validate_path(path)
    target = Path(path_str)
    if not target.name or target.name in (".", ".."):
        raise ValueError(sanitize_diagnostic("invalid session file path"))
    cwd, title, msgs = "", "", []
    record_count = 0
    total_bytes = 0
    total_chars = 0
    with _directory(target.parent) as parent_fd:
        fh, st = _open_regular(target.name, dir_fd=parent_fd)
        with fh:
            if st.st_size > TRANSCRIPT_BYTES:
                raise ValueError(sanitize_diagnostic("omp transcript exceeds byte budget"))
            while raw := fh.readline(RECORD_BYTES + 1):
                record_count += 1
                total_bytes += len(raw)
                if (
                    len(raw) > RECORD_BYTES
                    or total_bytes > TRANSCRIPT_BYTES
                    or record_count > TRANSCRIPT_RECORDS
                ):
                    raise ValueError(sanitize_diagnostic("omp transcript exceeds record or byte budget"))
                if not raw.strip():
                    continue
                try:
                    decoded = raw.decode("utf-8")
                    d = json.loads(decoded, parse_constant=_reject_nonfinite)
                except (ValueError, RecursionError) as exc:
                    raise ValueError(sanitize_diagnostic(f"invalid omp session record at line {record_count}: {exc}")) from exc
                if not isinstance(d, dict):
                    raise ValueError(sanitize_diagnostic("omp session record is not a JSON object"))
                kind = d.get("type")
                if kind is not None and not isinstance(kind, str):
                    raise ValueError(sanitize_diagnostic("omp session record type is not a string"))
                if kind == "title":
                    raw_title = d.get("title")
                    if isinstance(raw_title, str):
                        cleaned = raw_title.strip()
                        if len(cleaned) > MESSAGE_CHARS:
                            raise ValueError(sanitize_diagnostic("omp session title exceeds character budget"))
                        title = cleaned
                elif kind == "session":
                    raw_cwd = d.get("cwd")
                    if isinstance(raw_cwd, str) and raw_cwd:
                        if len(raw_cwd) > MESSAGE_CHARS:
                            raise ValueError(sanitize_diagnostic("omp session cwd exceeds character budget"))
                        cwd = raw_cwd
                elif kind == "message":
                    m = d.get("message")
                    if isinstance(m, dict) and m.get("role") in ("user", "assistant"):
                        text = _text(m.get("content"), MESSAGE_CHARS)
                        if len(text) > 3:
                            total_chars += len(text)
                            if total_chars > TRANSCRIPT_CHARS:
                                raise ValueError(sanitize_diagnostic("omp transcript exceeds indexed text budget"))
                            msgs.append((m["role"], text))
    if not title:
        title = " ".join(next((t for r, t in msgs if r == "user"), "").split())[:80]
    return cwd, title, msgs


def _stores():
    """The session directories, one bucket per project below each."""
    stores = []
    try:
        with _directory(ROOT):
            stores.append(ROOT)
    except (OSError, RuntimeError, ValueError):
        pass
    profile_names = []
    try:
        with _directory(CONFIG) as config_fd, _directory("profiles", dir_fd=config_fd) as profiles_fd:
            with os.scandir(profiles_fd) as entries:
                for scanned, entry in enumerate(entries, 1):
                    if scanned > MAX_PROFILES:
                        break
                    if "\x00" in entry.name:
                        continue
                    try:
                        if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    profile_names.append(entry.name)
            for name in sorted(profile_names):
                try:
                    with (
                        _directory(name, dir_fd=profiles_fd) as profile_fd,
                        _directory("agent", dir_fd=profile_fd) as agent_fd,
                        _directory("sessions", dir_fd=agent_fd),
                    ):
                        stores.append(CONFIG / "profiles" / name / "agent" / "sessions")
                except (OSError, RuntimeError, ValueError):
                    continue
    except (OSError, RuntimeError, ValueError):
        pass
    return stores


def sessions():
    seen = set()
    total_files = 0
    for root in _stores():
        try:
            with _directory(root) as root_fd, os.scandir(root_fd) as buckets:
                for bucket_count, bucket in enumerate(buckets, 1):
                    if bucket_count > MAX_BUCKETS_PER_STORE:
                        break
                    if "\x00" in bucket.name:
                        continue
                    try:
                        if bucket.is_symlink() or not bucket.is_dir(follow_symlinks=False):
                            continue
                        with _directory(bucket.name, dir_fd=root_fd) as bucket_fd, os.scandir(bucket_fd) as files:
                            for file_count, entry in enumerate(files, 1):
                                if file_count > MAX_FILES_PER_BUCKET or total_files >= MAX_TOTAL_FILES:
                                    break
                                total_files += 1
                                if not entry.name.endswith(".jsonl") or "\x00" in entry.name:
                                    continue
                                try:
                                    if entry.is_symlink():
                                        continue
                                    path = Path(root) / bucket.name / entry.name
                                    key = f"omp:{path.resolve()}"
                                    if key in seen:  # the same file through overlapping stores
                                        continue
                                    fh, st = _open_regular(entry.name, dir_fd=bucket_fd)
                                    with fh:
                                        sid = _sid_for_file(path, fh)
                                except (OSError, RuntimeError, ValueError):  # deleted mid-scan, symlink, or non-regular file
                                    continue
                                if not sid:
                                    continue
                                seen.add(key)
                                legacy = path.stem.split("_", 1)[-1]  # what the first adapter took for the id: the whole name after the first underscore
                                yield {
                                    "key": key,
                                    "sid": sid,
                                    # retire the old, globally colliding keys after a successful load: `omp:<id>`, and `omp:<file name id>` stored with
                                    # that name as its sid (a noncanonical `daily.jsonl`, whose id is in its header)
                                    "supersedes": [f"omp:{sid}", *([(f"omp:{legacy}", legacy)] if legacy != sid else [])],
                                    "fp": f"{st.st_size}:{st.st_mtime_ns}",
                                    "mtime": st.st_mtime,
                                    "load": lambda p=path: _read(p),
                                }
                                if total_files >= MAX_TOTAL_FILES:
                                    return
                    except (OSError, RuntimeError, ValueError):
                        continue
        except (OSError, RuntimeError, ValueError):
            continue


def live_among(sids):
    """(running, unknown) subsets of SIDS from `omp session lease --json`; an id in neither is not running. Any failure of the
    probe (no omp, a timeout, a nonzero exit, an answer that is not {"held": [...], "unknown": [...]}) leaves every id unknown."""
    if isinstance(sids, (str, bytes, bytearray, memoryview, Mapping)):
        return set(), set()
    try:
        iterator = iter(sids)
    except TypeError:
        return set(), set()
    valid = []
    held, unknown = set(), set()
    seen = set()
    for s in iterator:
        if not isinstance(s, str) or not s or s in seen:
            continue
        seen.add(s)
        if _has_invalid_id_char(s):
            unknown.add(s)
            continue
        valid.append(s)
    for i in range(0, len(valid), LEASE_BATCH):
        batch = valid[i:i + LEASE_BATCH]
        try:
            p = subprocess.run(
                ["omp", "session", "lease", "--json", "--", *batch],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=LEASE_TIMEOUT,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            if p.returncode != 0:
                unknown.update(batch)
                continue
            if not isinstance(p.stdout, str):
                raise TypeError(sanitize_diagnostic("lease stdout is not text"))
            if len(p.stdout) > MAX_LEASE_STDOUT_BYTES:
                raise ValueError(sanitize_diagnostic("lease stdout exceeds byte budget"))
            if len(p.stdout.encode("utf-8", errors="replace")) > MAX_LEASE_STDOUT_BYTES:
                raise ValueError(sanitize_diagnostic("lease stdout exceeds byte budget"))
            answer = json.loads(p.stdout, parse_constant=_reject_nonfinite)
            if not isinstance(answer, dict):
                raise TypeError(sanitize_diagnostic("lease answer is not a JSON object"))
            h, u = answer["held"], answer["unknown"]
            if not (isinstance(h, list) and isinstance(u, list) and all(isinstance(x, str) for x in (*h, *u))):
                raise TypeError(sanitize_diagnostic("lease answer is two lists of ids"))
        except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
            unknown.update(batch)
            continue
        asked = set(batch)
        held |= asked & set(h)
        unknown |= asked & set(u)
    return held, unknown - held
