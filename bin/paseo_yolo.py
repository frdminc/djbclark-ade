"""Provider → unattended (YOLO / Bypass) Paseo mode ids.

Home rule restored 2026-11-10: ordinary launches and MCP-created children run
unattended. Wave 4 E6 had mapped ``--perm all`` to each provider's
``defaultMode`` (Claude's advertised default is ``auto``; a create with no
usable unattended mode falls through to Always Ask / ``default``). That was
plan drift — YOLO was the standing policy (paseo-new-seat / paseo-bypass-watch
before the slim-down deleted them).

Explicit restrictive requests and external-security-critical work stay restricted.
External untrusted input (GitHub artifacts) is data per AGENTS.md Trust, not an
Always Ask prompt gate.
"""
from __future__ import annotations

import errno
import math
import os
from pathlib import Path
import re
import stat
import unicodedata

try:
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 import compatibility
    _tomllib = None

from ade_lead_profiles import PREFIX, is_hermes_profile, profile_launch

_ORIG_PROFILE_LAUNCH = profile_launch
_REPO_ROOT = Path(__file__).resolve().parents[1]

_MAX_REGISTRY_BYTES = 256 * 1024
_MAX_TOML_DEPTH = 32
_MAX_TOML_NODES = 10_000
_MAX_PROVIDER_ARG_LEN = 512
_MAX_ID_LEN = 256
_MAX_LABEL_MODES_LEN = 4096
_MAX_LIST_ITEMS = 1024
_MAX_PATH_LEN = 4096
_MAX_SANITIZE_INPUT_LEN = 2_000_000
_READ_CHUNK_BYTES = 65_536

_REPO_SLUG_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,59}\Z")
_MODEL_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*:[A-Za-z0-9][A-Za-z0-9_.:/@+-]*\Z")
_NON_PRINTABLE_ASCII_FAST_RE = re.compile(r"[^\x20-\x7e]")
_BAD_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_VALID_SCOPES = frozenset({"ordinary", "external-security-critical", "operator-restrictive"})
_VALID_CATALOG_STATUSES = frozenset({"ready", "available"})
_VALID_LIVE_STATUSES = frozenset({"idle", "running"})
_TOML_NONFINITE_RE = re.compile(r"[+-]?(?:nan|inf)\Z", re.IGNORECASE)
_TOML_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+\Z")
_URI_OPEN_PREV_CHARS = frozenset(" \t\"'`([{=,;")
_BARE_AUTH_SKIP_PREFIXES = frozenset({
    "mailto", "from", "to", "cc", "bcc", "reply-to", "sender",
})
_BARE_TOK_STOP_RE = re.compile(r"[ \t\"'`<>;,(){}?=\\]")


def _join(*parts: str) -> str:
    return "".join(parts)


_PEM_BEGIN_NEEDLE = _join("-", "-", "-", "-", "-", "begin", " ")
_PEM_END_NEEDLE = _join("-", "-", "-", "-", "-", "end", " ")
_PEM_DASHES = _join("-", "-", "-", "-", "-")

_HDR_NAME_PATTERN = (
    r"(?:proxy-authorization|authorization|www-authenticate|proxy-authenticate|"
    r"set-cookie|cookie|x-api-key|x-auth-token|api-key|auth-token|"
    r"x-[a-z0-9_-]{0,64}(?:token|key|secret|auth|cookie|signature|credential)(?:-\d{1,4})?|"
    r"private[_-]?token|api[_-]?token|bot[_-]?token|oauth[_-]?token|"
    r"csrf[_-]?token|xsrf[_-]?token|service[_-]?token|bearer[_-]?token|"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|"
    r"client[_-]?secret|hmac[_-]?secret|private[_-]?key|secret[_-]?key|"
    r"api[ \t_-]?key|apikey|password|passwd|pwd|secret|token)"
)
_JSON_ESC_HDR_RE = re.compile(
    r'\\"(?P<k>' + _HDR_NAME_PATTERN + r')\\"\s*:\s*\\"',
    re.IGNORECASE,
)
_JSON_HDR_RE = re.compile(
    r'(?P<q>["\'])(?P<k>' + _HDR_NAME_PATTERN + r')(?P=q)\s*:\s*(?P<vq>["\'])',
    re.IGNORECASE,
)
_RAW_HDR_NAMES = (
    r"(?:proxy-authorization|authorization|www-authenticate|proxy-authenticate|"
    r"set-cookie|cookie|x-api-key|x-auth-token|api-key|auth-token|"
    r"private[_-]?token|api[_-]?token|access[_-]?token|refresh[_-]?token|"
    r"id[_-]?token|session[_-]?token|auth[_-]?token|bot[_-]?token|oauth[_-]?token|"
    r"csrf[_-]?token|xsrf[_-]?token|client[_-]?secret|private[_-]?key|secret[_-]?key|"
    r"api[ \t_-]?key|apikey|"
    r"x-[a-z0-9_-]{0,64}(?:token|key|secret|auth|cookie|signature|credential)(?:-\d{1,4})?)"
)
_RAW_HDR_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<h>" + _RAW_HDR_NAMES + r")\s*:\s*",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(?<![A-Za-z0-9_])(?P<s>bearer)\s+", re.IGNORECASE)
_BASIC_RE = re.compile(r"(?<![A-Za-z0-9_])(?P<s>basic)\s+", re.IGNORECASE)
_DIGEST_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<s>digest)\s+(?=[A-Za-z_][A-Za-z0-9_-]*\s*=)",
    re.IGNORECASE,
)
_HAWK_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<s>hawk)\s+(?=[A-Za-z_][A-Za-z0-9_-]*\s*=)",
    re.IGNORECASE,
)
_OAUTH_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<s>oauth)\s+(?=oauth_[a-z0-9_]+\s*=)",
    re.IGNORECASE,
)
_SIGV4_SCHEME = _join("aws", "4", "-", "hmac", "-", "sha", "256")
_SIGV4_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<s>" + re.escape(_SIGV4_SCHEME) + r")\s+(?=credential\s*=)",
    re.IGNORECASE,
)
_AUTH_PARAM_PAIR_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_-]*\s*=\s*(?:\"(?:\\.|[^\"])*\"|'(?:\\.|[^'])*'|[^\s,]+)"
)
_BASIC_TOK_RE = re.compile(
    r"^(?:\[REDACTED\][^\s,;\"'()}]*|\[\[[^\]]*\]\][^\s,;\"'()}]*|"
    r"(?=[A-Za-z0-9+/=_-]*[0-9+/=])[A-Za-z0-9+/=_-]{6,}|[A-Za-z0-9+/=_-]{16,})$"
)

_DELIM_PAT = r"(?:[?&#;]|%(?:25)?(?:3f|26|23|3b))"
_EQ_PAT = r"(?:=|%(?:25)?3d)"
_SEP_US_PAT = r"(?:[_-]|%(?:25)?(?:5f|2d))"
_BOUND_KEYS = (
    r"api" + _SEP_US_PAT + r"key|apikey|x" + _SEP_US_PAT + r"api" + _SEP_US_PAT + r"key|"
    r"private" + _SEP_US_PAT + r"token|api" + _SEP_US_PAT + r"token|"
    r"access" + _SEP_US_PAT + r"token|accesstoken|"
    r"auth" + _SEP_US_PAT + r"token|authtoken|"
    r"refresh" + _SEP_US_PAT + r"token|id" + _SEP_US_PAT + r"token|"
    r"session" + _SEP_US_PAT + r"token|client" + _SEP_US_PAT + r"secret|"
    r"secret" + _SEP_US_PAT + r"key|private" + _SEP_US_PAT + r"key|"
    r"x" + _SEP_US_PAT + r"amz" + _SEP_US_PAT + r"(?:signature|sig|security" + _SEP_US_PAT + r"token|credential)|"
    r"x" + _SEP_US_PAT + r"goog" + _SEP_US_PAT + r"(?:signature|sig|credential|api" + _SEP_US_PAT + r"key)|"
    r"x" + _SEP_US_PAT + r"hub" + _SEP_US_PAT + r"signature(?:" + _SEP_US_PAT + r"256)?|"
    r"oauth" + _SEP_US_PAT + r"(?:token|signature|code|consumer" + _SEP_US_PAT + r"key)|"
    r"auth(?:orization)?" + _SEP_US_PAT + r"code|authcode|"
    r"otp" + _SEP_US_PAT + r"code|mfa" + _SEP_US_PAT + r"code|"
    r"verification" + _SEP_US_PAT + r"code|one" + _SEP_US_PAT + r"time" + _SEP_US_PAT + r"(?:password|code)|"
    r"hmac" + _SEP_US_PAT + r"(?:signature|sig|secret|token|key)|"
    r"bearer" + _SEP_US_PAT + r"token|"
    r"csrf" + _SEP_US_PAT + r"token|csrftoken|xsrf" + _SEP_US_PAT + r"token|"
    r"session" + _SEP_US_PAT + r"id|jsessionid|phpsessid|sessionid|"
    r"password|passwd|pwd|secret|token|authorization|bearer|jwt|set" + _SEP_US_PAT + r"cookie|cookie|"
    r"credentials?|key|code|auth|pass|sig|signature|sid|session|csrf|xsrf|totp|hotp|otp|hmac"
)
_BARE_KEYS = (
    r"api" + _SEP_US_PAT + r"key|apikey|x" + _SEP_US_PAT + r"api" + _SEP_US_PAT + r"key|"
    r"private" + _SEP_US_PAT + r"token|api" + _SEP_US_PAT + r"token|"
    r"access" + _SEP_US_PAT + r"token|accesstoken|"
    r"auth" + _SEP_US_PAT + r"token|authtoken|"
    r"refresh" + _SEP_US_PAT + r"token|id" + _SEP_US_PAT + r"token|"
    r"session" + _SEP_US_PAT + r"token|client" + _SEP_US_PAT + r"secret|"
    r"secret" + _SEP_US_PAT + r"key|private" + _SEP_US_PAT + r"key|"
    r"x" + _SEP_US_PAT + r"amz" + _SEP_US_PAT + r"(?:signature|sig|security" + _SEP_US_PAT + r"token|credential)|"
    r"x" + _SEP_US_PAT + r"goog" + _SEP_US_PAT + r"(?:signature|sig|credential|api" + _SEP_US_PAT + r"key)|"
    r"oauth" + _SEP_US_PAT + r"(?:token|signature|code|consumer" + _SEP_US_PAT + r"key)|"
    r"auth(?:orization)?" + _SEP_US_PAT + r"code|authcode|"
    r"otp" + _SEP_US_PAT + r"code|mfa" + _SEP_US_PAT + r"code|"
    r"hmac" + _SEP_US_PAT + r"(?:signature|sig|secret|token|key)|"
    r"jsessionid|phpsessid|password|passwd|pwd|secret|token|authorization|bearer|jwt|totp|hotp|otp|hmac"
)
_URI_SEP_RE = re.compile(r"[ \t\"'`<>;,)}\\?#]|%(?:25)?(?:3f|23|3b)", re.IGNORECASE)
_KV_STOP_RE = re.compile(r"[ \t&?#;\"'`<>,)}]|%(?:25)?(?:3f|26|23|3b)", re.IGNORECASE)
_BEARER_STOP_NOBR_RE = re.compile(r"[ \t,;)}\\]")
_CLI_STOP_RE = re.compile(r"[ \t,;\"'`<>)}]")
_KEY_HINTS = (
    "api", "token", "secret", "pass", "pwd", "auth", "bearer", "jwt",
    "sess", "sid", "cookie", "cred", "key", "code", "sig", "csrf",
    "xsrf", "otp", "hmac",
)
_RAW_HDR_HINTS = (
    "auth", "cookie", "key", "token", "secret", "signature", "credential",
)
_DELIM_KV_RE = re.compile(
    r"(?P<p>" + _DELIM_PAT + r"(?:" + _BOUND_KEYS + r")" + _EQ_PAT + r")",
    re.IGNORECASE,
)
_BARE_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?P<p>(?:" + _BARE_KEYS + r")" + _EQ_PAT + r")",
    re.IGNORECASE,
)
_CLI_FLAG_NAMES = (
    r"(?:api[-_]key|apikey|api[-_]token|private[-_]token|"
    r"access[-_]token|auth[-_]token|refresh[-_]token|"
    r"id[-_]token|session[-_]token|client[-_]secret|secret[-_]key|private[-_]key|"
    r"proxy[-_]user|user|proxy[-_]authorization|authorization|"
    r"password|passwd|pwd|secret|token|bearer|cookie)"
)
_CLI_FLAG_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s\"'(,]))(?P<f>--" + _CLI_FLAG_NAMES + r")(?P<sep>=|\s+)",
    re.IGNORECASE,
)
_CLI_SHORT_CREDS_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s\"'(,=]))(?P<f>-[uU])(?P<sep>=|[ \t]+)?",
)
_YAML_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<k>[A-Za-z0-9][A-Za-z0-9_-]{0,63}):[ \t]*",
)
_YAML_SENSITIVE_KEY_RE = re.compile(
    r"(?:^|[_-])(?:api[_-]?key|apikey|api[_-]?token|private[_-]?token|"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|auth[_-]?token|"
    r"bot[_-]?token|oauth[_-]?token|csrf[_-]?token|xsrf[_-]?token|service[_-]?token|"
    r"bearer[_-]?token|client[_-]?secret|hmac[_-]?secret|secret[_-]?key|private[_-]?key|"
    r"access[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|"
    r"password|passwd|pwd|secret|token)$",
    re.IGNORECASE,
)
_YAML_BLOCK_SCALARS = frozenset({"|", "|-", "|+", ">", ">-", ">+"})
_SMUG_HARD_STOP_RE = re.compile(
    r"[\"'`<>;,(){}\\?#=]|://|%(?:25)?(?:3a%2f%2f|3f|23|3b)",
    re.IGNORECASE,
)
_SMUG_AT_TOK_STOP_RE = re.compile(
    r"[ \t\"'`<>;,(){}\\?#=]|://|%(?:25)?(?:3a%2f%2f|3f|23|3b)",
    re.IGNORECASE,
)
_SMUG_SKIP_RE = re.compile(
    r"(?:[ \t]|%20|%09|:|/|%(?:25)?(?:2f|3a)|\[\[redacted\]\]|\[redacted\])+",
    re.IGNORECASE,
)
_SMUG_WS_RE = re.compile(r"(?:[ \t]|%20|%09)+", re.IGNORECASE)
_SMUG_RED_ONLY_RE = re.compile(r"\[\[redacted\]\]|\[redacted\]", re.IGNORECASE)
_SMUG_OPENER_RAW_RE = re.compile(
    r"//[ \t]*(?P<red>(?:[a-z0-9._-]{1,64}:)?\[{1,2}redacted\]{1,2})(?!@(?!/|@|\[))"
)
_SMUG_OPENER_AND_RED_RE = re.compile(
    r"(?P<op>://|%(?:25)?3a%2f%2f|//|%(?:25)?2f%2f)"
    r"(?P<ws>(?:[ \t]|%20|%09)*)"
    r"(?P<red>(?:[a-z0-9._-]{1,64}:)?(?:\[\[redacted\]\]|\[redacted\]))"
    r"(?!@(?!/|%2f|%252f|@|%40|%2540|\[{1,2}redacted\]{1,2}))"
    r"(?!%40(?!/|%2f|%252f|@|%40|%2540|\[{1,2}redacted\]{1,2}))"
    r"(?!%2540(?!/|%2f|%252f|@|%40|%2540|\[{1,2}redacted\]{1,2}))"
)
_SMUG_REV_TOK_STOP_CHARS = frozenset(" \t/\"'`<>;,(){}\\?#=")
_SMUG_REV_OPENERS = ("://", "//", "%3a%2f%2f", "%253a%252f%252f", "%2f%2f", "%252f%252f")
_SMUG_REV_PCT1_DELIMS = ("%2f", "%20", "%09", "%3f", "%23", "%3b")
_SMUG_REV_PCT2_DELIMS = ("%252f", "%253f", "%2523", "%253b")

_TOKEN_PREFIX_PATTERNS = (
    _join("x", "ai", "-") + r"[A-Za-z0-9_-]{8,}",
    _join("gl", "pat", "-") + r"[A-Za-z0-9._-]{8,}",
    _join("ya", "29", ".") + r"[A-Za-z0-9._-]{8,}",
    _join("hf", "_") + r"[A-Za-z0-9]{8,}",
    _join("npm", "_") + r"[A-Za-z0-9]{8,}",
    _join("sk", "_", "live", "_") + r"[A-Za-z0-9]{8,}",
    _join("sk", "_", "test", "_") + r"[A-Za-z0-9]{8,}",
    _join("rk", "_", "live", "_") + r"[A-Za-z0-9]{8,}",
    _join("rk", "_", "test", "_") + r"[A-Za-z0-9]{8,}",
    _join("wh", "sec", "_") + r"[A-Za-z0-9]{8,}",
    _join("sk", "-", "ant", "-") + r"[A-Za-z0-9_-]{8,}",
    _join("sk", "-", "proj", "-") + r"[A-Za-z0-9_-]{8,}",
    _join("sk", "-") + r"[A-Za-z0-9_-]{16,}",
    _join("gh", "p", "_") + r"[A-Za-z0-9]{8,}",
    _join("gh", "o", "_") + r"[A-Za-z0-9]{8,}",
    _join("gh", "u", "_") + r"[A-Za-z0-9]{8,}",
    _join("gh", "s", "_") + r"[A-Za-z0-9]{8,}",
    _join("gh", "r", "_") + r"[A-Za-z0-9]{8,}",
    _join("git", "hub", "_", "pat", "_") + r"[A-Za-z0-9_]{8,}",
    _join("AI", "za") + r"[A-Za-z0-9_-]{12,}",
    _join("AK", "IA") + r"[0-9A-Z]{16}",
    _join("AS", "IA") + r"[0-9A-Z]{16}",
    _join("xo", "xb", "-") + r"[A-Za-z0-9-]{8,}",
    _join("xo", "xp", "-") + r"[A-Za-z0-9-]{8,}",
    _join("xo", "xa", "-") + r"[A-Za-z0-9-]{8,}",
    _join("xo", "xr", "-") + r"[A-Za-z0-9-]{8,}",
    _join("xo", "xs", "-") + r"[A-Za-z0-9-]{8,}",
    _join("xa", "pp", "-") + r"[A-Za-z0-9-]{8,}",
    _join("do", "p", "_", "v1", "_") + r"[A-Za-z0-9]{8,}",
    _join("py", "pi", "-") + r"[A-Za-z0-9_-]{8,}",
    _join("age", "-", "secret", "-", "key", "-") + r"[A-Za-z0-9]{8,}",
    _join("ey", "J") + r"[A-Za-z0-9_-]{8,}\." + _join("ey", "J") + r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    r"[MNO][A-Za-z0-9_-]{18,27}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,38}",
)
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:" + "|".join(_TOKEN_PREFIX_PATTERNS) + r")(?![A-Za-z0-9_-])"
)
_SLACK_HOOK_PREFIX = _join("hooks", ".", "slack", ".", "com", "/", "services", "/")
_SLACK_HOOK_RE = re.compile(
    re.escape(_SLACK_HOOK_PREFIX) + r"[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+",
    re.IGNORECASE,
)

# Source-backed native mode IDs. Unknown/dynamic providers require exact
# catalog/control evidence; no mode ID is inferred from a display label.
YOLO_MODE_BY_PROVIDER: dict[str, str] = {
    "claude": "bypassPermissions",
    "claude-mit": "bypassPermissions",  # profile provider extending claude (config/claude-accounts.toml)
    "codex": "full-access",
    "antigravity": "full-access",
    "copilot": "allow-all",
    # hermes (2026-12-13): `paseo provider ls --json` shows modes "Default, Accept Edits, Don't Ask, Full access"
    # (display labels only, defaultMode ask); a live Hermes agent inspects as Mode full-access with AvailableModes
    # [ask, workspace_session, session, full-access] and runs tools without prompts; leads launched with
    # `--mode full-access` (ec761ed7, c76f55ee, 296f7429). Readback (verify_unattended_snapshot) stays mandatory.
    "hermes": "full-access",
    # Other providers require the catalog/control API below.
}

# Modes that prompt (or classify into prompts). Force YOLO when these are set
# or when modeId is missing.
PROMPTING_MODE_IDS = frozenset({
    "default",       # Always Ask
    "auto",
    "acceptEdits",
    "auto-review",   # Codex: still routes some approvals
})

# Explicit operator restrictive modes: never override.
RESTRICTIVE_MODE_IDS = frozenset({
    "plan",
    "read-only",
    "dontAsk",
})

# Retired clients: never an ordinary dispatch or self-handoff route.
RETIRED_PROVIDERS = frozenset({
    "omp",
    "opencode",
    "crush",
    "agy",
})

# Legacy ID vocabulary only; membership here never proves a provider mode.
UNATTENDED_MODE_IDS = frozenset({
    "bypassPermissions",
    "bypass",
    "full-access",
    "full",
    "build",
    "danger-full-access",
    "yolo",
})


def _has_forbidden_chars(text: str) -> bool:
    if text.isascii():
        return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)
    for ch in text:
        code = ord(ch)
        if code < 0x20 or (0x7F <= code <= 0x9F):
            return True
        if unicodedata.category(ch) in _BAD_CATS:
            return True
    return False


def _is_clean_str(value: object, max_len: int) -> bool:
    return type(value) is str and len(value) <= max_len and not _has_forbidden_chars(value)


def _validate_home(value: object) -> str:
    if not _is_clean_str(value, _MAX_PATH_LEN) or not value:
        raise ValueError("HOME must be a non-empty control-free exact string")
    if not os.path.isabs(value):
        raise ValueError("HOME must be an absolute path")
    if ".." in value.split("/"):
        raise ValueError("HOME must not contain parent directory segments")
    return value


def _is_absent_or_clean_error_free(obj: dict) -> bool:
    err = obj.get("error")
    return err is None or err is False or (type(err) is str and err == "")


def _cached_find(hay: str, needle: str, pos: int, cache: dict[str, int]) -> int:
    prev = cache.get(needle)
    if prev == -1:
        return -1
    if prev is not None and prev >= pos:
        return prev
    idx = hay.find(needle, pos)
    cache[needle] = idx
    return idx


def _strip_escape_and_controls(text: str) -> str:
    if text.isascii() and _NON_PRINTABLE_ASCII_FAST_RE.search(text) is None:
        return text
    n = len(text)
    out: list[str] = []
    i = 0
    chunk_start = 0
    esc_cache: dict[str, int] = {}
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            i += 1
            continue
        if i > chunk_start:
            out.append(text[chunk_start:i])
        if code == 0x1B:
            if i + 1 < n:
                nxt = text[i + 1]
                if nxt == "[":
                    j = i + 2
                    while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                        j += 1
                    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                        j += 1
                    i = j
                elif nxt == "]":
                    bel = _cached_find(text, "\x07", i + 2, esc_cache)
                    st = _cached_find(text, "\x1b\\", i + 2, esc_cache)
                    if bel == -1 and st == -1:
                        i = n
                    elif st == -1 or (bel != -1 and bel < st):
                        i = bel + 1
                    else:
                        i = st + 2
                elif nxt in ("P", "X", "^", "_"):
                    st = _cached_find(text, "\x1b\\", i + 2, esc_cache)
                    i = n if st == -1 else st + 2
                elif 0x20 <= ord(nxt) <= 0x2F:
                    j = i + 2
                    while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                        j += 1
                    if j < n and 0x30 <= ord(text[j]) <= 0x7E:
                        j += 1
                    i = j
                else:
                    i += 2
            else:
                i += 1
        elif code == 0x9B:
            j = i + 1
            while j < n and 0x30 <= ord(text[j]) <= 0x3F:
                j += 1
            while j < n and 0x20 <= ord(text[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= ord(text[j]) <= 0x7E:
                j += 1
            i = j
        elif code == 0x9D:
            bel = _cached_find(text, "\x07", i + 1, esc_cache)
            st8 = _cached_find(text, "\x9c", i + 1, esc_cache)
            st7 = _cached_find(text, "\x1b\\", i + 1, esc_cache)
            candidates = [c for c in (bel, st8, st7) if c != -1]
            if not candidates:
                i = n
            else:
                end_pos = min(candidates)
                i = end_pos + (2 if end_pos == st7 else 1)
        elif code in (0x90, 0x98, 0x9E, 0x9F):
            st8 = _cached_find(text, "\x9c", i + 1, esc_cache)
            st7 = _cached_find(text, "\x1b\\", i + 1, esc_cache)
            candidates = [c for c in (st8, st7) if c != -1]
            if not candidates:
                i = n
            else:
                end_pos = min(candidates)
                i = end_pos + (2 if end_pos == st7 else 1)
        elif code in (0x09, 0x0A, 0x0D, 0x85, 0x2028, 0x2029):
            out.append(" ")
            i += 1
        elif code < 0x20 or (0x7F <= code <= 0x9F):
            i += 1
        else:
            if unicodedata.category(ch) not in _BAD_CATS:
                out.append(ch)
            i += 1
        chunk_start = i
    if chunk_start < n:
        out.append(text[chunk_start:n])
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    low = text.lower()
    if _PEM_BEGIN_NEEDLE not in low:
        return text
    out: list[str] = []
    pos = 0
    cache: dict[str, int] = {}
    n = len(text)
    while pos < n:
        b = _cached_find(low, _PEM_BEGIN_NEEDLE, pos, cache)
        if b == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:b])
        out.append("[REDACTED]")
        e = _cached_find(low, _PEM_END_NEEDLE, b + len(_PEM_BEGIN_NEEDLE), cache)
        if e == -1:
            break
        tail = _cached_find(low, _PEM_DASHES, e + len(_PEM_END_NEEDLE), cache)
        if tail == -1:
            break
        pos = tail + len(_PEM_DASHES)
    return "".join(out)


def _scan_quoted_end(text: str, start: int, quote: str, *, escaped: bool) -> int:
    n = len(text)
    i = start
    if escaped:
        while i < n:
            ch = text[i]
            if ch == "\\":
                if i + 1 < n and text[i + 1] == '"':
                    return i
                i += 2
                continue
            i += 1
        return n
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return n


def _scan_value_end_with_brackets(
    text: str,
    start: int,
    stop_re: re.Pattern[str],
    open_end_ref: list[int],
) -> int:
    """Scan a token value linearly, advancing `open_end_ref[0]` incrementally over `[[...]]`."""
    n = len(text)
    i = start
    if open_end_ref[0] < start:
        open_end_ref[0] = start
    if i + 1 < n and text[i] == "[" and text[i + 1] == "[":
        depth = 0
        j = max(i, open_end_ref[0])
        while j < n:
            if j + 1 < n and text[j] == "[" and text[j + 1] == "[":
                depth += 1
                j += 2
                continue
            if j + 1 < n and text[j] == "]" and text[j + 1] == "]":
                depth -= 1
                j += 2
                if depth <= 0:
                    open_end_ref[0] = j
                    i = j
                    break
                continue
            j += 1
        else:
            open_end_ref[0] = n
            return n
    sm = stop_re.search(text, i)
    return n if sm is None else sm.start()


def _scan_bs_quoted_end(text: str, start: int, bs_count: int) -> int:
    """Find closing `\\\\...\"` matching `bs_count` backslashes before a double quote."""
    needle = ("\\" * bs_count) + '"'
    n = len(text)
    i = start
    while i < n:
        idx = text.find(needle, i)
        if idx == -1:
            return n
        # Ensure we didn't match a suffix of an even-more-escaped sequence.
        k = idx
        while k > start and text[k - 1] == "\\":
            k -= 1
        if (idx - k) == 0:
            return idx
        i = idx + len(needle)
    return n


def _redact_headers_and_schemes(text: str) -> str:
    n = len(text)
    if not n:
        return text
    # JSON-escaped headers/keys: \"Authorization\": \"...\"
    if '\\"' in text and ":" in text:
        out: list[str] = []
        pos = 0
        for m in _JSON_ESC_HDR_RE.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos:m.end()])
            val_end = _scan_quoted_end(text, m.end(), '"', escaped=True)
            out.append("[REDACTED]")
            if val_end < n:
                out.append('\\"')
                pos = val_end + 2
            else:
                pos = n
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
    # Quoted headers/keys: "Authorization": "..." or 'Cookie': '...'
    if ('"' in text or "'" in text) and ":" in text:
        out = []
        pos = 0
        for m in _JSON_HDR_RE.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos:m.end()])
            vq = m.group("vq")
            val_end = _scan_quoted_end(text, m.end(), vq, escaped=False)
            out.append("[REDACTED]")
            if val_end < n:
                out.append(vq)
                pos = val_end + 1
            else:
                pos = n
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
    # Unquoted HTTP headers (newline already folded to space in Pass 0).
    if ":" in text:
        low_hdr = text.lower()
        m = _RAW_HDR_RE.search(text) if any(h in low_hdr for h in _RAW_HDR_HINTS) else None
        if m is not None:
            val_start = m.end()
            if val_start < n:
                ch = text[val_start]
                if ch in ('"', "'"):
                    val_end = _scan_quoted_end(text, val_start + 1, ch, escaped=False)
                    tail = text[val_end:]
                    text = text[:val_start + 1] + "[REDACTED]" + tail
                elif text.startswith('\\"', val_start):
                    val_end = _scan_quoted_end(text, val_start + 2, '"', escaped=True)
                    tail = text[val_end:]
                    text = text[:val_start + 2] + "[REDACTED]" + tail
                elif m.start() >= 2 and text[m.start() - 2:m.start()] == '\\"':
                    val_end = _scan_quoted_end(text, val_start, '"', escaped=True)
                    tail = text[val_end:]
                    text = text[:val_start] + "[REDACTED]" + tail
                elif m.start() >= 1 and text[m.start() - 1] in ('"', "'"):
                    q = text[m.start() - 1]
                    val_end = _scan_quoted_end(text, val_start, q, escaped=False)
                    tail = text[val_end:]
                    text = text[:val_start] + "[REDACTED]" + tail
                else:
                    text = text[:val_start] + "[REDACTED]"
                n = len(text)
    # Standalone auth schemes: Bearer / Basic / Digest / Hawk / OAuth / SigV4.
    low = text.lower()
    if "bearer" in low:
        out = []
        pos = 0
        open_end_ref = [0]
        stop_re = _BEARER_STOP_NOBR_RE
        for m in _BEARER_RE.finditer(text):
            if m.start() < pos:
                continue
            out.append(text[pos:m.end()])
            vs = m.end()
            if vs < n and text[vs] in ('"', "'"):
                q = text[vs]
                ve = _scan_quoted_end(text, vs + 1, q, escaped=False)
                out.append(q + "[REDACTED]" + (q if ve < n else ""))
                pos = ve + 1 if ve < n else n
            elif vs < n and text[vs] == "\\":
                bs = 0
                while vs + bs < n and text[vs + bs] == "\\":
                    bs += 1
                if vs + bs < n and text[vs + bs] == '"':
                    delim = ("\\" * bs) + '"'
                    ve = _scan_bs_quoted_end(text, vs + bs + 1, bs)
                    out.append(delim + "[REDACTED]" + (delim if ve < n else ""))
                    pos = ve + len(delim) if ve < n else n
                else:
                    ve = _scan_value_end_with_brackets(text, vs, stop_re, open_end_ref)
                    out.append("[REDACTED]")
                    pos = ve
            else:
                ve = _scan_value_end_with_brackets(text, vs, stop_re, open_end_ref)
                out.append("[REDACTED]")
                pos = ve
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
            low = text.lower()
    if "basic" in low:
        out = []
        pos = 0
        for m in _BASIC_RE.finditer(text):
            if m.start() < pos:
                continue
            vs = m.end()
            if vs < n and text[vs] in ('"', "'"):
                q = text[vs]
                ve = _scan_quoted_end(text, vs + 1, q, escaped=False)
                out.append(text[pos:vs] + q + "[REDACTED]" + (q if ve < n else ""))
                pos = ve + 1 if ve < n else n
                continue
            ve = vs
            while ve < n and text[ve] not in " \t,;\"')}\\>":
                ve += 1
            tok = text[vs:ve]
            if _BASIC_TOK_RE.match(tok):
                out.append(text[pos:vs] + "[REDACTED]")
                pos = ve
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
            low = text.lower()
    for needle, pat in (
        ("digest", _DIGEST_RE),
        ("hawk", _HAWK_RE),
        ("oauth", _OAUTH_RE),
        (_SIGV4_SCHEME, _SIGV4_RE),
    ):
        if needle not in low:
            continue
        out = []
        pos = 0
        for m in pat.finditer(text):
            if m.start() < pos:
                continue
            j = m.end()
            matched_any = False
            while j < n:
                pm = _AUTH_PARAM_PAIR_RE.match(text, j)
                if pm is None:
                    break
                matched_any = True
                j = pm.end()
                k = j
                while k < n and text[k] in " \t,":
                    k += 1
                if k == j:
                    break
                j = k
            if matched_any:
                out.append(text[pos:m.end()] + "[REDACTED]")
                pos = j
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
            low = text.lower()
    return text


def _next_uri_opener(low: str, pos: int, needles: tuple[str, ...], cache: dict[str, int]) -> tuple[int, str]:
    best = -1
    best_needle = ""
    for needle in needles:
        idx = _cached_find(low, needle, pos, cache)
        if idx != -1 and (best == -1 or idx < best or (idx == best and len(needle) > len(best_needle))):
            best = idx
            best_needle = needle
    return best, best_needle


def _next_scheme_boundary(low: str, pos: int, needles: tuple[str, ...], cache: dict[str, int]) -> int:
    best = len(low)
    for needle in needles:
        idx = _cached_find(low, needle, pos, cache)
        if idx != -1 and idx < best:
            best = idx
    return best


def _find_uri_sep(low: str, start: int, limit: int, sep_cache: list[int]) -> int:
    if sep_cache[0] >= start:
        return min(sep_cache[0], limit)
    sm = _URI_SEP_RE.search(low, start)
    pos = len(low) if sm is None else sm.start()
    sep_cache[0] = pos
    return min(pos, limit)


def _has_any_in_range(low: str, start: int, end: int, needles: tuple[str, ...]) -> int:
    best = -1
    for nd in needles:
        idx = low.rfind(nd, start, end)
        if idx > best:
            best = idx
    return best


def _scheme_is_ssh(low: str, opener_idx: int) -> bool:
    if opener_idx < 3 or low[opener_idx - 3:opener_idx] != "ssh":
        return False
    if opener_idx == 3:
        return True
    prev = low[opener_idx - 4]
    return not (prev.isalnum() or prev in "._+-")


def _redact_uri_credentials(text: str) -> str:
    low = text.lower()
    at_needles = tuple(nd for nd in ("@", "%40", "%2540") if nd in low)
    if not at_needles:
        return text
    open_needles = tuple(
        nd for nd in ("://", "%3a%2f%2f", "%253a%252f%252f", "//", "%2f%2f", "%252f%252f") if nd in low
    )
    if open_needles:
        scheme_bound_needles = tuple(nd for nd in ("://", "%3a%2f%2f", "%253a%252f%252f") if nd in low)
        proto_bound_needles = tuple(
            nd for nd in (
                "://", "%3a%2f%2f", "%253a%252f%252f",
                "=//", "=%2f%2f", "=%252f%252f",
                "%3d%2f%2f", "%253d%252f%252f",
            ) if nd in low
        )
        colon_needles = tuple(nd for nd in (":", "%3a", "%253a") if nd in low)
        slash_needles = tuple(nd for nd in ("/", "%2f", "%252f") if nd in low)
        n = len(text)
        out: list[str] = []
        pos = 0
        scan_pos = 0
        open_cache: dict[str, int] = {}
        bound_cache = open_cache
        at_cache: dict[str, int] = {}
        sep_cache = [-1]
        single_at = at_needles[0] if len(at_needles) == 1 else ""
        changed = False
        low_find = low.find
        is_raw_open = open_needles == ("://", "//")
        has_eq_slash = is_raw_open and "=//" in low
        next_scheme = 0
        next_eq_slash = 0
        next_at_pos = 0
        single_colon = colon_needles[0] if len(colon_needles) == 1 else ""
        single_slash = slash_needles[0] if len(slash_needles) == 1 else ""
        while scan_pos < n:
            if single_at and next_at_pos != -1 and next_at_pos < scan_pos:
                next_at_pos = low_find(single_at, scan_pos)
                if next_at_pos == -1:
                    break
            if is_raw_open:
                slash_idx = low_find("//", scan_pos)
                if slash_idx == -1:
                    break
                if slash_idx > 0 and low[slash_idx - 1] == ":":
                    idx = slash_idx - 1
                    is_proto_rel = False
                else:
                    idx = slash_idx
                    is_proto_rel = True
                    if idx > 0 and low[idx - 1] not in _URI_OPEN_PREV_CHARS:
                        scan_pos = slash_idx + 1
                        continue
                open_end = slash_idx + 2
                if next_scheme != -1 and next_scheme < open_end:
                    next_scheme = low_find("://", open_end)
                limit = n if next_scheme == -1 else next_scheme
                if is_proto_rel and has_eq_slash:
                    if next_eq_slash != -1 and next_eq_slash < open_end:
                        next_eq_slash = low_find("=//", open_end)
                    if next_eq_slash != -1 and next_eq_slash < limit:
                        limit = next_eq_slash
            else:
                idx, needle = _next_uri_opener(low, scan_pos, open_needles, open_cache)
                if idx == -1:
                    break
                is_proto_rel = needle in ("//", "%2f%2f", "%252f%252f")
                if needle == "//":
                    if idx > 0 and low[idx - 1] not in _URI_OPEN_PREV_CHARS:
                        scan_pos = idx + 1
                        continue
                elif is_proto_rel:
                    ok_prev = idx == 0 or low[idx - 1] in _URI_OPEN_PREV_CHARS
                    if not ok_prev and (
                        (idx >= 3 and low[idx - 3:idx] == "%3d")
                        or (idx >= 5 and low[idx - 5:idx] == "%253d")
                    ):
                        ok_prev = True
                    if not ok_prev:
                        scan_pos = idx + 1
                        continue
                open_end = idx + len(needle)
                b_needles = proto_bound_needles if is_proto_rel else scheme_bound_needles
                limit = _next_scheme_boundary(low, open_end, b_needles, bound_cache)
            if sep_cache[0] >= open_end:
                end = sep_cache[0] if sep_cache[0] < limit else limit
            else:
                end = _find_uri_sep(low, open_end, limit, sep_cache)
            if single_at:
                if next_at_pos < open_end:
                    next_at_pos = low_find(single_at, open_end)
                    if next_at_pos == -1:
                        break
                next_at = next_at_pos if next_at_pos < end else -1
            else:
                next_at = -1
                for nd in at_needles:
                    aidx = _cached_find(low, nd, open_end, at_cache)
                    if aidx != -1 and aidx < end and (next_at == -1 or aidx < next_at):
                        next_at = aidx
            if next_at != -1:
                if single_at:
                    last_at = (
                        next_at
                        if next_at + len(single_at) >= end
                        else low.rfind(single_at, next_at, end)
                    )
                else:
                    last_at = _has_any_in_range(low, open_end, end, at_needles)
                userinfo = text[open_end:last_at]
                user_low = low[open_end:last_at]
                has_colon = (
                    single_colon in user_low
                    if single_colon
                    else any(cnd in user_low for cnd in colon_needles)
                )
                has_slash = (
                    single_slash in user_low
                    if single_slash
                    else any(snd in user_low for snd in slash_needles)
                )
                should_redact = has_colon or not has_slash
                if should_redact and not has_colon and not is_proto_rel and user_low == "git" and _scheme_is_ssh(low, idx):
                    should_redact = False
                if should_redact and userinfo != "[REDACTED]":
                    out.append(text[pos:open_end])
                    out.append("[REDACTED]")
                    pos = last_at
                    changed = True
            scan_pos = max(end, open_end)
        if changed:
            out.append(text[pos:])
            text = "".join(out)
            low = text.lower()
    # Bare user:pass@host and user:pass@/ (raw and pct1/pct2 encoded), preserving git@host:repo and emails.
    new_text = _redact_bare_userinfo(text, low)
    return _redact_smuggled_uri_redacted(new_text, low if new_text is text else None)


def _next_smug_hard_stop(low: str, start: int, ref: list[int]) -> int:
    if ref[0] >= start:
        return ref[0]
    hm = _SMUG_HARD_STOP_RE.search(low, start)
    pos = len(low) if hm is None else hm.start()
    ref[0] = pos
    return pos


def _next_smug_tok_stop(low: str, start: int, limit: int, ref: list[int]) -> int:
    if ref[0] >= start:
        return min(ref[0], limit)
    tm = _SMUG_AT_TOK_STOP_RE.search(low, start)
    pos = len(low) if tm is None else tm.start()
    ref[0] = pos
    return min(pos, limit)


def _find_next_at_cached(
    low: str,
    start: int,
    end: int,
    at_needles: tuple[str, ...],
    at_cache: dict[str, int],
) -> tuple[int, str]:
    best = -1
    best_nd = ""
    for nd in at_needles:
        idx = _cached_find(low, nd, start, at_cache)
        if idx != -1 and idx < end and (best == -1 or idx < best or (idx == best and len(nd) > len(best_nd))):
            best = idx
            best_nd = nd
    return best, best_nd


def _scan_smug_at_end(
    low: str,
    start: int,
    limit: int,
    at_needles: tuple[str, ...],
    at_cache: dict[str, int],
    tok_stop_ref: list[int],
) -> tuple[int, int]:
    """Scan forward from a `[REDACTED]` URI segment to its closing `@` / `%40` / `%2540` in O(N)."""
    j = start
    last_at = -1
    first_pass = True
    while j < limit:
        sm = _SMUG_SKIP_RE.match(low, j, limit)
        if sm is not None:
            j = sm.end()
        if j >= limit:
            break
        at_idx, at_nd = _find_next_at_cached(low, j, limit, at_needles, at_cache)
        if at_idx == j:
            last_at = at_idx
            j = at_idx + len(at_nd)
            if j < limit and (
                low.startswith(("/", "%2f", "%252f", "@", "%40", "%2540"), j)
                or _SMUG_RED_ONLY_RE.match(low, j, limit) is not None
            ):
                first_pass = False
                continue
            return last_at, j
        tok_end = _next_smug_tok_stop(low, j, limit, tok_stop_ref)
        if tok_end == j:
            return last_at, j
        if at_idx != -1 and at_idx < tok_end:
            last_at = at_idx
            j = at_idx + len(at_nd)
            while j < tok_end:
                nxt_at, nxt_nd = _find_next_at_cached(low, j, tok_end, at_needles, at_cache)
                if nxt_at == -1:
                    break
                last_at = nxt_at
                j = nxt_at + len(nxt_nd)
            if j < limit and (
                low.startswith(("/", "%2f", "%252f", "@", "%40", "%2540"), j)
                or _SMUG_RED_ONLY_RE.match(low, j, limit) is not None
            ):
                first_pass = False
                continue
            return last_at, j
        if first_pass:
            ws_m = _SMUG_WS_RE.match(low, tok_end, limit)
            if ws_m is not None and ws_m.end() < limit:
                next_at, next_nd = _find_next_at_cached(low, ws_m.end(), limit, at_needles, at_cache)
                if next_at == ws_m.end():
                    last_at = next_at
                    j = next_at + len(next_nd)
                    return last_at, j
            return -1, tok_end
        return last_at, j
    return last_at, j


def _skip_smug_ws_back(low: str, j: int, floor: int) -> int:
    while j > floor:
        ch = low[j - 1]
        if ch in (" ", "\t"):
            j -= 1
        elif j - 3 >= floor and low[j - 3:j] in ("%20", "%09"):
            j -= 3
        else:
            break
    return j


def _find_smug_rev_tok_start(low: str, ws_start: int, floor: int) -> int:
    j = ws_start
    stop_chars = _SMUG_REV_TOK_STOP_CHARS
    while j > floor and low[j - 1] not in stop_chars:
        j -= 1
    raw_start = j
    if low.find("%", raw_start, ws_start) == -1:
        return raw_start
    pct_end = ws_start
    while True:
        p = low.rfind("%", raw_start, pct_end)
        if p == -1:
            return raw_start
        if p + 5 <= ws_start and low[p:p + 5] in _SMUG_REV_PCT2_DELIMS:
            return p + 5
        if p + 3 <= ws_start and low[p:p + 3] in _SMUG_REV_PCT1_DELIMS:
            return p + 3
        pct_end = p


def _redact_smuggled_rev_red_at(text: str, low: str, at_needles: tuple[str, ...]) -> tuple[str, bool]:
    """Redact `<opener><ws><tok><ws>[REDACTED]@` (raw and pct1/pct2) in strict O(N)."""
    n = len(text)
    out: list[str] = []
    pos = 0
    scan_pos = 0
    min_scan = 0
    at_cache: dict[str, int] = {}
    hard_stop_ref = [-1]
    tok_stop_ref = [-1]
    changed = False
    low_find = low.find
    while scan_pos < n:
        ridx = low_find("[redacted]", scan_pos)
        if ridx == -1:
            break
        red_start = ridx
        red_end = ridx + 10
        if ridx > 0 and low[ridx - 1] == "[" and ridx + 10 < n and low[ridx + 10] == "]":
            red_start = ridx - 1
            red_end = ridx + 11
        if red_start <= min_scan or low[red_start - 1] not in (" ", "\t", "0", "9"):
            scan_pos = red_end
            continue
        if not low.startswith(at_needles, red_end):
            scan_pos = red_end
            continue
        ws_start = _skip_smug_ws_back(low, red_start, min_scan)
        if ws_start == red_start:
            scan_pos = red_end
            continue
        tok_start = _find_smug_rev_tok_start(low, ws_start, min_scan)
        if tok_start < ws_start:
            opener_end = _skip_smug_ws_back(low, tok_start, min_scan)
            if low.endswith(_SMUG_REV_OPENERS, min_scan, opener_end):
                limit = _next_smug_hard_stop(low, red_end, hard_stop_ref)
                at_pos, _ = _scan_smug_at_end(low, red_end, limit, at_needles, at_cache, tok_stop_ref)
                if at_pos != -1:
                    out.append(text[pos:tok_start])
                    out.append("[REDACTED]")
                    pos = at_pos
                    changed = True
                    scan_pos = max(red_end, at_pos)
                    min_scan = scan_pos
                    continue
        min_scan = red_end
        scan_pos = red_end
    if not changed:
        return text, False
    out.append(text[pos:])
    return "".join(out), True


def _redact_smuggled_uri_redacted(text: str, low: str | None = None) -> str:
    """Close `[REDACTED]` double-slash and spaced smuggling around URI authorities in O(N)."""
    if low is None:
        low = text.lower()
    if "redacted]" not in low:
        return text
    has_pct = "%" in low
    at_needles = tuple(nd for nd in ("@", "%40", "%2540") if nd in low) if has_pct else (("@",) if "@" in low else ())
    if not at_needles:
        return text
    has_opener = (
        any(nd in low for nd in ("://", "%3a%2f%2f", "%253a%252f%252f", "//", "%2f%2f", "%252f%252f"))
        if has_pct
        else "//" in low
    )
    if has_opener:
        has_rev_red_at = (
            "[redacted]" in low
            and any(
                nd in low for nd in (
                    "[redacted]@", "[redacted]%40", "[redacted]%2540",
                    "[[redacted]]@", "[[redacted]]%40", "[[redacted]]%2540",
                )
            )
        )
        if has_rev_red_at:
            text, rev_changed = _redact_smuggled_rev_red_at(text, low, at_needles)
            if rev_changed:
                low = text.lower()
        out: list[str] = []
        pos = 0
        at_cache: dict[str, int] = {}
        hard_stop_ref = [-1]
        tok_stop_ref = [-1]
        changed = False
        open_re = _SMUG_OPENER_AND_RED_RE if has_pct else _SMUG_OPENER_RAW_RE
        for m in open_re.finditer(low):
            if m.start() < pos:
                continue
            ws_end = m.start("red")
            red_end = m.end("red")
            limit = _next_smug_hard_stop(low, red_end, hard_stop_ref)
            at_pos, _ = _scan_smug_at_end(low, red_end, limit, at_needles, at_cache, tok_stop_ref)
            if at_pos != -1 and text[ws_end:at_pos] != "[REDACTED]":
                out.append(text[pos:ws_end])
                out.append("[REDACTED]")
                pos = at_pos
                changed = True
        if changed:
            out.append(text[pos:])
            text = "".join(out)
            low = text.lower()
    # Pattern B: `[REDACTED]//secret@host` or `[REDACTED]/secret@host` (also `[[REDACTED]]`).
    if any(nd in low for nd in ("redacted]/", "redacted]%2f", "redacted]%252f", "redacted]]/", "redacted]]%2f", "redacted]]%252f")):
        n = len(text)
        out = []
        pos = 0
        scan_pos = 0
        red_cache: dict[str, int] = {}
        at_cache = {}
        hard_stop_ref = [-1]
        tok_stop_ref = [-1]
        changed = False
        while scan_pos < n:
            ridx = _cached_find(low, "[redacted]", scan_pos, red_cache)
            if ridx == -1:
                break
            red_start = ridx
            red_end = ridx + 10
            if ridx > 0 and low[ridx - 1] == "[" and ridx + 10 < n and low[ridx + 10] == "]":
                red_start = ridx - 1
                red_end = ridx + 11
            if low.startswith(("/", "%2f", "%252f"), red_end):
                limit = _next_smug_hard_stop(low, red_end, hard_stop_ref)
                at_pos, resume = _scan_smug_at_end(low, red_end, limit, at_needles, at_cache, tok_stop_ref)
                if at_pos != -1:
                    out.append(text[pos:red_start])
                    out.append("[REDACTED]")
                    pos = at_pos
                    changed = True
                    scan_pos = max(resume, red_end)
                    continue
                scan_pos = max(resume, red_end)
                continue
            scan_pos = red_end
        if changed:
            out.append(text[pos:])
            text = "".join(out)
    return text


def _redact_bare_userinfo(text: str, low: str) -> str:
    at_needles = tuple(nd for nd in ("@", "%40", "%2540") if nd in low)
    if not at_needles:
        return text
    colon_needles = tuple(nd for nd in (":", "%3a", "%253a") if nd in low)
    if not colon_needles:
        return text
    scheme_needles = tuple(nd for nd in ("://", "%3a%2f%2f", "%253a%252f%252f") if nd in low)
    n = len(text)
    at_cache: dict[str, int] = {}
    scheme_cache: dict[str, int] = {}
    out: list[str] = []
    pos = 0
    scan_pos = 0
    changed = False
    while scan_pos < n:
        aidx = -1
        aneedle = ""
        for nd in at_needles:
            c = _cached_find(low, nd, scan_pos, at_cache)
            if c != -1 and (aidx == -1 or c < aidx):
                aidx = c
                aneedle = nd
        if aidx == -1:
            break
        # Jump directly to end of token via C-level regex instead of a Python char loop.
        em = _BARE_TOK_STOP_RE.search(text, aidx + len(aneedle))
        tok_end = n if em is None else em.start()
        # Find start of token using last stop char between scan_pos and aidx.
        tok_start = scan_pos
        if aidx > scan_pos:
            sm_pos = scan_pos
            while True:
                sm = _BARE_TOK_STOP_RE.search(text, sm_pos, aidx)
                if sm is None:
                    break
                tok_start = sm.end()
                sm_pos = sm.end()
        has_scheme = False
        for snd in scheme_needles:
            sidx = _cached_find(low, snd, tok_start, scheme_cache)
            if sidx != -1 and sidx < tok_end:
                has_scheme = True
                break
        if not has_scheme:
            left = low[tok_start:aidx]
            colon_idx = -1
            colon_len = 0
            for cnd in colon_needles:
                ci = left.find(cnd)
                if ci != -1 and (colon_idx == -1 or ci < colon_idx):
                    colon_idx = ci
                    colon_len = len(cnd)
            if colon_idx > 0:
                prefix = left[:colon_idx]
                right_after_at = text[aidx + len(aneedle):tok_end]
                if (
                    prefix not in _BARE_AUTH_SKIP_PREFIXES
                    and text[tok_start:aidx] != "[REDACTED]"
                    and right_after_at != ""
                    and colon_idx + colon_len <= len(left)
                    and not (prefix == "[redacted]" and left[colon_idx:] == ":")
                ):
                    if right_after_at.startswith(("/", "%2f", "%252f")) or any(
                        ch.isalnum() for ch in right_after_at
                    ):
                        out.append(text[pos:tok_start])
                        out.append("[REDACTED]")
                        pos = aidx
                        changed = True
        scan_pos = tok_end + 1
    if not changed:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact_kv_and_flags(text: str) -> str:
    n = len(text)
    if not n:
        return text
    low = text.lower()
    has_key_hint = any(h in low for h in _KEY_HINTS)
    if has_key_hint and ("=" in text or "%3d" in low or "%253d" in low):
        for pat in (_DELIM_KV_RE, _BARE_KV_RE):
            out: list[str] = []
            pos = 0
            open_end_ref = [0]
            for m in pat.finditer(text):
                if m.start() < pos:
                    continue
                vs = m.end()
                if vs >= n:
                    continue
                if text[vs] in ('"', "'"):
                    q = text[vs]
                    ve = _scan_quoted_end(text, vs + 1, q, escaped=False)
                    val = text[vs + 1:ve]
                    if val != "[REDACTED]":
                        out.append(text[pos:vs + 1] + "[REDACTED]" + (q if ve < n else ""))
                        pos = ve + 1 if ve < n else n
                    continue
                ve = _scan_value_end_with_brackets(text, vs, _KV_STOP_RE, open_end_ref)
                val = text[vs:ve]
                if val and val != "[REDACTED]":
                    out.append(text[pos:vs] + "[REDACTED]")
                    pos = ve
            if pos:
                out.append(text[pos:])
                text = "".join(out)
                n = len(text)
    if "--" in text:
        out = []
        pos = 0
        open_end_ref = [0]
        for m in _CLI_FLAG_RE.finditer(text):
            if m.start() < pos:
                continue
            vs = m.end()
            if vs >= n:
                continue
            sep = m.group("sep")
            if text[vs] in ('"', "'"):
                q = text[vs]
                ve = _scan_quoted_end(text, vs + 1, q, escaped=False)
                if text[vs + 1:ve] != "[REDACTED]":
                    out.append(text[pos:vs + 1] + "[REDACTED]" + (q if ve < n else ""))
                    pos = ve + 1 if ve < n else n
                continue
            ve = _scan_value_end_with_brackets(text, vs, _CLI_STOP_RE, open_end_ref)
            val = text[vs:ve]
            if not val or val == "[REDACTED]":
                continue
            if sep != "=" and val.startswith("--") and len(val) > 2 and val[2].isalpha():
                continue
            if (
                m.group("f").lower() == "--user"
                and val.isascii()
                and val.isdigit()
                and (val == "0" or (not val.startswith("0") and len(val) <= 4))
            ):
                continue
            out.append(text[pos:vs] + "[REDACTED]")
            pos = ve
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
    if "-u" in text or "-U" in text:
        out = []
        pos = 0
        open_end_ref = [0]
        for m in _CLI_SHORT_CREDS_RE.finditer(text):
            if m.start() < pos:
                continue
            vs = m.end()
            if vs >= n:
                continue
            sep = m.group("sep")
            if text[vs] in ('"', "'"):
                q = text[vs]
                ve = _scan_quoted_end(text, vs + 1, q, escaped=False)
                val = text[vs + 1:ve]
                val_low = val.lower()
                is_red_smug = (
                    (val_low.startswith("[redacted]") and val != "[REDACTED]")
                    or (val_low.startswith("[[redacted]]") and val != "[[REDACTED]]")
                )
                if (":" in val and not val_low.startswith(("http://", "https://"))) or is_red_smug:
                    out.append(text[pos:vs + 1] + "[REDACTED]" + (q if ve < n else ""))
                    pos = ve + 1 if ve < n else n
                continue
            ve = _scan_value_end_with_brackets(text, vs, _CLI_STOP_RE, open_end_ref)
            val = text[vs:ve]
            if not val or val == "[REDACTED]":
                continue
            if sep != "=" and val.startswith("--") and len(val) > 2 and val[2].isalpha():
                continue
            if sep is None and val.startswith("rl:"):
                continue
            val_low = val.lower()
            is_red_smug = (
                (val_low.startswith("[redacted]") and val != "[REDACTED]")
                or (val_low.startswith("[[redacted]]") and val != "[[REDACTED]]")
            )
            if (":" in val and not val_low.startswith(("http://", "https://"))) or is_red_smug:
                out.append(text[pos:vs] + "[REDACTED]")
                pos = ve
        if pos:
            out.append(text[pos:])
            text = "".join(out)
            n = len(text)
    if has_key_hint and ":" in text:
        out = []
        pos = 0
        open_end_ref = [0]
        for m in _YAML_KV_RE.finditer(text):
            if m.start() < pos:
                continue
            if not _YAML_SENSITIVE_KEY_RE.search(m.group("k")):
                continue
            vs = m.end()
            if vs >= n:
                continue
            if text.startswith("//", vs):
                continue
            if text[vs] in ('"', "'"):
                q = text[vs]
                ve = _scan_quoted_end(text, vs + 1, q, escaped=False)
                val = text[vs + 1:ve]
                if val and val != "[REDACTED]":
                    out.append(text[pos:vs + 1] + "[REDACTED]" + (q if ve < n else ""))
                    pos = ve + 1 if ve < n else n
                continue
            if text.startswith('\\"', vs):
                ve = _scan_quoted_end(text, vs + 2, '"', escaped=True)
                val = text[vs + 2:ve]
                if val and val != "[REDACTED]":
                    out.append(text[pos:vs + 2] + "[REDACTED]" + ('\\"' if ve < n else ""))
                    pos = ve + 2 if ve < n else n
                continue
            ve = _scan_value_end_with_brackets(text, vs, _CLI_STOP_RE, open_end_ref)
            val = text[vs:ve]
            if not val or val == "[REDACTED]":
                continue
            if len(val) <= 65 and val.endswith(":") and _YAML_SENSITIVE_KEY_RE.search(val[:-1]):
                continue
            if val in _YAML_BLOCK_SCALARS and ve < n:
                ws = ve
                while ws < n and text[ws] in " \t":
                    ws += 1
                if ws < n:
                    ve2 = _scan_value_end_with_brackets(text, ws, _CLI_STOP_RE, open_end_ref)
                    if ve2 > ws and text[ws:ve2] != "[REDACTED]":
                        out.append(text[pos:ws] + "[REDACTED]")
                        pos = ve2
                continue
            out.append(text[pos:vs] + "[REDACTED]")
            pos = ve
        if pos:
            out.append(text[pos:])
            text = "".join(out)
    return text


def _redact_known_tokens(text: str) -> str:
    low = text.lower()
    if _SLACK_HOOK_PREFIX in low:
        text = _SLACK_HOOK_RE.sub(_SLACK_HOOK_PREFIX + "[REDACTED]", text)
    return _KNOWN_TOKEN_RE.sub("[REDACTED]", text)


def _sanitize_diag(raw: object, limit: int | None = None) -> str:
    """Linear-time idempotent diagnostic sanitizer preserving benign text."""
    if type(raw) is not str:
        return ""
    text = raw if len(raw) <= _MAX_SANITIZE_INPUT_LEN else raw[:_MAX_SANITIZE_INPUT_LEN]
    text = _strip_escape_and_controls(text)
    text = _redact_pem_blocks(text)
    text = _redact_headers_and_schemes(text)
    text = _redact_uri_credentials(text)
    text = _redact_kv_and_flags(text)
    text = _redact_known_tokens(text)
    if limit is not None and type(limit) is int and limit >= 0 and len(text) > limit:
        return text[:limit] if limit <= 3 else text[:limit - 3] + "..."
    return text


def _read_regular_file_bounded(path: Path, *, root: Path | None = None, max_bytes: int = _MAX_REGISTRY_BYTES) -> bytes | None:
    """Read a regular file safely with O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and a hard byte cap."""
    dir_fds: list[int] = []
    file_fd: int | None = None
    try:
        if root is not None:
            rel_parts = path.relative_to(root).parts
            cur_fd = os.open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            dir_fds.append(cur_fd)
            for comp in rel_parts[:-1]:
                if comp in ("", ".", ".."):
                    raise ValueError("unsafe path component in registry path")
                try:
                    nxt_fd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
                except FileNotFoundError:
                    return None
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise ValueError("symlink or non-directory in registry path") from None
                    raise
                dir_fds.append(nxt_fd)
                cur_fd = nxt_fd
            leaf = rel_parts[-1]
            if leaf in ("", ".", ".."):
                raise ValueError("unsafe leaf name in registry path")
            try:
                file_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=cur_fd)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("symlink not allowed for registry file") from None
                raise
        else:
            try:
                file_fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("symlink not allowed for registry file") from None
                raise
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("registry path must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError("registry file exceeds size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_bytes + 1 - total
            chunk = os.read(file_fd, min(_READ_CHUNK_BYTES, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("registry file exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for dfd in reversed(dir_fds):
            os.close(dfd)


def _check_toml_string_escapes(text: str, start: int, end: int) -> None:
    i = start
    while i < end:
        ch = text[i]
        if ch == "\\":
            if i + 1 >= end:
                raise ValueError("incomplete escape sequence in TOML string")
            esc = text[i + 1]
            if esc == "u":
                if i + 6 > end:
                    raise ValueError("incomplete \\u escape in TOML string")
                hex_part = text[i + 2:i + 6]
                cp = int(hex_part, 16)
                if 0xD800 <= cp <= 0xDFFF:
                    raise ValueError("lone surrogate rejected in TOML string")
                i += 6
                continue
            if esc == "U":
                if i + 10 > end:
                    raise ValueError("incomplete \\U escape in TOML string")
                hex_part = text[i + 2:i + 10]
                cp = int(hex_part, 16)
                if cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
                    raise ValueError("invalid Unicode scalar rejected in TOML string")
                i += 10
                continue
            i += 2
            continue
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate rejected in TOML string")
        i += 1


def _parse_toml_key_path(text: str, i: int, end: int) -> tuple[tuple[str, ...], int]:
    parts: list[str] = []
    while i < end:
        while i < end and text[i] in " \t":
            i += 1
        if i >= end:
            break
        ch = text[i]
        if ch in ('"', "'"):
            q = ch
            j = i + 1
            buf: list[str] = []
            while j < end:
                c = text[j]
                if q == '"' and c == "\\":
                    if j + 1 >= end:
                        raise ValueError("unterminated quoted TOML key")
                    _check_toml_string_escapes(text, j, min(end, j + 10))
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                if c == q:
                    break
                buf.append(c)
                j += 1
            if j >= end or text[j] != q:
                raise ValueError("unterminated quoted TOML key")
            parts.append("".join(buf))
            i = j + 1
        else:
            j = i
            while j < end and text[j] not in " \t.=[]{}#,\r\n":
                j += 1
            bare = text[i:j]
            if not bare or not _TOML_BARE_KEY_RE.fullmatch(bare):
                raise ValueError("invalid bare TOML key")
            parts.append(bare)
            i = j
        while i < end and text[i] in " \t":
            i += 1
        if i < end and text[i] == ".":
            i += 1
            continue
        break
    if not parts:
        raise ValueError("empty TOML key")
    return tuple(parts), i


def _check_toml_and_parse(raw: bytes) -> dict:
    """Iterative O(N) TOML size/depth/node/dup_key/non-finite/surrogate gate + parse."""
    if len(raw) > _MAX_REGISTRY_BYTES:
        raise ValueError("TOML payload exceeds size limit")
    if b"\x00" in raw:
        raise ValueError("NUL byte rejected in TOML payload")
    text = raw.decode("utf-8", errors="strict")
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone surrogate rejected in TOML payload")
        if ch not in ("\t", "\n", "\r") and (code < 0x20 or (0x7F <= code <= 0x9F)):
            raise ValueError("control character rejected in TOML payload")
        if code >= 0x80 and unicodedata.category(ch) in _BAD_CATS:
            raise ValueError("forbidden Unicode character rejected in TOML payload")
    n = len(text)
    i = 0
    nodes = 0
    stack: list[str] = []
    defined_tables: set[tuple[str, ...]] = set()
    defined_keys: set[tuple[str, ...]] = set()
    cur_table: tuple[str, ...] = ()
    at_line_start = True
    expect_value = False
    while i < n:
        ch = text[i]
        if ch in " \t":
            i += 1
            continue
        if ch in "\r\n":
            i += 1
            at_line_start = True
            if not stack:
                expect_value = False
            continue
        if ch == "#":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            at_line_start = True
            if not stack:
                expect_value = False
            continue
        if ch in ('"', "'") and not (at_line_start and not stack):
            is_ml = text[i:i + 3] == ch * 3
            delim = ch * 3 if is_ml else ch
            start = i + len(delim)
            j = start
            while j < n:
                if ch == '"' and text[j] == "\\":
                    j += 2
                    continue
                if text.startswith(delim, j):
                    break
                j += 1
            if j >= n:
                raise ValueError("unterminated TOML string")
            if ch == '"':
                _check_toml_string_escapes(text, start, j)
            nodes += 1
            if nodes > _MAX_TOML_NODES:
                raise ValueError("TOML node limit exceeded")
            i = j + len(delim)
            at_line_start = False
            expect_value = False
            continue
        if at_line_start and not stack and ch == "[":
            is_array_table = i + 1 < n and text[i + 1] == "["
            close = "]]" if is_array_table else "]"
            cidx = text.find("\n", i)
            line_end = n if cidx == -1 else cidx
            key_path, after = _parse_toml_key_path(text, i + (2 if is_array_table else 1), line_end)
            while after < line_end and text[after] in " \t":
                after += 1
            if not text.startswith(close, after):
                raise ValueError("unterminated TOML table header")
            if not is_array_table:
                if key_path in defined_tables or key_path in defined_keys:
                    raise ValueError("dup_key: duplicate TOML table header")
                defined_tables.add(key_path)
            cur_table = key_path
            nodes += 1
            if nodes > _MAX_TOML_NODES:
                raise ValueError("TOML node limit exceeded")
            i = after + len(close)
            at_line_start = False
            continue
        if at_line_start and not stack:
            cidx = text.find("\n", i)
            line_end = n if cidx == -1 else cidx
            key_path, after = _parse_toml_key_path(text, i, line_end)
            full_key = cur_table + key_path
            if full_key in defined_keys or full_key in defined_tables:
                raise ValueError("dup_key: duplicate TOML key")
            defined_keys.add(full_key)
            while after < line_end and text[after] in " \t":
                after += 1
            if after >= line_end or text[after] != "=":
                raise ValueError("expected '=' after TOML key")
            nodes += 1
            if nodes > _MAX_TOML_NODES:
                raise ValueError("TOML node limit exceeded")
            i = after + 1
            at_line_start = False
            expect_value = True
            continue
        if ch in ("[", "{"):
            stack.append("]" if ch == "[" else "}")
            if len(stack) > _MAX_TOML_DEPTH:
                raise ValueError("TOML nesting depth exceeded")
            nodes += 1
            if nodes > _MAX_TOML_NODES:
                raise ValueError("TOML node limit exceeded")
            i += 1
            expect_value = ch == "["
            at_line_start = False
            continue
        if ch in ("]", "}"):
            if not stack or stack[-1] != ch:
                raise ValueError("mismatched TOML delimiter")
            stack.pop()
            i += 1
            expect_value = False
            continue
        if ch == ",":
            i += 1
            expect_value = bool(stack) and stack[-1] == "]"
            continue
        if ch == "=":
            i += 1
            expect_value = True
            continue
        j = i
        while j < n and text[j] not in " \t\r\n,]}#=":
            j += 1
        token = text[i:j]
        if expect_value and _TOML_NONFINITE_RE.fullmatch(token):
            raise ValueError("non-finite float rejected in TOML payload")
        nodes += 1
        if nodes > _MAX_TOML_NODES:
            raise ValueError("TOML node limit exceeded")
        i = j
        expect_value = False
        at_line_start = False
    if stack:
        raise ValueError("unclosed TOML container")
    if _tomllib is None:
        raise ValueError("TOML parser unavailable on this Python runtime")
    data = _tomllib.loads(text)
    if type(data) is not dict:
        raise ValueError("TOML root must be a table")
    # Iterative post-parse validation for finite floats, exact types, depth, and node bounds.
    check_stack: list[tuple[object, int]] = [(data, 0)]
    seen_nodes = 0
    while check_stack:
        cur, depth = check_stack.pop()
        if depth > _MAX_TOML_DEPTH:
            raise ValueError("TOML nesting depth exceeded")
        seen_nodes += 1
        if seen_nodes > _MAX_TOML_NODES:
            raise ValueError("TOML node limit exceeded")
        if type(cur) is dict:
            for k, v in cur.items():
                if not _is_clean_str(k, _MAX_ID_LEN):
                    raise ValueError("invalid TOML key")
                check_stack.append((v, depth + 1))
        elif type(cur) is list:
            for item in cur:
                check_stack.append((item, depth + 1))
        elif type(cur) is float:
            if not math.isfinite(cur):
                raise ValueError("non-finite float rejected in TOML payload")
        elif type(cur) is str:
            if _has_forbidden_chars(cur):
                raise ValueError("forbidden character in TOML string value")
    return data


def _resolve_registry_root(root: Path | str | None) -> Path:
    if root is None:
        return _REPO_ROOT
    if type(root) is str:
        if not _is_clean_str(root, _MAX_PATH_LEN) or not root:
            raise ValueError("invalid registry root path")
        if root == "~" or root.startswith("~/"):
            home = _validate_home(os.environ.get("HOME"))
            expanded = home if root == "~" else os.path.join(home, root[2:])
            return Path(expanded)
        if not os.path.isabs(root):
            raise ValueError("registry root must be absolute")
        return Path(root)
    if isinstance(root, Path):
        raw_path = str(root)
        if not _is_clean_str(raw_path, _MAX_PATH_LEN) or not raw_path or not os.path.isabs(raw_path):
            raise ValueError("registry root must be an absolute control-free Path")
        return root
    raise ValueError("invalid registry root type")


def _load_lead_profile_launch(repo: str, *, root: Path | str | None = None) -> dict[str, str] | None:
    if type(repo) is not str or not _REPO_SLUG_RE.fullmatch(repo):
        return None
    if profile_launch is not _ORIG_PROFILE_LAUNCH:
        launch = profile_launch(repo)
        if launch is None:
            return None
        if type(launch) is not dict:
            raise ValueError("invalid lead profile response")
        prov = launch.get("provider")
        if not _is_clean_str(prov, _MAX_ID_LEN) or not prov:
            raise ValueError("invalid lead profile provider")
        return launch
    base = _resolve_registry_root(root)
    path = base / "config" / "lead-profiles.toml"
    raw = _read_regular_file_bounded(path, root=base, max_bytes=_MAX_REGISTRY_BYTES)
    if raw is None:
        return None
    registry = _check_toml_and_parse(raw)
    rows = registry.get("lead_profiles")
    if set(registry) != {"lead_profiles"} or type(rows) is not dict:
        raise ValueError("expected a [lead_profiles] table in config/lead-profiles.toml")
    for slug, row in rows.items():
        if type(slug) is not str or not _REPO_SLUG_RE.fullmatch(slug):
            raise ValueError("invalid lead profile slug")
        if type(row) is not dict or set(row) - {"model"}:
            raise ValueError("invalid lead profile row")
        if "model" in row:
            model = row["model"]
            if not _is_clean_str(model, _MAX_ID_LEN) or not _MODEL_ID_RE.fullmatch(model):
                raise ValueError("lead profile model must be a provider-qualified model ID")
    if repo not in rows:
        return None
    return {"provider": f"{PREFIX}{repo}", **rows[repo]}


def _read_dual_case(snapshot: dict, lower_key: str, upper_key: str) -> tuple[bool, object]:
    """Read a case-paired snapshot field, raising ValueError if both exist and disagree."""
    has_low = lower_key in snapshot
    has_up = upper_key in snapshot
    if has_low and has_up:
        lv = snapshot[lower_key]
        uv = snapshot[upper_key]
        if type(lv) is not type(uv) or lv != uv:
            raise ValueError("conflicting snapshot fields")
        return True, lv
    if has_low:
        return True, snapshot[lower_key]
    if has_up:
        return True, snapshot[upper_key]
    return False, None


def _validate_modes_list(modes: object) -> tuple[list[dict], list[str]] | None:
    if type(modes) is not list or len(modes) > _MAX_LIST_ITEMS:
        return None
    ids: list[str] = []
    seen: set[str] = set()
    for m in modes:
        if type(m) is not dict:
            return None
        mid = m.get("id")
        if not _is_clean_str(mid, _MAX_ID_LEN) or not mid:
            return None
        if mid in seen:
            return None
        seen.add(mid)
        ids.append(mid)
    return modes, ids


def provider_id(provider: str | None) -> str:
    """``claude`` from ``claude`` or ``claude/sonnet``."""
    if provider is None:
        return ""
    if not _is_clean_str(provider, _MAX_PROVIDER_ARG_LEN):
        return ""
    raw = provider.strip(" ")
    if not raw:
        return ""
    return raw.split("/", 1)[0]


def yolo_mode(provider: str | None) -> str | None:
    """Unattended mode id for *provider*, or None when unknown / dynamic."""
    return YOLO_MODE_BY_PROVIDER.get(provider_id(provider))


def resolve_launch_mode(
    provider: str | None,
    requested: str | None = None,
    *,
    fallback: str | None = None,
) -> str:
    """Mode for an ordinary ``paseo run`` / ``--perm all`` launch.

    Preserve explicit restrictive requests; otherwise use a source-backed mode.
    ``fallback`` is retained for caller compatibility, but never grants unattended
    authority. Dynamic providers require ``plan_unattended_config``.
    """
    if provider is not None and not _is_clean_str(provider, _MAX_PROVIDER_ARG_LEN):
        safe = _sanitize_diag(provider, 120)
        raise ModeUnavailable(f"invalid provider identifier {safe!r}")
    if requested is not None and not _is_clean_str(requested, _MAX_ID_LEN):
        raise ModeUnavailable("invalid requested mode")
    pid = provider_id(provider)
    safe_pid = _sanitize_diag(pid, 120)
    if pid.lower() in RETIRED_PROVIDERS:
        raise ModeUnavailable(f"retired provider {safe_pid!r} is not an ordinary dispatch route")
    req = requested.strip(" ") if requested is not None else ""
    req_opt = req or None
    if req_opt and req_opt in RESTRICTIVE_MODE_IDS:
        return req_opt
    yolo = yolo_mode(provider)
    if yolo:
        return yolo
    raise ModeUnavailable(f"no verified unattended mode for {safe_pid!r}; "
                          "inspect the native catalog/control API instead of using defaultMode")


class ModeUnavailable(ValueError):
    """The host did not provide enough evidence to run ordinary work unattended."""


def plan_unattended_config(
    provider: str, catalog: dict, *, controls: dict | None = None,
    requested: str | None = None, scope: str = "ordinary",
) -> dict:
    """Plan from one exact native provider entry; never infer mode IDs from labels.

    Native protocol snapshots currently omit isUnattended. The known mode IDs
    below are source-backed at getpaseo/paseo 4df5307e; catalog membership remains
    mandatory. ACP auto_accept requires the actual advertised toggle control.
    """
    if not _is_clean_str(provider, _MAX_PROVIDER_ARG_LEN):
        safe = _sanitize_diag(provider, _MAX_ID_LEN)
        return {"status": "unavailable", "provider": safe, "mode_id": None,
                "provider_options": {}, "evidence": "none", "reason": "invalid provider identifier"}
    pid = provider_id(provider)
    safe_pid = _sanitize_diag(pid, _MAX_ID_LEN)
    result = {"status": "unavailable", "provider": safe_pid, "mode_id": None,
              "provider_options": {}, "evidence": "none", "reason": "invalid native catalog"}
    if not pid:
        result["reason"] = "invalid provider identifier"
        return result
    if type(scope) is not str or scope not in _VALID_SCOPES:
        result["reason"] = "unknown work scope"
        return result
    if requested is not None and not _is_clean_str(requested, _MAX_ID_LEN):
        result["reason"] = "invalid requested mode"
        return result
    if pid.lower() in RETIRED_PROVIDERS:
        result["reason"] = "retired client is not an ordinary dispatch route"
        return result
    if scope != "ordinary" or (requested is not None and requested in RESTRICTIVE_MODE_IDS):
        result.update(status="exempt", mode_id=requested, evidence="explicit-restriction",
                      reason="preserve explicit restrictive/external-security-critical scope")
        return result
    if type(catalog) is not dict:
        return result
    cat_provider = catalog.get("provider")
    if type(cat_provider) is not str or cat_provider != pid:
        return result
    enabled = catalog.get("enabled")
    status = catalog.get("status")
    if (
        not (enabled is True or (type(enabled) is str and enabled == "Enabled"))
        or type(status) is not str
        or status not in _VALID_CATALOG_STATUSES
        or not _is_absent_or_clean_error_free(catalog)
    ):
        result["reason"] = "provider is not positively enabled and available"
        return result
    modes_raw = catalog.get("modes")
    if type(modes_raw) is not list or len(modes_raw) > _MAX_LIST_ITEMS:
        result["reason"] = "native mode IDs unavailable (provider ls labels are insufficient)"
        return result
    ids: list[str] = []
    seen_ids: set[str] = set()
    for m in modes_raw:
        if type(m) is not dict:
            result["reason"] = "native mode IDs unavailable (provider ls labels are insufficient)"
            return result
        mid = m.get("id")
        if not _is_clean_str(mid, _MAX_ID_LEN) or not mid:
            result["reason"] = "native mode IDs unavailable (provider ls labels are insufficient)"
            return result
        if mid in seen_ids:
            result["reason"] = "duplicate native mode IDs"
            return result
        seen_ids.add(mid)
        ids.append(mid)
    modes = modes_raw
    hermes_profile = is_hermes_profile(pid)
    if hermes_profile:
        slug = pid.removeprefix(PREFIX)
        if not _REPO_SLUG_RE.fullmatch(slug):
            result["reason"] = "Hermes profile provider is not enrolled"
            return result
        try:
            launch = _load_lead_profile_launch(slug)
        except (OSError, ValueError):
            result["reason"] = "Hermes lead profile registry unavailable"
            return result
        if not launch or launch.get("provider") != pid:
            result["reason"] = "Hermes profile provider is not enrolled"
            return result
        if not ids:
            result["reason"] = "Hermes profile catalog has no native modes"
            return result
    else:
        selected = YOLO_MODE_BY_PROVIDER.get(pid)
        if selected in ids:
            result.update(status="ready", mode_id=selected, evidence="source-and-catalog",
                          mechanism="mode", reason="source-backed unattended mode present in exact catalog")
            return result
        marked = [m["id"] for m in modes if m.get("isUnattended") is True]
        if len(marked) == 1:
            result.update(status="ready", mode_id=marked[0], evidence="catalog-marked",
                          mechanism="mode", reason="native catalog marks one unattended mode")
            return result
    control_rows = (
        controls.get("controls")
        if type(controls) is dict and _is_absent_or_clean_error_free(controls)
        else None
    )
    if (
        (hermes_profile or pid in {"cursor", "grok"})
        and type(control_rows) is list
        and len(control_rows) <= _MAX_LIST_ITEMS
        and any(
            type(c) is dict
            and type(c.get("type")) is str and c["type"] == "toggle"
            and type(c.get("key")) is str and c["key"] == "auto_accept"
            for c in control_rows
        )
    ):
        # Auto Accept is daemon-owned. Any selected native mode must also exist.
        selected = requested if requested is not None else catalog.get("defaultModeId")
        if selected is not None and (not _is_clean_str(selected, _MAX_ID_LEN) or selected not in ids):
            result["reason"] = f"requested/default {safe_pid} mode absent from native catalog"
            return result
        result.update(status="ready", mode_id=selected, provider_options={"auto_accept": True},
                      mechanism="control", evidence="source-and-advertised-control",
                      reason=f"ACP auto_accept toggle advertised by exact {safe_pid} catalog")
        return result
    if pid == "pi" and not ids:
        result["reason"] = ("Pi exposes no selectable modes; extension UI requests can still block; "
                            "no permission-control verification is available. Standing roles that need "
                            "unattended self-handoff must run on a provider with a verified unattended "
                            "mode (Codex full-access, Claude bypassPermissions, Antigravity full-access)")
        result["evidence"] = "source-modeless"
        return result
    result["reason"] = "no source-backed/catalog-marked unattended mode or supported control"
    return result


def has_label_modes(modes: object) -> bool:
    """True when `modes` is a display-label string with at least one non-placeholder token."""
    return (
        _is_clean_str(modes, _MAX_LABEL_MODES_LEN)
        and any(part.strip() not in ("", "-") for part in modes.split(","))
    )


def plan_launch_config(provider: str, catalog: dict, *, requested: str | None = None) -> dict:
    """Plan a fresh launch from a `paseo provider ls --json` catalog row.

    When `catalog["modes"]` is a structured list of `{id: ...}` dicts, validates every entry
    (non-empty unique `id` strings), delegates to `plan_unattended_config`, and requires an
    explicit restrictive `requested` mode to exist in that catalog.

    Current `paseo provider ls --json` flattens `modes` to a comma-joined string of display
    labels (or `""` / placeholder `"-"` for modeless providers such as Pi). Never infer mode
    IDs from display labels: an empty or placeholder-only string fails closed as modeless
    (`[]`), and a nonempty label string admits only providers in `YOLO_MODE_BY_PROVIDER`
    (ordinary unattended or explicit restrictive), deferring exact `AvailableModes` + `Mode`
    readback to `verify_unattended_snapshot`.
    """
    if not _is_clean_str(provider, _MAX_PROVIDER_ARG_LEN):
        safe = _sanitize_diag(provider, _MAX_ID_LEN)
        return {"status": "unavailable", "provider": safe, "mode_id": None,
                "provider_options": {}, "evidence": "none", "reason": "invalid provider identifier"}
    pid = provider_id(provider)
    safe_pid = _sanitize_diag(pid, _MAX_ID_LEN)
    result = {"status": "unavailable", "provider": safe_pid, "mode_id": None,
              "provider_options": {}, "evidence": "none", "reason": "invalid native catalog"}
    if not pid:
        result["reason"] = "invalid provider identifier"
        return result
    if pid.lower() in RETIRED_PROVIDERS:
        result["reason"] = "retired client is not an ordinary dispatch route"
        return result
    if requested is not None and (not _is_clean_str(requested, _MAX_ID_LEN) or requested not in RESTRICTIVE_MODE_IDS):
        result["reason"] = "unsupported requested mode"
        return result
    if type(catalog) is not dict:
        return result
    cat_provider = catalog.get("provider")
    if type(cat_provider) is not str or cat_provider != pid:
        return result
    enabled = catalog.get("enabled")
    status = catalog.get("status")
    if (
        not (enabled is True or (type(enabled) is str and enabled == "Enabled"))
        or type(status) is not str
        or status not in _VALID_CATALOG_STATUSES
        or not _is_absent_or_clean_error_free(catalog)
    ):
        result["reason"] = "provider is not positively enabled and available"
        return result
    modes = catalog.get("modes")
    if type(modes) is list:
        if len(modes) > _MAX_LIST_ITEMS:
            result["reason"] = "native mode IDs unavailable (provider ls labels are insufficient)"
            return result
        ids: list[str] = []
        seen_ids: set[str] = set()
        for m in modes:
            if type(m) is not dict:
                result["reason"] = "native mode IDs unavailable (provider ls labels are insufficient)"
                return result
            mid = m.get("id")
            if not _is_clean_str(mid, _MAX_ID_LEN) or not mid:
                result["reason"] = "native mode IDs unavailable (provider ls labels are insufficient)"
                return result
            if mid in seen_ids:
                result["reason"] = "duplicate native mode IDs"
                return result
            seen_ids.add(mid)
            ids.append(mid)
        plan = plan_unattended_config(pid, catalog, requested=requested)
        if plan.get("status") == "exempt" and plan.get("mode_id") not in ids:
            return {**result, "reason": "requested restrictive mode absent from native catalog"}
        return plan
    if _is_clean_str(modes, _MAX_LABEL_MODES_LEN):
        if not has_label_modes(modes):
            return plan_launch_config(pid, {**catalog, "modes": []}, requested=requested)
        yolo = YOLO_MODE_BY_PROVIDER.get(pid)
        if not yolo:
            result["reason"] = "no source-backed unattended mode for provider with display-label-only catalog"
            return result
        if requested is not None:
            result.update(status="exempt", mode_id=requested, evidence="explicit-restriction",
                          reason="preserve explicit restrictive scope; target provider ls returned display labels only")
            return result
        result.update(status="ready", mode_id=yolo, mechanism="mode",
                      evidence="source-pending-readback",
                      reason="source-backed unattended mode; target provider ls returned display labels only")
        return result
    result["reason"] = "native mode catalog unavailable or malformed"
    return result


def verify_unattended_snapshot(plan: dict, snapshot: dict, *, agent_id: str | None = None) -> dict:
    """Verify effective native state, not the set-mode/create acknowledgement.

    Uppercase CLI inspect lacks options/features on some hosts: control-backed
    verification must then report unavailable, not assume auto_accept is set.
    """
    def fail(reason: str) -> dict:
        return {"ok": False, "reason": reason}
    if type(plan) is not dict or type(snapshot) is not dict:
        return fail("no ready plan/native snapshot")
    plan_status = plan.get("status")
    if type(plan_status) is not str or plan_status not in {"ready", "exempt"}:
        return fail("no ready plan/native snapshot")
    plan_provider = plan.get("provider")
    if not _is_clean_str(plan_provider, _MAX_ID_LEN) or not plan_provider:
        return fail("provider identity mismatch")
    if plan_provider.lower() in RETIRED_PROVIDERS:
        return fail("retired client is not an ordinary dispatch route")
    plan_mode = plan.get("mode_id")
    if plan_mode is not None and (not _is_clean_str(plan_mode, _MAX_ID_LEN) or not plan_mode):
        return fail("invalid planned mode identifier")
    if plan_status == "exempt":
        plan_ev = plan.get("evidence")
        if plan_mode not in RESTRICTIVE_MODE_IDS or type(plan_ev) is not str or plan_ev != "explicit-restriction":
            return fail("exemption has no explicit restrictive mode")
    else:
        mech = plan.get("mechanism")
        if type(mech) is not str or mech not in {"mode", "control"} or (mech == "mode" and not plan_mode):
            return fail("invalid planned verification mechanism")
    if agent_id is not None and (not _is_clean_str(agent_id, _MAX_ID_LEN) or not agent_id):
        return fail("agent identity mismatch")
    try:
        _, sid = _read_dual_case(snapshot, "id", "Id")
        _, snap_provider = _read_dual_case(snapshot, "provider", "Provider")
        has_archived_at = "archivedAt" in snapshot
        has_archived = "Archived" in snapshot
        if has_archived_at and has_archived:
            if (snapshot["archivedAt"] is not None) != (snapshot["Archived"] is not False):
                return fail("conflicting archive state in snapshot")
        archived = snapshot["archivedAt"] is not None if has_archived_at else snapshot.get("Archived") is not False
        _, snap_status = _read_dual_case(snapshot, "status", "Status")
        _, modes_raw = _read_dual_case(snapshot, "availableModes", "AvailableModes")
        _, current = _read_dual_case(snapshot, "currentModeId", "Mode")
    except ValueError:
        return fail("conflicting snapshot fields")
    if not _is_clean_str(sid, _MAX_ID_LEN) or not sid or (agent_id is not None and sid != agent_id):
        return fail("agent identity mismatch")
    if type(snap_provider) is not str or snap_provider != plan_provider:
        return fail("provider identity mismatch")
    if archived or type(snap_status) is not str or snap_status not in _VALID_LIVE_STATUSES:
        return fail("agent is not a verified live unarchived runtime")
    if plan_mode is not None:
        validated = _validate_modes_list(modes_raw)
        if validated is None or plan_mode not in validated[1]:
            return fail("planned mode missing from runtime catalog")
        if type(current) is not str or current != plan_mode:
            return fail("effective mode drift/missing mode readback")
    if plan.get("mechanism") == "control":
        options = snapshot.get("options")
        if type(options) is not dict or options.get("auto_accept") is not True:
            return fail("effective auto_accept option missing/false")
    return {"ok": True, "reason": "effective native mode/control readback matches plan"}
