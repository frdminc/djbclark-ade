"""gui_hog_sources: what actually causes the load (docs/gui-hog-dialog.md section Q2, operator ruling 2026-11-21).

The dialog used to show desktop apps only, so "A build is waiting" never named the builds, test jobs and agents that really use the cores. This module
READS the process table the sampler already has and groups every process into one SOURCE:

    app      a GUI app (gui_hog.group_apps), with its protected / part-of-a-build / hosts-a-build flags
    build    the process tree under a build or test tool (bgrun, cargo, gradle, pytest, ...), a held `admit` caller, or a terminal/build subtree
             that sits inside an app (a shell in Ghostty); a build under a build joins the outer one (cargo -> rustc)
    agent    an agent CLI (claude, codex, paseo, ...) and everything under it that is not a build of its own
    system   every other process, grouped by program name (kernel_task, mds, ...)

Each source carries cores, RSS, process count, its heaviest process and, for a build, the owning agent (the nearest agent-CLI ancestor). Only an
unprotected app that hosts nothing can be frozen, and the dialog offers Freeze for those rows only; every other source is SHOWN, never acted on:
nothing here signals, stops or quits anything, and no command line leaves this module (only program names, cleaned: J3).

This module performs no direct file I/O (no reads or writes) and no direct JSON parsing (`gh_state` dicts arrive pre-parsed from callers); its only
external boundary is the read-only `lsof` subprocess in `proc_cwds`.

Stdlib only; imported by gui_hog.tick lazily inside a try, so a fault here never stops a sample or the dialog.
"""
from __future__ import annotations

import math
import os
import re
import select
import subprocess
import sys
import time
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import unquote

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import gui_hog as gh  # noqa: E402

# Programs whose process tree is "a build or test job". Matched on the program word and the first non-option word after it (`python3 -m pytest`,
# `node /x/vitest`), as base names, never on a command line as a whole. Generic runtimes (node, python, java) are deliberately NOT here.
BUILD_HEADS = frozenset({
    "bg", "bgrun", "cargo", "rustc", "rustup", "gradle", "gradlew", "pytest", "py.test", "vitest", "jest", "mocha", "playwright",
    "make", "gmake", "ninja", "cmake", "xcodebuild", "swift-build", "swift-frontend", "swiftc", "swift-test", "clang", "clang++", "ld", "tsc",
    "webpack", "vite", "esbuild", "next", "mvn", "bazel", "go", "npm", "pnpm", "yarn", "bun", "uv", "nix", "nix-build", "docker", "xctest"})
GRADLE_MARKS = ("org.gradle", "GradleDaemon", "GradleWorkerMain", "gradle-launcher")   # the Gradle daemon is a bare `java` process
MAX_SOURCES = 40   # per sample, after sorting by cores

_MAX_PID = 2_147_483_647
_MAX_SAFE_INT = 10**18
_MAX_PROCS = 1_000_000
_MAX_HOPS = 64
_MAX_MEMO_PIDS = 100_000
_MAX_WINDOW_SAMPLES = 1_000
_MAX_SNAPSHOT_LIMIT = 1_000
_MAX_PATH_LEN = 4_096
_MAX_CMD_SCAN = 65_536
_MAX_LSOF_PIDS = 8
_MAX_LSOF_TIMEOUT = 30.0
_MAX_LSOF_OUTPUT_BYTES = 256 * 1024
_MAX_LSOF_LINES = 512
_MAX_SANITIZE_INPUT = 262_144
_SAFE_DEFAULT_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
_REDACTED = "[REDACTED]"

_BAD_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_BAD_ASCII_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_ASCII_WS_TRANS = str.maketrans({"\n": " ", "\t": " "})
_FILLERS = frozenset("\u034f\u115f\u1160\u3164\uffa0\u17b4\u17b5\u180b\u180c\u180d\u180f\u2800")
_ASCII_DIGITS_RE = re.compile(r"[0-9]+")
_ASCII_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,31}\Z")
_ORIG_SUBPROCESS_RUN = subprocess.run


# ---- strict type & environment validation -----------------------------------------------------------------------------------------------------
def _is_exact_str(x: Any) -> bool:
    return type(x) is str


def _is_exact_int(x: Any) -> bool:
    return type(x) is int


def _is_exact_fin(x: Any) -> bool:
    if type(x) is int:
        return -_MAX_SAFE_INT <= x <= _MAX_SAFE_INT
    if type(x) is float:
        return math.isfinite(x)
    return False


def _has_bad_unicode(text: str) -> bool:
    for ch in text:
        if unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES:
            return True
    return False


def _is_smuggler(ch: str) -> bool:
    return "\ufe00" <= ch <= "\ufe0f" or "\U000e0100" <= ch <= "\U000e01ef"


def _validate_env_path(value: Any) -> str | None:
    """Accept only an exact builtin str absolute path free of Cc/Cf/Cs/Zl/Zp characters."""
    if not _is_exact_str(value) or not value or len(value) > _MAX_PATH_LEN:
        return None
    if not os.path.isabs(value) or _has_bad_unicode(value):
        return None
    return value


def _sanitized_subprocess_env(base_env: dict[str, Any] | None = None) -> dict[str, str]:
    """Minimal allowlisted environment for read-only `lsof`, rejecting tainted HOME/PATH values."""
    src = os.environ if base_env is None else base_env
    env = {"LC_ALL": "C", "LANG": "C"}
    home = _validate_env_path(src.get("HOME")) if hasattr(src, "get") else None
    if home is not None:
        env["HOME"] = home
    raw_path = src.get("PATH") if hasattr(src, "get") else None
    safe_dirs: list[str] = []
    if _is_exact_str(raw_path) and len(raw_path) <= _MAX_PATH_LEN and not _has_bad_unicode(raw_path):
        for entry in raw_path.split(os.pathsep):
            valid = _validate_env_path(entry)
            if valid is not None and valid not in safe_dirs:
                safe_dirs.append(valid)
    env["PATH"] = os.pathsep.join(safe_dirs) if safe_dirs else _SAFE_DEFAULT_PATH
    return env


def _parse_pid(pid: Any) -> int | None:
    """Strict positive ASCII PID (1.._MAX_PID); rejects bool, subclasses, signs, whitespace, and Unicode digits."""
    if type(pid) is int:
        return pid if 1 <= pid <= _MAX_PID else None
    if type(pid) is str and 1 <= len(pid) <= 10 and _ASCII_DIGITS_RE.fullmatch(pid):
        val = int(pid)
        return val if 1 <= val <= _MAX_PID else None
    return None


def _pid_key(pid: Any) -> str:
    """Canonical ASCII PID key for process-table lookups (allows '0' for kernel_task); '' on invalid."""
    if type(pid) is int:
        return str(pid) if 0 <= pid <= _MAX_PID else ""
    if type(pid) is str and 1 <= len(pid) <= 10 and _ASCII_DIGITS_RE.fullmatch(pid):
        val = int(pid)
        return str(val) if 0 <= val <= _MAX_PID else ""
    return ""


# ---- O(N) idempotent diagnostic sanitizer -----------------------------------------------------------------------------------------------------
_PCT_LOOKBEHIND = (
    r"(?:(?<![A-Za-z0-9_-])"
    r"|(?<=%20)|(?<=%2520)|(?<=%22)|(?<=%2522)|(?<=%23)|(?<=%2523)"
    r"|(?<=%26)|(?<=%2526)|(?<=%27)|(?<=%2527)|(?<=%2[fF])|(?<=%252[fF])"
    r"|(?<=%3[bB])|(?<=%253[bB])|(?<=%3[fF])|(?<=%253[fF]))"
)
_AUTH_HEADER_RE = re.compile(
    _PCT_LOOKBEHIND
    + r"""(?P<open>\\?["']|%2522|%22|%2527|%27)?"""
    + r"(?P<name>(?:proxy(?:[-_]|%(?:2[dD]|252[dD]|5[fF]|255[fF])))?authorization|set-cookie|cookie)"
    + r"(?P<close>\\?[\"']|%2522|%22|%2527|%27)?"
    + r"[ \t]*(?P<sep>%253[aAdD]|%3[aAdD]|:|=)[ \t]*",
    re.IGNORECASE,
)
_KV_SEP_RE = re.compile(r"(?:%253[aAdD]|%3[aAdD]|=|:)[ \t]*", re.IGNORECASE)
_ENC_DELIM_RE = re.compile(r"%(?:25)?(?:20|22|23|26|27|2[fF]|3[bBfF])")
_MAX_KEY_SCAN = 160
_KEY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_%-")
_KV_VAL_UNQUOTED_RE = re.compile(
    r"[^%?\[\s&;#\"'<>),\]}]*(?:%(?!2[2367]|3[bBfF]|25(?:2[2367]|3[bBfF]))[^%?\[\s&;#\"'<>),\]}]*)*"
)
_NEXT_HEADER_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{1,39}:[ \t]")
_SIGV4_HEADER_RE = re.compile(
    r"\bAWS4-HMAC-SHA256[ \t]+(?:Credential|SignedHeaders|Signature)=[^\s;}\])\"',]*(?:[ \t]*,[ \t]*(?:Credential|SignedHeaders|Signature)=[^\s;}\])\"',]*)*",
    re.IGNORECASE,
)
_SIGV4_CRED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:Credential|X-Amz-Credential)(?:=|%3[dD]|%253[dD])[^\s&;,\"'<>)\]}]*aws4_request",
    re.IGNORECASE,
)
_SLACK_WEBHOOK_RE = re.compile(
    r"(https?://hooks\.slack\.com/(?:services|workflows)/)(?P<val>(?:\[REDACTED\]|[^\s\"'<>#,;)&\[\]]|\[(?!REDACTED\]))+)",
    re.IGNORECASE,
)
_DISCORD_WEBHOOK_RE = re.compile(
    r"(https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{1,30}/)(?P<val>(?:\[REDACTED\]|[^\s\"'<>#,;)&\[\]]|\[(?!REDACTED\]))+)",
    re.IGNORECASE,
)
_CLI_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--(?:password|passwd|secret|token|api-?key|access-?token|auth-?token|client-?secret|refresh-?token|id-?token|private-?key))[ \t]+(?P<val>(?:\[REDACTED\]|[^\s\"'`;,\)\[\]]|\[(?!REDACTED\]))+)",
    re.IGNORECASE,
)
_STANDALONE_BEARER_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<scheme>Bearer|Basic)[ \t]+"
)
_BEARER_TOK_RE = re.compile(r"[A-Za-z0-9._~+/=-]+")
_HAWK_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_-])Hawk[ \t]+", re.IGNORECASE)
_HAWK_KEY_RE = re.compile(r"(?P<key>[A-Za-z0-9_-]+)[ \t]*=[ \t]*")
_HAWK_KEYS = frozenset({"id", "ts", "nonce", "mac", "ext", "app", "dlg", "hash"})
_TOKEN_LITERAL_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA)[A-Z0-9]{16}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{16,}"
    r"|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|whsec_[A-Za-z0-9]{16,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|xapp-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|ya29\.[0-9A-Za-z._-]{16,}"
    r"|(?:glpat|glrt|gldt)-[A-Za-z0-9_-]{16,}"
    r"|npm_[A-Za-z0-9]{20,}"
    r"|pypi-[A-Za-z0-9_-]{20,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|dapi[0-9a-f]{32}"
    r"|hvs\.[A-Za-z0-9_-]{16,}"
    r"|dp\.st\.[A-Za-z0-9_-]{16,}"
    r"|lin_api_[A-Za-z0-9]{20,}"
    r"|dop_v1_[0-9a-f]{32,}"
    r"|sbp_[0-9a-f]{20,}"
    r"|re_[A-Za-z0-9_]{20,}"
    r"|eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*"
    r"|MII[ECGJ][A-Za-z0-9+/]{36,}={0,2}"
    r")(?![A-Za-z0-9_-])"
)
_PCT_NORM_RE = re.compile(r"%(?:25)?(5[fF]|2[dD])")

_SECRET_KEYS = frozenset({
    "password", "passwd", "pwd", "passphrase", "pass",
    "secret", "client_secret", "api_secret", "app_secret", "jwt_secret", "signing_secret", "webhook_secret",
    "private_key", "secret_key", "secret_access_key", "aws_secret_access_key", "aws_session_token", "aws_access_key_id",
    "awsaccesskeyid", "access_key", "accesskey", "auth_key", "authkey", "client_key", "subscription_key",
    "master_key", "encryption_key", "signing_key", "license_key", "app_key",
    "api_key", "apikey", "x-api-key", "x-api-secret", "x-goog-api-key",
    "token", "access_token", "refresh_token", "id_token", "auth_token", "api_token", "bearer_token",
    "session_token", "security_token", "csrf_token", "xsrf_token", "bot_token", "github_token", "gh_token",
    "gitlab_token", "slack_token", "npm_token", "oauth_token", "client_token", "device_token", "private_token",
    "personal_access_token", "x-auth-token", "x-access-token", "x-gitlab-token", "x-session-token",
    "x-csrf-token", "x-xsrf-token", "x-amz-security-token", "x-amz-credential", "x-amz-signature",
    "session", "sessionid", "session_id", "jsessionid", "phpsessid", "aspsessionid", "sid", "sess",
    "cookie", "set-cookie", "auth", "credential", "credentials", "signature", "sig", "x-signature",
    "authorization", "proxy-authorization",
})
_REDIRECT_KEYS = frozenset({
    "next", "redirect", "redirect_uri", "redirect_url", "return", "return_to", "return_url",
    "url", "callback", "callback_url", "goto", "target", "continue", "dest", "destination",
})
_BENIGN_AT_PREFIXES = frozenset({
    "mailto", "email", "contact", "owner", "from", "to", "author", "cc", "bcc", "reply-to", "user", "login", "account",
})
_SECRET_FAST_MARKS = ("pass", "pwd", "secr", "key", "tok", "sess", "sid", "cook", "auth", "cred", "sig")
_DELIM_STOP = frozenset(" \t\r\n?&;#\"'<>),]}")
_URL_STOP = frozenset(" \t\r\n\"'<>\\)]};&?#")
_DBL_SLASH_PREV_OK = frozenset(" \t\r\n\"'([{=,;:?&")


def _norm_key(raw_key: str) -> str:
    if "%" not in raw_key:
        return raw_key.lower()

    def _repl(m: re.Match[str]) -> str:
        code = m.group(1).lower()
        return "_" if code == "5f" else "-"
    return _PCT_NORM_RE.sub(_repl, raw_key).lower()


def _is_secret_key(raw_key: str, text: str, key_start: int) -> bool:
    norm = _norm_key(raw_key)
    norm_us = norm.replace("-", "_")
    if norm in _SECRET_KEYS or norm_us in _SECRET_KEYS:
        return True
    if norm == "key" and _has_query_prefix(text, key_start):
        return True
    return False


def _has_query_prefix(text: str, pos: int) -> bool:
    if pos == 0:
        return False
    if text[pos - 1] in "?&;":
        return True
    for suffix in ("%26", "%2526", "%3b", "%253b", "%3f", "%253f"):
        n = len(suffix)
        if pos >= n and text[pos - n:pos].lower() == suffix:
            return True
    return False


def _strip_ansi_and_controls(text: str) -> str:
    """Single-pass O(N) removal of ANSI/C1 escape sequences and Cc/Cf/Cs/Zl/Zp/filler/variation characters."""
    if text.isascii() and not _BAD_ASCII_RE.search(text):
        return text.translate(_ASCII_WS_TRANS) if ("\n" in text or "\t" in text) else text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            out.append(ch)
            i += 1
            continue
        if code == 0x1B:   # 7-bit ESC introducer
            i += 1
            if i >= n:
                break
            nxt = text[i]
            if nxt == "[":   # CSI: params 0x30..0x3f, intermediates 0x20..0x2f, final 0x40..0x7e
                i += 1
                while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                    i += 1
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                    i += 1
            elif nxt == "]":   # OSC: terminated by BEL, ESC \, 0x9c, or EOF
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c == 0x07 or c == 0x9C:
                        i += 1
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            elif nxt in "PX^_":   # DCS / SOS / PM / APC: terminated by ESC \, 0x9c, or EOF
                i += 1
                while i < n:
                    c = ord(text[i])
                    if c == 0x9C:
                        i += 1
                        break
                    if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                        i += 2
                        break
                    i += 1
            else:
                while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                    i += 1
                if i < n and 0x30 <= ord(text[i]) <= 0x7E:
                    i += 1
            continue
        if code == 0x9B:   # 8-bit CSI
            i += 1
            while i < n and 0x30 <= ord(text[i]) <= 0x3F:
                i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        if code == 0x9D:   # 8-bit OSC
            i += 1
            while i < n:
                c = ord(text[i])
                if c == 0x07 or c == 0x9C:
                    i += 1
                    break
                if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if code in (0x90, 0x98, 0x9E, 0x9F):   # 8-bit DCS / SOS / PM / APC
            i += 1
            while i < n:
                c = ord(text[i])
                if c == 0x9C:
                    i += 1
                    break
                if c == 0x1B and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        if ch in "\n\t":
            out.append(" ")
            i += 1
            continue
        if unicodedata.category(ch) in _BAD_UNICODE_CATEGORIES or ch in _FILLERS or _is_smuggler(ch):
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _redact_pem_blocks(text: str) -> str:
    marker = "-----BEGIN "
    if marker not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find(marker, pos)
        if start == -1:
            out.append(text[pos:])
            break
        header_end = text.find("-----", start + len(marker))
        if header_end == -1:
            out.append(text[pos:])
            break
        label = text[start + len(marker):header_end]
        if "PRIVATE KEY" not in label or len(label) > 64:
            out.append(text[pos:header_end + 5])
            pos = header_end + 5
            continue
        out.append(text[pos:start])
        out.append(_REDACTED)
        end_marker = text.find("-----END ", header_end + 5)
        if end_marker == -1:
            pos = n
            break
        end_close = text.find("-----", end_marker + 9)
        if end_close == -1:
            pos = n
            break
        pos = end_close + 5
    return "".join(out)


def _consume_quoted_val(text: str, pos: int, open_q: str) -> tuple[int, str]:
    """Scan a quoted value starting after `open_q`; returns (end_before_close_q, close_q)."""
    n = len(text)
    i = pos
    if open_q == '\\"':
        while i < n:
            if text[i:i + 4] == '\\\\\\"':
                i += 4
                continue
            if text[i:i + 2] == "\\\\":
                i += 2
                continue
            if text[i:i + 2] == '\\"':
                return i, '\\"'
            i += 1
        return n, ""
    if open_q == "\\'":
        while i < n:
            if text[i:i + 2] == "\\\\":
                i += 2
                continue
            if text[i:i + 2] == "\\'":
                return i, "\\'"
            i += 1
        return n, ""
    if open_q.startswith("%"):
        close_low = open_q.lower()
        clen = len(close_low)
        while i < n:
            if text[i:i + clen].lower() == close_low:
                return i, text[i:i + clen]
            if text[i] in "\r\n&;}":
                return i, ""
            i += 1
        return n, ""
    qch = open_q
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2 if i + 1 < n else 1
            continue
        if ch == qch:
            return i, qch
        i += 1
    return n, ""


def _match_open_quote(text: str, pos: int) -> str:
    if pos >= len(text) or text[pos] not in "\\\"'%":
        return ""
    for q in ('\\"', "\\'", "%2522", "%2527", "%22", "%27", '"', "'"):
        if text.startswith(q, pos) or (q.startswith("%") and text[pos:pos + len(q)].lower() == q):
            return text[pos:pos + len(q)]
    return ""


def _advance_bracket_depth(depth: int, seg: str) -> int:
    if "[" not in seg and "]" not in seg:
        return depth
    for ch in seg:
        if ch == "[":
            depth += 1
        elif ch == "]" and depth > 0:
            depth -= 1
    return depth


def _scan_auth_unquoted_end(
    text: str, pos: int, *, is_cookie: bool, pct_sep: bool, outer_bdepth: int = 0
) -> int:
    n = len(text)
    i = pos
    bracket_depth = 0
    stop_after_bracket = "\r\n}),&\"'\\" if is_cookie else "\r\n}),;&\"'\\"
    while i < n:
        ch = text[i]
        if ch == "[":
            if text.startswith(_REDACTED, i):
                i += len(_REDACTED)
                continue
            bracket_depth += 1
            i += 1
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                i += 1
                continue
            j = i
            while j < n and text[j] == "]":
                j += 1
            if j - i > outer_bdepth:
                k = j
                while k < n and text[k] in " \t":
                    k += 1
                if k < n and text[k] not in stop_after_bracket and not _NEXT_HEADER_RE.match(text, k):
                    if pct_sep and text[k] == "%":
                        tail = text[k:k + 5].lower()
                        if tail.startswith(("%2526", "%253b", "%257d")) and (not is_cookie or not tail.startswith("%253b")):
                            break
                        if tail.startswith(("%26", "%3b", "%7d")) and (not is_cookie or not tail.startswith("%3b")):
                            break
                    i = k
                    continue
            break
        if ch in "\r\n})":
            break
        if ch == ";" and not is_cookie:
            break
        if ch == "&":
            break
        if pct_sep and ch == "%":
            tail = text[i:i + 5].lower()
            if tail.startswith(("%2526", "%253b", "%257d")) and (not is_cookie or not tail.startswith("%253b")):
                break
            if tail.startswith(("%26", "%3b", "%7d")) and (not is_cookie or not tail.startswith("%3b")):
                break
        if ch in "\"'":
            q_end, close_q = _consume_quoted_val(text, i + 1, ch)
            i = q_end + len(close_q)
            continue
        if ch == "\\" and text[i:i + 2] in ('\\"', "\\'"):
            open_q = text[i:i + 2]
            q_end, close_q = _consume_quoted_val(text, i + 2, open_q)
            i = q_end + len(close_q)
            continue
        if i > pos and (text[i - 1] in " \t," or (pct_sep and text[max(0, i - 3):i].lower() == "%20")):
            if _NEXT_HEADER_RE.match(text, i):
                break
        i += 1
    while i > pos and text[i - 1] in " \t,":
        i -= 1
    return i


def _redact_auth_headers(text: str) -> str:
    low = text.lower()
    if "authorization" not in low and "cookie" not in low:
        return text
    out: list[str] = []
    pos = 0
    outer_bdepth = 0
    n = len(text)
    while pos < n:
        m = _AUTH_HEADER_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        end = m.end()
        outer_bdepth = _advance_bracket_depth(outer_bdepth, text[pos:end])
        open_q = m.group("open") or ""
        close_q = m.group("close") or ""
        name_low = _norm_key(m.group("name")).replace("_", "-")
        sep = m.group("sep")
        is_cookie = name_low in ("cookie", "set-cookie")
        pct_sep = sep.startswith("%")
        if bool(open_q) != bool(close_q):
            out.append(text[pos:end])
            pos = end
            continue
        # Only match standalone key/header with matching quotes; prevent partial `[REDACTED]` loops.
        val_open = _match_open_quote(text, end)
        if val_open:
            v_start = end + len(val_open)
            v_end, v_close = _consume_quoted_val(text, v_start, val_open)
            after = v_end + len(v_close)
            # Check for smuggling right after an early closing quote (e.g. Authorization: "[REDACTED]" SECRET).
            smug_end = after
            if v_close:
                scan = after
                while scan < n and text[scan] in " \t":
                    scan += 1
                if scan > after and scan < n and text[scan] not in ",;})]&\"'\\" and not _NEXT_HEADER_RE.match(text, scan):
                    # Consume trailing unquoted tokens unless it's a normal key=val outside auth value.
                    smug_candidate = _scan_auth_unquoted_end(text, scan, is_cookie=is_cookie, pct_sep=pct_sep, outer_bdepth=outer_bdepth)
                    if smug_candidate > scan and "=" not in text[scan:smug_candidate]:
                        smug_end = smug_candidate
            raw_val = text[v_start:v_end]
            out.append(text[pos:end])
            if smug_end > after or raw_val != _REDACTED:
                out.append(val_open)
                out.append(_REDACTED)
                out.append(v_close if v_close else val_open)
                pos = smug_end
            else:
                out.append(text[end:after])
                pos = after
            continue
        v_end = _scan_auth_unquoted_end(text, end, is_cookie=is_cookie, pct_sep=pct_sep, outer_bdepth=outer_bdepth)
        raw_val = text[end:v_end]
        if not raw_val:
            out.append(text[pos:end])
            pos = end
            continue
        out.append(text[pos:end])
        out.append(_REDACTED if raw_val != _REDACTED else raw_val)
        pos = v_end
    return "".join(out)


def _redact_sigv4_and_webhooks(text: str) -> str:
    low = text.lower()
    if "aws4" in low:
        text = _SIGV4_HEADER_RE.sub(_REDACTED, text)
        text = _SIGV4_CRED_RE.sub(_REDACTED, text)
    if "hooks.slack.com/" in low:
        text = _SLACK_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED if m.group("val") != _REDACTED else m.group(0), text)
    if "discord" in low and "/api/webhooks/" in low:
        text = _DISCORD_WEBHOOK_RE.sub(lambda m: m.group(1) + _REDACTED if m.group("val") != _REDACTED else m.group(0), text)
    return text


def _userinfo_should_redact(cand: str, after_at_is_slash: bool) -> bool:
    if not cand:
        return False
    if "/" not in cand:
        return True
    colon_pos = cand.find(":")
    first_slash = cand.find("/")
    if colon_pos == -1:
        return False
    # slash_only_pw: https://user:/@host, https://user:///@host, https://:/@host
    after_colon = cand[colon_pos + 1:]
    if after_colon and all(c == "/" for c in after_colon):
        return True
    # Path after host:port/@user vs user:p/w@host: digits-only port before /@ is benign.
    if first_slash > colon_pos:
        port_part = cand[colon_pos + 1:first_slash]
        if after_at_is_slash and port_part.isdigit() and port_part.isascii():
            return False
        if not (port_part.isdigit() and port_part.isascii()):
            return True
    return False


def _redact_scheme_urls(text: str) -> str:
    if "://" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        sep = text.find("://", pos)
        if sep == -1:
            out.append(text[pos:])
            break
        # Walk back at most 32 chars for a valid ASCII RFC 3986 scheme.
        s_start = sep
        while s_start > pos and sep - s_start < 32 and (text[s_start - 1].isalnum() or text[s_start - 1] in "+.-"):
            s_start -= 1
        scheme = text[s_start:sep]
        if not scheme or not _ASCII_SCHEME_RE.fullmatch(scheme):
            out.append(text[pos:sep + 3])
            pos = sep + 3
            continue
        auth_start = sep + 3
        j = auth_start
        at_pos = -1
        nested_sep = -1
        while j < n:
            if text.startswith(_REDACTED, j):
                j += len(_REDACTED)
                continue
            ch = text[j]
            if ch in _URL_STOP:
                break
            if text[j:j + 3] == "://":
                ns_start = j
                while ns_start > auth_start and j - ns_start < 32 and (text[ns_start - 1].isalnum() or text[ns_start - 1] in "+.-"):
                    ns_start -= 1
                if ns_start > auth_start:
                    nested_sep = ns_start
                    break
                j += 3
                continue
            if ch == "@":
                at_pos = j
                break
            j += 1
        if nested_sep != -1:
            out.append(text[pos:nested_sep])
            pos = nested_sep
            continue
        if at_pos == -1:
            out.append(text[pos:j])
            pos = j
            continue
        # Handle leading slashes like https:///user:pw@host by preserving leading slashes.
        lead_end = auth_start
        while lead_end < at_pos and text[lead_end] == "/":
            lead_end += 1
        cand = text[lead_end:at_pos]
        if lead_end > auth_start and cand == "":
            out.append(text[pos:at_pos + 1])
            pos = at_pos + 1
            continue
        after_slash = at_pos + 1 < n and text[at_pos + 1] == "/"
        if _userinfo_should_redact(cand, after_slash):
            out.append(text[pos:lead_end])
            out.append(_REDACTED if cand != _REDACTED else cand)
            out.append("@")
            pos = at_pos + 1
        else:
            out.append(text[pos:at_pos + 1])
            pos = at_pos + 1
    return "".join(out)


def _redact_dbl_slash_and_at_slash(text: str) -> str:
    idx_ds = text.find("//")
    idx_as = text.find("@/")
    if idx_ds == -1 and idx_as == -1:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        if idx_ds != -1 and idx_ds < pos:
            idx_ds = text.find("//", pos)
        if idx_as != -1 and idx_as < pos:
            idx_as = text.find("@/", pos)
        if idx_ds == -1 and idx_as == -1:
            out.append(text[pos:])
            break
        # Handle protocol-relative //userinfo@ first when earlier.
        if idx_ds != -1 and (idx_as == -1 or idx_ds < idx_as):
            prev = text[idx_ds - 1] if idx_ds > 0 else ""
            if idx_ds == 0 or (prev in _DBL_SLASH_PREV_OK and prev != ":"):
                # Don't re-process scheme:// already handled by _redact_scheme_urls.
                auth_start = idx_ds + 2
                j = auth_start
                at_pos = -1
                while j < n:
                    if text.startswith(_REDACTED, j):
                        j += len(_REDACTED)
                        continue
                    ch = text[j]
                    if ch in _URL_STOP:
                        break
                    if ch == "@":
                        at_pos = j
                        break
                    j += 1
                if at_pos != -1:
                    cand = text[auth_start:at_pos]
                    after_slash = at_pos + 1 < n and text[at_pos + 1] == "/"
                    if _userinfo_should_redact(cand, after_slash):
                        out.append(text[pos:auth_start])
                        out.append(_REDACTED if cand != _REDACTED else cand)
                        out.append("@")
                        pos = at_pos + 1
                        continue
            out.append(text[pos:idx_ds + 2])
            pos = idx_ds + 2
            continue
        # Handle bare token@/ or user:pw@/ (at_slash_bare).
        seg_start = idx_as
        while seg_start > pos and text[seg_start - 1] not in " \t\r\n/\"'<>(),;]}&=?#":
            seg_start -= 1
        cand = text[seg_start:idx_as]
        if cand:
            out.append(text[pos:seg_start])
            out.append(_REDACTED if cand != _REDACTED else cand)
            out.append("@/")
        else:
            out.append(text[pos:idx_as + 2])
        pos = idx_as + 2
    return "".join(out)


def _redact_url_userinfo(text: str) -> str:
    if "@" not in text:
        return text
    text = _redact_scheme_urls(text)
    text = _redact_dbl_slash_and_at_slash(text)
    return text


def _match_close_quote_before(text: str, pos: int) -> tuple[int, str]:
    """Match an optional closing quote right before a KV separator; returns (pos_before_quote, quote)."""
    if pos == 0 or text[pos - 1] not in "\"'27":
        return pos, ""
    for q in ('\\"', "\\'", "%2522", "%2527", "%22", "%27", '"', "'"):
        qlen = len(q)
        if pos >= qlen:
            seg = text[pos - qlen:pos]
            if seg == q or (q.startswith("%") and seg.lower() == q):
                return pos - qlen, seg
    return pos, ""


def _extract_key_before_sep(text: str, sep_start: int) -> tuple[int, str] | None:
    """Walk backward from a separator to extract a valid anchored key; rejects unmatched quotes or oversized keys."""
    k_end = sep_start
    while k_end > 0 and text[k_end - 1] in " \t":
        k_end -= 1
    k_end, close_q = _match_close_quote_before(text, k_end)
    scan = k_end
    lo = max(0, k_end - _MAX_KEY_SCAN)
    while scan > lo and text[scan - 1] in _KEY_CHARS:
        scan -= 1
    if scan == k_end:
        return None
    cand = text[scan:k_end]
    last_delim = None
    if "%" in cand:
        for dm in _ENC_DELIM_RE.finditer(cand):
            last_delim = dm
    if scan == lo and scan > 0 and text[scan - 1] in _KEY_CHARS and last_delim is None:
        return None
    key_start = scan + last_delim.end() if last_delim is not None else scan
    if key_start >= k_end:
        return None
    if close_q:
        qlen = len(close_q)
        if key_start < qlen:
            return None
        open_seg = text[key_start - qlen:key_start]
        if open_seg != close_q and (not close_q.startswith("%") or open_seg.lower() != close_q.lower()):
            return None
    return key_start, text[key_start:k_end]


def _scan_kv_value_end(text: str, pos: int, outer_bdepth: int = 0) -> int:
    """Linear scan of an unquoted KV value; tracks brackets and skips embedded `[REDACTED]` intact."""
    n = len(text)
    i = pos
    bracket_depth = 0
    while i < n:
        ch = text[i]
        if ch == "[":
            if text.startswith(_REDACTED, i):
                i += len(_REDACTED)
                continue
            bracket_depth += 1
            i += 1
            continue
        if ch == "]":
            if bracket_depth > 0:
                bracket_depth -= 1
                i += 1
                continue
            j = i
            while j < n and text[j] == "]":
                j += 1
            if j - i > outer_bdepth and j < n and not _NEXT_HEADER_RE.match(text, j) and text[j:j + 2] not in ('\\"', "\\'") and (
                text[j] == "["
                or ((m_after := _KV_VAL_UNQUOTED_RE.match(text, j)) is not None and m_after.end() > j)
            ):
                i = j
                continue
            break
        m = _KV_VAL_UNQUOTED_RE.match(text, i)
        if not m or m.end() == i:
            break
        i = m.end()
    return i


def _has_kv_sep(text: str) -> bool:
    if "=" in text or ":" in text:
        return True
    low = text.lower()
    return "%3a" in low or "%3d" in low or "%253a" in low or "%253d" in low


def _redact_kv_entries(text: str) -> str:
    if not _has_kv_sep(text):
        return text
    low = text.lower()
    if not any(mark in low for mark in _SECRET_FAST_MARKS):
        return text
    out: list[str] = []
    pos = 0
    outer_bdepth = 0
    n = len(text)
    while pos < n:
        m = _KV_SEP_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        sep_start, end = m.start(), m.end()
        outer_bdepth = _advance_bracket_depth(outer_bdepth, text[pos:end])
        extracted = _extract_key_before_sep(text, sep_start)
        if extracted is None:
            out.append(text[pos:end])
            pos = end
            continue
        key_start, raw_key = extracted
        if key_start < pos or not _is_secret_key(raw_key, text, key_start):
            out.append(text[pos:end])
            pos = end
            continue
        val_open = _match_open_quote(text, end)
        if val_open:
            v_start = end + len(val_open)
            v_end, v_close = _consume_quoted_val(text, v_start, val_open)
            raw_val = text[v_start:v_end]
            after = v_end + len(v_close)
            out.append(text[pos:end])
            if not raw_val or raw_val == _REDACTED:
                out.append(text[end:after])
            else:
                out.append(val_open)
                out.append(_REDACTED)
                out.append(v_close if v_close else val_open)
            pos = after
            continue
        v_end = _scan_kv_value_end(text, end, outer_bdepth=outer_bdepth)
        raw_val = text[end:v_end]
        if not raw_val or raw_val == _REDACTED:
            out.append(text[pos:v_end if v_end > end else end])
            pos = v_end if v_end > end else end
            continue
        out.append(text[pos:end])
        out.append(_REDACTED)
        pos = v_end
    return "".join(out)


def _is_kv_pair_tok(tok: str) -> bool:
    eq = tok.find("=")
    return eq > 0 and any(ch != "=" for ch in tok[eq + 1:])


def _redact_standalone_bearer(text: str) -> str:
    if "Bearer" not in text and "Basic" not in text:
        return text
    out: list[str] = []
    pos = 0
    outer_bdepth = 0
    n = len(text)
    while pos < n:
        m = _STANDALONE_BEARER_PREFIX_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        end = m.end()
        outer_bdepth = _advance_bracket_depth(outer_bdepth, text[pos:end])
        i = end
        saw_extra_open = 0
        while i < n and text[i] == "[" and not text.startswith(_REDACTED, i):
            saw_extra_open += 1
            i += 1
        if text.startswith(_REDACTED, i):
            i += len(_REDACTED)
        else:
            if saw_extra_open:
                out.append(text[pos:end])
                pos = end
                continue
            tm = _BEARER_TOK_RE.match(text, i)
            if not tm or tm.end() - i < 6:
                out.append(text[pos:end])
                pos = end
                continue
            i = tm.end()
        # Use identical continuation rules after raw tokens and [REDACTED] for strict idempotency.
        while i < n:
            ch = text[i]
            if ch == "[":
                t_i = i
                t_open = 0
                while t_i < n and text[t_i] == "[" and not text.startswith(_REDACTED, t_i):
                    t_open += 1
                    t_i += 1
                if text.startswith(_REDACTED, t_i):
                    saw_extra_open = t_open
                    i = t_i + len(_REDACTED)
                    continue
                break
            if ch == "]":
                if saw_extra_open > 0:
                    saw_extra_open -= 1
                    i += 1
                    continue
                j = i
                while j < n and text[j] == "]":
                    j += 1
                if j - i > outer_bdepth:
                    k = j
                    while k < n and text[k] in " \t":
                        k += 1
                    if k < n and not _NEXT_HEADER_RE.match(text, k):
                        if text[k] == "]":
                            i = k
                            continue
                        if text[k] == "[":
                            t_i = k
                            t_open = 0
                            while t_i < n and text[t_i] == "[" and not text.startswith(_REDACTED, t_i):
                                t_open += 1
                                t_i += 1
                            if text.startswith(_REDACTED, t_i):
                                saw_extra_open = t_open
                                i = t_i + len(_REDACTED)
                                continue
                            break
                        tm2 = _BEARER_TOK_RE.match(text, k)
                        if tm2 and not tm2.group(0).startswith("-") and not _is_kv_pair_tok(tm2.group(0)):
                            i = tm2.end()
                            continue
                break
            if ch in " \t":
                k = i
                while k < n and text[k] in " \t":
                    k += 1
                if k < n and not _NEXT_HEADER_RE.match(text, k):
                    if text[k] == "[":
                        t_i = k
                        t_open = 0
                        while t_i < n and text[t_i] == "[" and not text.startswith(_REDACTED, t_i):
                            t_open += 1
                            t_i += 1
                        if text.startswith(_REDACTED, t_i):
                            saw_extra_open = t_open
                            i = t_i + len(_REDACTED)
                            continue
                        break
                    tm2 = _BEARER_TOK_RE.match(text, k)
                    if tm2 and not tm2.group(0).startswith("-") and not _is_kv_pair_tok(tm2.group(0)):
                        i = tm2.end()
                        continue
                break
            tm2 = _BEARER_TOK_RE.match(text, i)
            if tm2:
                i = tm2.end()
                continue
            break
        raw_val = text[end:i]
        out.append(text[pos:end])
        out.append(_REDACTED if raw_val != _REDACTED else raw_val)
        pos = i
    return "".join(out)


def _redact_standalone_hawk(text: str) -> str:
    if "hawk" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _HAWK_PREFIX_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        end = m.end()
        i = end
        saw_redacted = False
        seen_keys: set[str] = set()
        last_val_end = end
        while i < n:
            if text.startswith(_REDACTED, i):
                saw_redacted = True
                i += len(_REDACTED)
                last_val_end = i
            else:
                km = _HAWK_KEY_RE.match(text, i)
                if not km or km.group("key").lower() not in _HAWK_KEYS:
                    break
                key_low = km.group("key").lower()
                v_pos = km.end()
                val_open = _match_open_quote(text, v_pos)
                if val_open:
                    v_end, v_close = _consume_quoted_val(text, v_pos + len(val_open), val_open)
                    i = v_end + len(v_close)
                else:
                    v_end = v_pos
                    while v_end < n and text[v_end] not in " \t\r\n,;&)]}\"'":
                        v_end += 1
                    if v_end == v_pos:
                        break
                    i = v_end
                seen_keys.add(key_low)
                last_val_end = i
            sep_i = i
            while sep_i < n and text[sep_i] in " \t,":
                sep_i += 1
            if sep_i == i:
                break
            i = sep_i
        if "mac" in seen_keys or len(seen_keys) >= 2 or (saw_redacted and seen_keys):
            out.append(text[pos:end])
            out.append(_REDACTED)
            pos = last_val_end
        else:
            out.append(text[pos:end])
            pos = end
    return "".join(out)


def _core_redact_no_redirect(text: str) -> str:
    text = _redact_pem_blocks(text)
    text = _redact_auth_headers(text)
    auth_counts = (text.count("["), text.count("]")) if "]" in text else None
    text = _redact_sigv4_and_webhooks(text)
    text = _redact_url_userinfo(text)
    text = _redact_kv_entries(text)
    text = _CLI_FLAG_RE.sub(lambda m: m.group("flag") + " " + (_REDACTED if m.group("val") != _REDACTED else m.group("val")) if not m.group("val").startswith("-") else m.group(0), text)
    text = _redact_standalone_bearer(text)
    text = _redact_standalone_hawk(text)
    text = _TOKEN_LITERAL_RE.sub(_REDACTED, text)
    if auth_counts is not None and "[REDACTED]]" in text and (text.count("["), text.count("]")) != auth_counts:
        text = _redact_auth_headers(text)
    return text


def _has_redirect_smuggled_at(val: str) -> bool:
    at_pos = val.find("@")
    if at_pos == -1 or "://" in val:
        return False
    prefix = val[:at_pos]
    colon_pos = prefix.find(":")
    if colon_pos != -1:
        lead = prefix[:colon_pos].lower()
        if lead in _BENIGN_AT_PREFIXES:
            return False
        return True
    if _REDACTED in prefix and prefix != _REDACTED:
        return True
    return False


_REDIRECT_STOP = frozenset(" \t\r\n&;#\"'<>),]}")


def _scan_redirect_value_end(text: str, pos: int) -> int:
    n = len(text)
    i = pos
    while i < n:
        if text.startswith(_REDACTED, i):
            i += len(_REDACTED)
            if i >= n or text[i] in _REDIRECT_STOP:
                return i
            continue
        if text[i] in _REDIRECT_STOP:
            break
        i += 1
    return i


def _redact_redirect_params(text: str) -> str:
    if not _has_kv_sep(text):
        return text
    low = text.lower()
    if not any(k in low for k in _REDIRECT_KEYS):
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _KV_SEP_RE.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        sep_start, end = m.start(), m.end()
        extracted = _extract_key_before_sep(text, sep_start)
        if extracted is None or extracted[0] < pos:
            out.append(text[pos:end])
            pos = end
            continue
        _key_start, raw_key = extracted
        norm = _norm_key(raw_key).replace("-", "_")
        if norm not in _REDIRECT_KEYS:
            out.append(text[pos:end])
            pos = end
            continue
        val_open = _match_open_quote(text, end)
        if val_open:
            v_start = end + len(val_open)
            v_end, v_close = _consume_quoted_val(text, v_start, val_open)
            raw_val = text[v_start:v_end]
            after = v_end + len(v_close)
        else:
            v_start = end
            v_end = _scan_redirect_value_end(text, end)
            raw_val = text[v_start:v_end]
            v_close = ""
            after = v_end
        if not raw_val or raw_val == _REDACTED:
            out.append(text[pos:after])
            pos = after
            continue
        redact = _has_redirect_smuggled_at(raw_val)
        if not redact and "%" in raw_val:
            dec1 = unquote(raw_val)
            if dec1 != raw_val:
                if _has_redirect_smuggled_at(dec1) or _core_redact_no_redirect(dec1) != dec1:
                    redact = True
                elif "%" in dec1:
                    dec2 = unquote(dec1)
                    if dec2 != dec1 and (_has_redirect_smuggled_at(dec2) or _core_redact_no_redirect(dec2) != dec2):
                        redact = True
        if redact:
            out.append(text[pos:end])
            if val_open:
                out.append(val_open)
                out.append(_REDACTED)
                out.append(v_close if v_close else val_open)
            else:
                out.append(_REDACTED)
            pos = after
        else:
            out.append(text[pos:after])
            pos = after
    return "".join(out)


def _sanitize_diag(raw: Any, limit: int | None = None) -> str:
    """O(N) idempotent diagnostic sanitizer: strips ANSI/control/BiDi/ZL/ZP sequences and redacts credentials."""
    if not _is_exact_str(raw):
        return ""
    text = raw[:_MAX_SANITIZE_INPUT] if len(raw) > _MAX_SANITIZE_INPUT else raw
    text = _strip_ansi_and_controls(text)
    text = _redact_pem_blocks(text)
    text = _redact_auth_headers(text)
    auth_counts = (text.count("["), text.count("]")) if "]" in text else None
    text = _redact_sigv4_and_webhooks(text)
    text = _redact_url_userinfo(text)
    text = _redact_redirect_params(text)
    text = _redact_kv_entries(text)
    text = _CLI_FLAG_RE.sub(lambda m: m.group("flag") + " " + (_REDACTED if m.group("val") != _REDACTED else m.group("val")) if not m.group("val").startswith("-") else m.group(0), text)
    text = _redact_standalone_bearer(text)
    text = _redact_standalone_hawk(text)
    text = _TOKEN_LITERAL_RE.sub(_REDACTED, text)
    if auth_counts is not None and "[REDACTED]]" in text and (text.count("["), text.count("]")) != auth_counts:
        text = _redact_auth_headers(text)
    if limit is not None and type(limit) is int and limit >= 0 and len(text) > limit:
        cut = limit
        r_start = text.rfind(_REDACTED, 0, cut)
        if r_start != -1 and r_start + len(_REDACTED) > cut:
            cut = r_start
        text = text[:cut]
    return text


def _memo(fn):
    """`fn` with its results kept per pid (None too) for one sample: a raising lookup is not kept and is asked again."""
    seen = {}

    def f(pid):
        if pid not in seen:
            val = fn(pid)
            if len(seen) < _MAX_MEMO_PIDS:
                seen[pid] = val
            return val
        return seen[pid]
    return f


def _label(cmd, pid=None, exe_of=None, name_of=None):
    """A cleaned program name for an unclaimed process, never any text of its command line or environment. With a lookup (`exe_of`, the kernel's
    executable path: the sampler always supplies one) the name is the base name of that path, asked for EVERY command: the first word `ps` prints
    cannot be proven to be argv[0] (an empty or blank argv[0] makes it argv[1] or an environment string, and an argv[0] with a space is cut inside
    its path). When the path is unreadable (the process exited, or its executable was replaced on disk by an upgrade) the
    kernel's short name from `name_of` (libproc `proc_name`: the exec'd file's name, not argv) is used, and `?` when that gives nothing either (a zombie, a gone process, or another user's process: `proc_name` answers only for the sampler's own user, so
    a path another user's process withholds stays `?`). The name is cleaned and, when cleaning leaves nothing (a file name of only control characters), is `?` too: never an empty label.
    The lookup runs after the table read, so a pid reused in between can lend its name to a process that exited: display only, never a signal target
    (system sources cannot be frozen and Freeze re-checks identity with `verify_identity`).
    Without an `exe_of` (fixtures and pure-data callers, which vouch for their own table) it is the base name of the command's first word.
    Adversary M1 and L1 of #875, L1r and L1r' of #872, the r2 Low of #875."""
    if exe_of is not None:
        exe = None
        pid_int = _parse_pid(pid)
        if pid_int is not None:
            try:
                exe = exe_of(pid_int)
            except Exception:  # noqa: BLE001
                exe = None
        name = ""
        if _is_exact_str(exe) and exe and "\x00" not in exe and len(exe) <= _MAX_PATH_LEN:
            name = os.path.basename(exe.rstrip("/"))
        if not name and pid_int is not None and name_of is not None:   # no usable path (none, or the root): the kernel's short name, never argv
            try:
                raw_name = name_of(pid_int)
                name = raw_name if _is_exact_str(raw_name) and len(raw_name) <= _MAX_PATH_LEN else ""
            except Exception:  # noqa: BLE001
                name = ""
        return gh.clean(name, 40) or "?"
    if not _is_exact_str(cmd):
        return "?"
    first = (cmd[:_MAX_CMD_SCAN].split() or [""])[0]
    return gh.clean(os.path.basename(first.rstrip("/")), 40) or "?"


def _build_head(cmd):
    if not _is_exact_str(cmd):
        return None
    scan = cmd[:_MAX_CMD_SCAN]
    heads = gh.argv_head_words(scan)
    for h in sorted(heads & BUILD_HEADS):
        return h
    for m in GRADLE_MARKS:
        if m in scan:
            return "gradle"
    return None


def _clean_flag(val):
    if val is None or type(val) is bool:
        return val
    if _is_exact_str(val):
        cleaned = gh.clean(val, 40)
        return cleaned if cleaned else ("protected" if val else None)
    return "protected" if val else None


def _iter_safe(seq):
    if type(seq) in (list, tuple, set, frozenset):
        return seq
    return ()


def group_sources(table, rss_kb, apps, *, held_pids=(), agent_clis=(), exe_of=None, name_of=None):
    """[{key, kind, id, name, cores, rss_mb, procs, heaviest, heaviest_cores, owner, waiting, bundle_id, protected, excluded, hosts_build}] for every
    source with cores or memory worth keeping, busiest first (at most MAX_SOURCES). `table` is {pid str: (ppid, uid, cores, command)}, `rss_kb`
    {pid: KB}, `apps` the records of `gui_hog.group_apps` (their `member_pids`, `kept_pids` and `build_pids` say which process is whose),
    `held_pids` the pids of waiting `admit` callers, `exe_of` the kernel executable lookup the labels use, `name_of` the kernel's short name tried when that path is unreadable. Reads only: the result is data about processes, never a handle to signal one."""
    if type(table) is not dict:
        return []
    rss_map = rss_kb if type(rss_kb) is dict else {}
    safe_table: dict[str, tuple[str, int, float, str]] = {}
    for raw_pid, row in table.items():
        pid = _pid_key(raw_pid) if _is_exact_str(raw_pid) else ""
        if not pid or type(row) not in (tuple, list) or len(row) < 4:
            continue
        ppid = _pid_key(row[0])
        uid = row[1] if type(row[1]) is int and 0 <= row[1] <= _MAX_PID else 0
        cores = float(row[2]) if _is_exact_fin(row[2]) and row[2] >= 0 else 0.0
        cmd = row[3] if _is_exact_str(row[3]) else ""
        safe_table[pid] = (ppid, uid, cores, cmd)
    if not safe_table:
        return []

    held: set[str] = set()
    if type(held_pids) not in (str, bytes, dict):
        try:
            for p in held_pids:
                pk = _pid_key(p)
                if pk:
                    held.add(pk)
        except TypeError:
            pass
    if exe_of is not None:   # one kernel lookup per process per sample, however many labels ask for it
        exe_of = _memo(exe_of)
        if name_of is not None:
            name_of = _memo(name_of)
    agents: set[str] = set()
    if type(agent_clis) not in (str, bytes, dict):
        try:
            for item in agent_clis:
                if _is_exact_str(item) and item and not _has_bad_unicode(item) and item != "bg":
                    agents.add(item)
        except TypeError:
            pass

    app_of, inbuild, app_by_id = {}, set(), {}
    if type(apps) in (list, tuple):
        for a in apps:
            if type(a) is not dict or "id" not in a:
                continue
            raw_id = a["id"]
            if type(raw_id) is str and raw_id and not _has_bad_unicode(raw_id):
                aid = raw_id
            elif type(raw_id) is int and 0 <= raw_id <= _MAX_PID:
                aid = str(raw_id)
            else:
                continue
            app_by_id[aid] = a
            for p in _iter_safe(a.get("member_pids")):
                pk = _pid_key(p)
                if pk:
                    app_of[pk] = aid
            for p in _iter_safe(a.get("kept_pids")):
                pk = _pid_key(p)
                if pk:
                    app_of[pk] = aid
            for p in _iter_safe(a.get("build_pids")):
                pk = _pid_key(p)
                if pk:
                    inbuild.add(pk)

    def role(pid):
        if pid in app_of:
            return "app"
        cmd = safe_table[pid][3][:_MAX_CMD_SCAN]
        if gh.argv_head_words(cmd) & agents:
            return "agent"
        if pid in held or _build_head(cmd):
            return "build"
        if pid in inbuild and safe_table[pid][0] not in inbuild:
            return "build"   # the top of a terminal or build subtree inside an app
        return None

    memo = {}

    def resolve(pid):
        chain = []
        seen_chain = set()
        cur = pid
        while cur not in memo and cur not in seen_chain and len(chain) < _MAX_HOPS:
            seen_chain.add(cur)
            chain.append(cur)
            par = safe_table[cur][0]
            if par in safe_table and par not in ("0", "1") and par != cur:
                cur = par
            else:
                cur = None
                break
        base = memo.get(cur) if cur is not None else None
        for p in reversed(chain):   # top of the chain first: a child inherits what its parent resolved to
            r = role(p)
            if r == "app":
                key = ("app", app_of[p])
            elif r == "agent":
                key = ("agent", p)
            elif r == "build":
                key = base if base and base[0] == "build" else ("build", p)
            else:
                key = base if base else ("system", _label(safe_table[p][3], p, exe_of, name_of))
            memo[p] = key
            base = key
        return memo[pid]

    groups = {}
    for pid, (_ppid, _uid, cores, cmd) in safe_table.items():
        key = resolve(pid)
        g = groups.setdefault(key, {"cores": 0.0, "rss_kb": 0.0, "procs": 0, "heavy": ("", 0.0), "root": key[1]})
        if math.isfinite(g["cores"] + cores):
            g["cores"] += cores
        kb = rss_map.get(pid, 0)
        if _is_exact_fin(kb) and kb >= 0 and math.isfinite(g["rss_kb"] + float(kb)):
            g["rss_kb"] += float(kb)
        g["procs"] += 1
        if cores >= g["heavy"][1]:
            g["heavy"] = (_label(cmd, pid, exe_of, name_of), cores)

    def owner_of(pid):
        cur, hops, seen = safe_table[pid][0], 0, {pid}
        while cur in safe_table and cur not in seen and hops < _MAX_HOPS:
            seen.add(cur)
            matched = gh.argv_head_words(safe_table[cur][3][:_MAX_CMD_SCAN]) & agents
            if matched:
                return gh.clean(sorted(matched)[0], 40), _parse_pid(cur)
            cur, hops = safe_table[cur][0], hops + 1
        return None, None

    out = []
    for key, g in groups.items():
        kind, ident = key
        waiting = kind == "build" and ident in held
        rec = {"key": f"{kind}:{ident}", "kind": kind, "id": ident, "cores": g["cores"], "rss_mb": g["rss_kb"] / 1024.0, "procs": g["procs"],
               "heaviest": g["heavy"][0], "heaviest_cores": g["heavy"][1], "owner": None, "owner_pid": None, "waiting": waiting,
               "bundle_id": None, "protected": None, "excluded": None, "hosts_build": False}
        if kind == "app":
            a = app_by_id[ident]
            raw_name = a.get("name")
            raw_bid = a.get("bundle_id")
            rec.update(name=gh.clean(raw_name if _is_exact_str(raw_name) else ""),
                       bundle_id=gh.clean(raw_bid if _is_exact_str(raw_bid) else "", 80),
                       protected=_clean_flag(a.get("protected")),
                       excluded=_clean_flag(a.get("excluded")),
                       hosts_build=bool(a.get("hosts_build")),
                       id=ident)
        elif kind == "build":
            cmd_root = safe_table[ident][3]
            head = _build_head(cmd_root) or ("admit" if waiting else None)
            rec["name"] = gh.clean(head or _label(cmd_root, ident, exe_of, name_of), 40)
            if ident in inbuild and not head:
                rec["name"] = "terminal session (" + rec["name"] + ")"
            rec["owner"], rec["owner_pid"] = owner_of(ident)
        elif kind == "agent":
            matched = gh.argv_head_words(safe_table[ident][3][:_MAX_CMD_SCAN]) & agents
            rec["name"] = gh.clean(sorted(matched)[0], 40) if matched else "?"
        else:
            rec["name"] = gh.clean(ident, 40)
        out.append(rec)
    out.sort(key=lambda r: (-r["cores"], r["key"]))
    return out[:MAX_SOURCES]


# ---- the freeze verdict for a source ---------------------------------------------------------------------------------------------------------
def can_freeze(rec, cfg):
    """(True, "") only for an unprotected app that is neither part of a build nor hosts one, while freeze is on. Else (False, why): the reason is a short fixed
    text the dialog shows after "shown only:", so an operator sees why a heavy source has no Freeze button."""
    if type(rec) is not dict:
        return False, "a system process"
    kind = rec.get("kind")
    if not _is_exact_str(kind) or kind != "app":
        return False, {"build": "a build or test job", "agent": "an agent session"}.get(kind if _is_exact_str(kind) else "", "a system process")
    if rec.get("protected"):
        return False, "protected app: never frozen"
    if rec.get("excluded"):
        return False, "part of a build: never frozen"
    if rec.get("hosts_build"):
        return False, "has a terminal or build inside: never frozen"
    if type(cfg) is not dict:
        return False, "freeze is turned off"
    if "freeze" in cfg:
        freeze_cfg = cfg["freeze"]
        if type(freeze_cfg) is not dict:
            return False, "freeze is turned off"
        if "enabled" in freeze_cfg:
            if type(freeze_cfg["enabled"]) is not bool or not freeze_cfg["enabled"]:
                return False, "freeze is turned off"
    return True, ""


# ---- the 5-minute window (the same shape as gui_hog.window_update / window_means) -------------------------------------------------------------
def window_update(gh_state, t, sources, total_cores, cfg):
    """Add this sample to gh_state["srcwin"] (trimmed to window_s) and refresh gh_state["srcmeta"]. A source is stored when it uses `min_row_cores`
    or holds `min_row_rss_mb`, or is a waiting build; the busiest MAX_SOURCES only."""
    if type(gh_state) is not dict or not _is_exact_fin(t) or type(cfg) is not dict:
        return
    tr = cfg.get("trigger")
    if type(tr) is not dict:
        return
    min_cores = tr.get("min_row_cores")
    min_rss = tr.get("min_row_rss_mb")
    window_s = tr.get("window_s")
    if not (_is_exact_fin(min_cores) and _is_exact_fin(min_rss) and _is_exact_fin(window_s) and window_s >= 0):
        return
    t_f = float(t)
    total_f = float(total_cores) if _is_exact_fin(total_cores) and total_cores >= 0 else 0.0
    row = {}
    raw_meta = gh_state.get("srcmeta")
    meta = dict(raw_meta) if type(raw_meta) is dict else {}
    if type(sources) in (list, tuple):
        for s in sources:
            if len(row) >= MAX_SOURCES:
                break
            if type(s) is not dict:
                continue
            s_key = s.get("key")
            s_cores = s.get("cores")
            s_rss = s.get("rss_mb")
            s_waiting = bool(s.get("waiting"))
            if not (_is_exact_str(s_key) and s_key and _is_exact_fin(s_cores) and _is_exact_fin(s_rss)):
                continue
            if s_cores < min_cores and s_rss < min_rss and not s_waiting:
                continue
            clean_key = gh.clean(s_key, 60)
            if not clean_key:
                continue
            s_id = s.get("id")
            clean_id = gh.clean(s_id, 60) if _is_exact_str(s_id) else (str(s_id) if type(s_id) is int and 0 <= s_id <= _MAX_PID else "")
            s_kind = gh.clean(s.get("kind"), 12) if _is_exact_str(s.get("kind")) else "system"
            s_name = gh.clean(s.get("name"), 60) if _is_exact_str(s.get("name")) else clean_key
            s_bid = gh.clean(s.get("bundle_id"), 80) if _is_exact_str(s.get("bundle_id")) else ""
            s_owner = gh.clean(s.get("owner"), 40) if _is_exact_str(s.get("owner")) else ""
            s_owner_pid = _parse_pid(s.get("owner_pid")) or 0
            s_prot = gh.clean(s.get("protected"), 40) if _is_exact_str(s.get("protected")) else ("protected" if s.get("protected") else "")
            s_excl = gh.clean(s.get("excluded"), 40) if _is_exact_str(s.get("excluded")) else ("excluded" if s.get("excluded") else "")
            s_procs = s.get("procs") if type(s.get("procs")) is int and 0 <= s.get("procs") <= _MAX_PROCS else 0
            s_heavy = gh.clean(s.get("heaviest"), 40) if _is_exact_str(s.get("heaviest")) else ""
            s_hc = float(s.get("heaviest_cores")) if _is_exact_fin(s.get("heaviest_cores")) and s.get("heaviest_cores") >= 0 else 0.0
            row[clean_key] = [round(float(s_cores), 2), int(s_rss)]
            meta[clean_key] = {"k": s_kind, "id": clean_id, "n": s_name, "b": s_bid, "o": s_owner, "op": s_owner_pid,
                               "w": s_waiting, "pr": s_prot, "ex": s_excl,
                               "hb": bool(s.get("hosts_build")), "np": s_procs, "hv": s_heavy, "hc": round(s_hc, 2)}
    raw_prev = gh_state.get("srcwin")
    prev = raw_prev if type(raw_prev) is list else []
    keep = [x for x in prev if type(x) is dict and type(x.get("s")) is dict and _is_exact_fin(x.get("t")) and t_f - window_s <= x["t"] <= t_f]
    keep.append({"t": t, "cpu": round(total_f, 2), "s": row})
    if len(keep) > _MAX_WINDOW_SAMPLES:
        keep = keep[-_MAX_WINDOW_SAMPLES:]
    gh_state["srcwin"] = keep
    live = {k for x in keep for k in x["s"] if _is_exact_str(k)}
    gh_state["srcmeta"] = {k: v for k, v in meta.items() if _is_exact_str(k) and k in live and type(v) is dict}


def window_means(gh_state, t, cfg):
    """[{key, kind, id, name, owner, ..., cores_5m, cpu_now, rss_mb, share, present, waiting}] busiest first. `cores_5m` is the mean over the samples in the
    window (a source missing from a sample counts 0), `share` that mean over the mean of the machine's total cores in the same samples (0..1), RSS the latest
    reading (0 for a source that has gone)."""
    if type(gh_state) is not dict or not _is_exact_fin(t) or type(cfg) is not dict:
        return []
    tr = cfg.get("trigger")
    if type(tr) is not dict:
        return []
    window_s = tr.get("window_s")
    if not _is_exact_fin(window_s) or window_s < 0:
        return []
    t_f = float(t)
    raw_win = gh_state.get("srcwin")
    if type(raw_win) is not list:
        return []
    win = [x for x in raw_win
           if type(x) is dict and _is_exact_fin(x.get("t")) and t_f - window_s <= x["t"] <= t_f and type(x.get("s")) is dict]
    if len(win) > _MAX_WINDOW_SAMPLES:
        win.sort(key=lambda x: x["t"])
        win = win[-_MAX_WINDOW_SAMPLES:]
    n = len(win)
    if not n:
        return []
    win.sort(key=lambda x: x["t"])
    latest = win[-1]["s"]
    cpu_sum = 0.0
    for x in win:
        cpu = x.get("cpu")
        if _is_exact_fin(cpu) and cpu >= 0 and math.isfinite(cpu_sum + float(cpu)):
            cpu_sum += float(cpu)
    total = cpu_sum / n
    raw_meta = gh_state.get("srcmeta")
    meta = raw_meta if type(raw_meta) is dict else {}
    sums: dict[str, float] = {}
    last: dict[str, list[Any]] = {}
    for x in win:
        for k, it in x["s"].items():
            if not _is_exact_str(k):
                continue
            if type(it) is list and len(it) >= 2 and _is_exact_fin(it[0]) and _is_exact_fin(it[1]) and it[0] >= 0 and it[1] >= 0:
                prev_sum = sums.get(k, 0.0)
                if math.isfinite(prev_sum + float(it[0])):
                    sums[k] = prev_sum + float(it[0])
                last[k] = it
    out = []
    for k, s in sums.items():
        raw_m = meta.get(k)
        m = raw_m if type(raw_m) is dict else {}
        lat = latest.get(k)
        here = type(lat) is list and len(lat) >= 2 and _is_exact_fin(lat[0]) and _is_exact_fin(lat[1]) and lat[0] >= 0 and lat[1] >= 0
        mean = s / n
        m_kind = m.get("k")
        m_id = m.get("id")
        m_name = m.get("n")
        m_bid = m.get("b")
        m_owner = m.get("o")
        m_prot = m.get("pr")
        m_excl = m.get("ex")
        m_procs = m.get("np")
        m_heavy = m.get("hv")
        m_hc = m.get("hc")
        out.append({"key": gh.clean(k, 60),
                    "kind": gh.clean(m_kind, 12) if _is_exact_str(m_kind) else "system",
                    "id": gh.clean(m_id, 60) if _is_exact_str(m_id) else (str(m_id) if type(m_id) is int and 0 <= m_id <= _MAX_PID else ""),
                    "name": gh.clean(m_name, 60) if _is_exact_str(m_name) else gh.clean(k, 60),
                    "bundle_id": gh.clean(m_bid, 80) if _is_exact_str(m_bid) else "",
                    "owner": (gh.clean(m_owner, 40) or None) if _is_exact_str(m_owner) else None,
                    "owner_pid": _parse_pid(m.get("op")),
                    "waiting": bool(m.get("w")),
                    "protected": (gh.clean(m_prot, 40) or None) if _is_exact_str(m_prot) else ("protected" if m_prot else None),
                    "excluded": (gh.clean(m_excl, 40) or None) if _is_exact_str(m_excl) else ("excluded" if m_excl else None),
                    "hosts_build": bool(m.get("hb")),
                    "procs": m_procs if type(m_procs) is int and 0 <= m_procs <= _MAX_PROCS else 0,
                    "heaviest": gh.clean(m_heavy, 40) if _is_exact_str(m_heavy) else "",
                    "heaviest_cores": float(m_hc) if _is_exact_fin(m_hc) and m_hc >= 0 else 0.0,
                    "cores_5m": mean,
                    "cpu_now": float(lat[0]) if here else 0.0,
                    "rss_mb": int(last[k][1]) if here else 0,
                    "share": (mean / total) if total > 0 else 0.0,
                    "present": bool(here)})
    out.sort(key=lambda r: (-r["cores_5m"], r["key"]))
    return out


def snapshot_rows(means, cfg, limit=10, where=None):
    """The rows the dialog and `gui-hog status` show: gone sources dropped, the busiest first (waiting builds kept even at 0 cores), each with the
    can-freeze verdict. `where` is {pid: short folder name} for a build or agent root (read by the caller from the live process, optional). Returns
    (rows, more)."""
    if type(means) not in (list, tuple) or type(cfg) is not dict:
        return [], 0
    tr = cfg.get("trigger")
    if type(tr) is not dict:
        return [], 0
    min_cores = tr.get("min_row_cores")
    min_rss = tr.get("min_row_rss_mb")
    if not (_is_exact_fin(min_cores) and _is_exact_fin(min_rss)):
        return [], 0
    safe_limit = max(0, min(limit, _MAX_SNAPSHOT_LIMIT)) if type(limit) is int else 10
    where_map = where if type(where) is dict else {}
    rows = []
    for m in means:
        if type(m) is not dict or not m.get("present"):
            continue
        c5m = m.get("cores_5m")
        rss = m.get("rss_mb")
        waiting = bool(m.get("waiting"))
        if not (_is_exact_fin(c5m) and _is_exact_fin(rss)):
            continue
        if c5m >= min_cores or rss >= min_rss or waiting:
            rows.append(m)
    out = []
    for m in rows[:safe_limit]:
        ok, why = can_freeze(m, cfg)
        kind = m.get("kind") if _is_exact_str(m.get("kind")) else "system"
        m_id = m.get("id")
        id_str = m_id if _is_exact_str(m_id) else (str(m_id) if type(m_id) is int and 0 <= m_id <= _MAX_PID else "")
        cpu_now = float(m.get("cpu_now")) if _is_exact_fin(m.get("cpu_now")) and m.get("cpu_now") >= 0 else 0.0
        share = float(m.get("share")) if _is_exact_fin(m.get("share")) and m.get("share") >= 0 else 0.0
        procs = m.get("procs") if type(m.get("procs")) is int and 0 <= m.get("procs") <= _MAX_PROCS else 0
        r = {"key": gh.clean(m.get("key"), 60) if _is_exact_str(m.get("key")) else "",
             "kind": gh.clean(kind, 12),
             "name": gh.clean(m.get("name"), 60) if _is_exact_str(m.get("name")) else "",
             "owner": (gh.clean(m.get("owner"), 40) or None) if _is_exact_str(m.get("owner")) else None,
             "cores_5m": round(float(m["cores_5m"]), 2),
             "cpu_now": round(cpu_now, 2),
             "rss_mb": int(m["rss_mb"]),
             "share": round(share, 3),
             "procs": procs,
             "heaviest": gh.clean(m.get("heaviest"), 40) if _is_exact_str(m.get("heaviest")) else "",
             "waiting": bool(m.get("waiting")),
             "can_freeze": ok,
             "why": why,
             "app_id": id_str if kind == "app" else ""}
        pid = id_str if kind in ("build", "agent") and id_str else None
        if pid is not None:
            raw_where = where_map.get(pid)
            if _is_exact_str(raw_where) and raw_where:
                cleaned_where = gh.clean(_sanitize_diag(raw_where, limit=60), 60)
                if cleaned_where:
                    r["where"] = cleaned_where
        out.append(r)
    return out, max(0, len(rows) - safe_limit)


def _kill_proc_group(proc: subprocess.Popen[bytes]) -> None:
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 1:
        return
    try:
        if hasattr(os, "killpg"):
            os.killpg(pid, 9)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass


def _run_lsof_bounded(argv: list[str], env: dict[str, str], timeout_s: float) -> str | None:
    """Run read-only `lsof` with hard monotonic timeout, bounded stdout, process-group kill, and errors='replace'."""
    deadline = time.monotonic() + timeout_s
    proc: subprocess.Popen[bytes] | None = None
    chunks: list[bytes] = []
    total = 0
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
        stdout = proc.stdout
        if stdout is None:
            return None
        fd = stdout.fileno()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_proc_group(proc)
                return None
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                _kill_proc_group(proc)
                return None
            chunk = os.read(fd, min(16_384, _MAX_LSOF_OUTPUT_BYTES + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_LSOF_OUTPUT_BYTES:
                _kill_proc_group(proc)
                return None
            chunks.append(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _kill_proc_group(proc)
            return None
        proc.wait(timeout=remaining)
    except (OSError, subprocess.SubprocessError, ValueError):
        if proc is not None:
            _kill_proc_group(proc)
        return None
    finally:
        if proc is not None:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=0.5)
            except (OSError, subprocess.SubprocessError):
                _kill_proc_group(proc)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _clean_cwd_tail(raw_path: str) -> str:
    if not raw_path or "\x00" in raw_path or len(raw_path) > _MAX_PATH_LEN:
        return ""
    norm = os.path.normpath(raw_path)
    tail = "/".join(norm.split("/")[-2:])
    return gh.clean(_sanitize_diag(tail, limit=120), 120)


def proc_cwds(pids, timeout=3):
    """{pid str: last two components of its working directory} for a few pids, from ONE `lsof -a -d cwd -Fpn` call (read-only, no arguments of any
    process, no environment). {} when lsof is missing, fails or times out: the folder is a nicety, never a requirement."""
    if type(pids) in (str, bytes, dict) or not _is_exact_fin(timeout) or timeout <= 0:
        return {}
    clean_pids: list[str] = []
    seen_pids: set[str] = set()
    try:
        for p in pids:
            pi = _parse_pid(p)
            if pi is None:
                continue
            ps = str(pi)
            if ps not in seen_pids:
                seen_pids.add(ps)
                clean_pids.append(ps)
                if len(clean_pids) >= _MAX_LSOF_PIDS:
                    break
    except TypeError:
        return {}
    if not clean_pids:
        return {}
    timeout_s = min(float(timeout), _MAX_LSOF_TIMEOUT)
    argv = ["lsof", "-a", "-d", "cwd", "-Fpn", "-p", ",".join(clean_pids)]
    if any(not _is_exact_str(a) or not a or _has_bad_unicode(a) for a in argv):
        return {}
    env = _sanitized_subprocess_env()
    if subprocess.run is _ORIG_SUBPROCESS_RUN:
        raw_out = _run_lsof_bounded(argv, env, timeout_s)
        if raw_out is None:
            return {}
    else:
        try:
            r = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout_s,
                env=env,
                check=False,
                shell=False,
                stdin=subprocess.DEVNULL,
                close_fds=True,
            )
        except (OSError, subprocess.SubprocessError, ValueError):
            return {}
        stdout_val = getattr(r, "stdout", None)
        if _is_exact_str(stdout_val):
            raw_out = stdout_val[:_MAX_LSOF_OUTPUT_BYTES]
        elif type(stdout_val) is bytes:
            raw_out = stdout_val[:_MAX_LSOF_OUTPUT_BYTES].decode("utf-8", errors="replace")
        else:
            return {}
    out: dict[str, str] = {}
    cur: str | None = None
    for ln in raw_out.split("\n")[:_MAX_LSOF_LINES]:
        if ln.endswith("\r"):
            ln = ln[:-1]
        if ln.startswith("p"):
            cand = ln[1:]
            cur = cand if (_ASCII_DIGITS_RE.fullmatch(cand) and cand in seen_pids) else None
        elif ln.startswith("n") and cur is not None and cur not in out:
            cleaned = _clean_cwd_tail(ln[1:])
            if cleaned:
                out[cur] = cleaned
            cur = None
    return out
