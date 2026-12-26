"""gui_hog_savings: what a freeze actually saved, and which apps belong on which list (docs/gui-hog-dialog.md section Q1, operator ruling 2026-11-21).

    hist_add / clean_hist / window_metrics   a ring of system readings (load, compressor, pageins, swap-ins) the sampler keeps while a build is held or an app is frozen
    before_measure / result                  the numbers recorded when an app is frozen, and the `freeze-result` event written when it is resumed
    read_events / read_would_show            the history on disk (events.jsonl, dry-run.jsonl, and their `.1` files)
    suggest / suggest_lines                  `gui-hog suggest`: proposals for `[freeze.auto] skip` and `[freeze.auto] always`, with the evidence; edits nothing

WHAT IS MEASURED, plainly: a SIGSTOP frees no memory. The resident set of a frozen app stays resident until the system compresses or swaps it under
pressure, so `rss_freed_mb` is always 0 here and RSS is recorded only to show what the app holds. What a freeze buys is CPU (the app's cores before the
freeze stop being used) and, indirectly, less pressure on the compressor and the page-in rate. The system numbers are the mean load and the compressor,
page-in and swap-in rates over the freeze window against the same-length window just before it; they are EVIDENCE, not proof: the build that the freeze let
in starts in the second window and adds load of its own, so the load delta can be positive for a freeze that did exactly what it should.

Stdlib only; reads and writes only the small files named here under <state_dir>/gui-hog. Nothing here signals a process.
"""
from __future__ import annotations

import calendar
import errno
import json
import math
import os
import re
import secrets
import stat
import sys
import time
import unicodedata
from pathlib import Path

_BIN_DIR = str(Path(__file__).resolve().parent)
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)
import gui_hog as gh  # noqa: E402

HIST_FILE = "sys-hist.json"
HIST_MAX = 180            # readings kept: one hour at the sampler's 20 s
GAP_S = 120               # two readings further apart than this straddle a sleep or a stall: that pair counts toward no rate
MIN_WINDOW_S, MAX_WINDOW_S, DEFAULT_WINDOW_S = 120, 1800, 600
RATE_KEYS = ("compress_s", "pageins_s", "swapins_s")

_HIST_MAX_BYTES = 65536
_LOG_DEFAULT_CAP = 4 * gh.DRY_RUN_MAX_BYTES
_HARD_READ_CAP = 16 * 1024 * 1024
_MAX_LINES = 100_000
_JSON_MAX_DEPTH = 64
_JSON_MAX_NODES = 20_000
_JSON_MAX_INT_DIGITS = 4300
_READ_CHUNK_BYTES = 65536
_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_READ_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
_WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
_UNSAFE_PATH_CATS = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_POSIX_PATH_TYPE = type(Path("."))
_REDACTED = "[REDACTED]"


# ---- exact type and numeric guards -------------------------------------------------------------------------------------------------------------
def _is_exact_int(x: object) -> bool:
    return type(x) is int


def _is_exact_str(x: object) -> bool:
    return type(x) is str


def _is_finite_num(x: object) -> bool:
    """True only for exact int or float values (rejects bool, subclasses, NaN, inf, and overflowed ints)."""
    if type(x) is float:
        return math.isfinite(x)
    if type(x) is int:
        try:
            return math.isfinite(float(x))
        except OverflowError:
            return False
    return False


def _f(x: object) -> float | None:
    """x as a float, or None unless it is an exact finite int/float."""
    return float(x) if _is_finite_num(x) else None


# ---- path and environment validation -----------------------------------------------------------------------------------------------------------
def validate_path(value: object, *, label: str = "path") -> str:
    """Validate an exact str or Path with no Cc/Cf/Cs/Zl/Zp Unicode characters."""
    if type(value) is str:
        raw = value
    elif type(value) in (Path, _POSIX_PATH_TYPE):
        raw = str(value)
    else:
        raise ValueError(f"{label} must be an exact str or Path")
    if not raw:
        raise ValueError(f"{label} must not be empty")
    for ch in raw:
        if unicodedata.category(ch) in _UNSAFE_PATH_CATS:
            raise ValueError(f"{label} contains forbidden control/format/surrogate/separator character")
    return raw


def validate_home_env() -> str | None:
    """Validate HOME if set in os.environ (requires exact absolute str without Cc/Cf/Cs/Zl/Zp characters)."""
    if "HOME" not in os.environ:
        return None
    home = os.environ["HOME"]
    if type(home) is not str:
        raise ValueError("HOME must be an exact str")
    validated = validate_path(home, label="HOME")
    if not os.path.isabs(validated):
        raise ValueError("HOME must be an absolute path")
    return validated


def _validate_filename(name: object) -> str:
    s = validate_path(name, label="filename")
    if s in (".", "..") or "/" in s or "\\" in s:
        raise ValueError("filename must be a single path component")
    return s


# ---- iterative pre-parse JSON gate -------------------------------------------------------------------------------------------------------------
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_STR_SPECIAL_RE = re.compile(r'["\\\x00-\x1f]')
_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_JSON_WS = frozenset(" \t\r\n")
_JSON_SIMPLE_ESC = frozenset('"\\/bfnrt')
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _scan_json_string(text: str, start: int) -> int:
    """Scan a JSON string starting at opening quote `start`; return index after closing quote. Rejects lone surrogates and raw controls."""
    n = len(text)
    pos = start + 1
    while pos < n:
        m = _STR_SPECIAL_RE.search(text, pos)
        if m is None:
            raise ValueError("unterminated JSON string")
        ch = m.group(0)
        idx = m.start()
        if ch == '"':
            return idx + 1
        if ch != "\\":
            raise ValueError("raw control character in JSON string")
        if idx + 1 >= n:
            raise ValueError("truncated JSON escape")
        esc = text[idx + 1]
        if esc in _JSON_SIMPLE_ESC:
            pos = idx + 2
            continue
        if esc != "u":
            raise ValueError("invalid JSON escape")
        hex_part = text[idx + 2:idx + 6]
        if len(hex_part) != 4 or not all(c in _HEX_DIGITS for c in hex_part):
            raise ValueError("invalid JSON unicode escape")
        cp = int(hex_part, 16)
        if 0xD800 <= cp <= 0xDBFF:
            if idx + 12 > n or text[idx + 6:idx + 8] != "\\u":
                raise ValueError("unpaired high surrogate in JSON string")
            low_part = text[idx + 8:idx + 12]
            if not all(c in _HEX_DIGITS for c in low_part):
                raise ValueError("invalid low surrogate escape in JSON string")
            low_cp = int(low_part, 16)
            if not (0xDC00 <= low_cp <= 0xDFFF):
                raise ValueError("invalid low surrogate range in JSON string")
            pos = idx + 12
        elif 0xDC00 <= cp <= 0xDFFF:
            raise ValueError("unpaired low surrogate in JSON string")
        else:
            pos = idx + 6
    raise ValueError("unterminated JSON string")


def _json_preparse_check(
    text: str,
    *,
    max_depth: int = _JSON_MAX_DEPTH,
    max_nodes: int = _JSON_MAX_NODES,
    max_int_digits: int = _JSON_MAX_INT_DIGITS,
) -> None:
    """Iterative O(N) gate executed before json.loads: enforces depth, node count, int digit limit, float finiteness, and no raw/lone surrogates."""
    if type(text) is not str:
        raise ValueError("JSON input must be an exact str")
    if _SURROGATE_RE.search(text) is not None:
        raise ValueError("surrogate code point in JSON input")
    n = len(text)
    i = 0
    nodes = 0
    stack: list[str] = []
    while i < n:
        ch = text[i]
        if ch in _JSON_WS:
            i += 1
            continue
        if ch == "{":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            stack.append("}")
            if len(stack) > max_depth:
                raise ValueError("JSON depth limit exceeded")
            i += 1
        elif ch == "[":
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            stack.append("]")
            if len(stack) > max_depth:
                raise ValueError("JSON depth limit exceeded")
            i += 1
        elif ch == "}" or ch == "]":
            if not stack or stack[-1] != ch:
                raise ValueError("mismatched JSON delimiter")
            stack.pop()
            i += 1
        elif ch == ":" or ch == ",":
            i += 1
        elif ch == '"':
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            i = _scan_json_string(text, i)
        elif ch == "-" or ("0" <= ch <= "9"):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            m = _NUM_RE.match(text, i)
            if m is None:
                raise ValueError("invalid JSON number")
            tok = m.group(0)
            end = m.end()
            if end < n and (text[end].isdigit() or text[end] in ".eE"):
                raise ValueError("malformed JSON number")
            if "." in tok or "e" in tok or "E" in tok:
                if len(tok) > max_int_digits + 64:
                    raise ValueError("JSON float token too long")
                try:
                    val = float(tok)
                except (ValueError, OverflowError) as exc:
                    raise ValueError("invalid JSON float") from exc
                if not math.isfinite(val):
                    raise ValueError("non-finite JSON float")
            else:
                digits = len(tok) - (1 if tok[0] == "-" else 0)
                if digits > max_int_digits:
                    raise ValueError("JSON integer digit limit exceeded")
            i = end
        elif text.startswith("true", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            i += 4
        elif text.startswith("false", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            i += 5
        elif text.startswith("null", i):
            nodes += 1
            if nodes > max_nodes:
                raise ValueError("JSON node limit exceeded")
            i += 4
        else:
            raise ValueError("unexpected token in JSON input")
    if stack:
        raise ValueError("unclosed JSON container")


def _reject_json_constant(val: str) -> object:
    raise ValueError(f"forbidden JSON constant: {val}")


def _parse_finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError("non-finite JSON float")
    return val


def _strict_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if type(k) is not str:
            raise ValueError("non-string JSON key")
        if k in out:
            raise ValueError("duplicate JSON key")
        out[k] = v
    return out


def _safe_json_loads(text: str) -> object:
    _json_preparse_check(text)
    return json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_finite_float,
        object_pairs_hook=_strict_object_pairs,
    )


# ---- hardened directory-fd I/O -----------------------------------------------------------------------------------------------------------------
def _check_dir_fd(fd: int, *, private: bool = False) -> None:
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode):
        raise OSError(errno.ENOTDIR, "not a directory")
    if info.st_uid != os.getuid():
        raise OSError(errno.EACCES, "directory not owned by current user")
    if private and (info.st_mode & 0o002):
        raise OSError(errno.EACCES, "directory is world-writable")


def _open_dir_fd(path: str, *, private: bool = False) -> int:
    fd = os.open(path, _DIR_OPEN_FLAGS)
    try:
        _check_dir_fd(fd, private=private)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _open_gui_dir_fd(state_dir: object, *, create: bool = False) -> int | None:
    sd = validate_path(state_dir, label="state_dir")
    if create:
        os.makedirs(sd, mode=0o700, exist_ok=True)
    try:
        pfd = _open_dir_fd(sd, private=False)
    except FileNotFoundError:
        if create:
            raise
        return None
    try:
        if create:
            try:
                os.mkdir("gui-hog", 0o700, dir_fd=pfd)
            except FileExistsError:
                pass
        try:
            gfd = os.open("gui-hog", _DIR_OPEN_FLAGS, dir_fd=pfd)
        except FileNotFoundError:
            if create:
                raise
            return None
        try:
            _check_dir_fd(gfd, private=True)
            return gfd
        except BaseException:
            os.close(gfd)
            raise
    finally:
        os.close(pfd)


def _read_bytes_at_fd(dfd: int, name: str, cap: int) -> bytes:
    fname = _validate_filename(name)
    if type(cap) is not int or cap <= 0:
        raise ValueError("cap must be a positive int")
    fd = os.open(fname, _READ_OPEN_FLAGS, dir_fd=dfd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > cap:
            raise OSError(errno.EINVAL, "not a small regular file")
        chunks: list[bytes] = []
        total = 0
        while True:
            want = min(_READ_CHUNK_BYTES, cap - total + 1)
            chunk = os.read(fd, want)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise OSError(errno.EFBIG, "file grew past the cap")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_bytes_at_fd(dfd: int, name: str, payload: bytes, max_bytes: int) -> None:
    fname = _validate_filename(name)
    if len(payload) > max_bytes:
        raise OSError(errno.EFBIG, "payload exceeds max size")
    tmp_name = ""
    fd = -1
    for _ in range(16):
        candidate = f".{fname}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(candidate, _WRITE_OPEN_FLAGS, 0o600, dir_fd=dfd)
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if fd < 0:
        raise OSError(errno.EEXIST, "could not allocate unique temp file")
    try:
        try:
            os.fchmod(fd, 0o600)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError(errno.EINVAL, "temp file is not regular")
            view = memoryview(payload)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, fname, src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp_name = ""
        try:
            os.fsync(dfd)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.EROFS, errno.EBADF):
                raise
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name, dir_fd=dfd)
            except OSError:
                pass


# ---- O(N) idempotent diagnostic sanitizer ------------------------------------------------------------------------------------------------------
# Terminal escape sequences (OSC, DCS/SOS/PM/APC, CSI, charset designators, 2-byte ESC).
_ANSI_SEQ_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[()*+#%][0-9A-Za-z]"
    r"|\x1b[@-Z\\-_]"
)
_LINE_TAB_CTRL_RE = re.compile(r"[\t\n\v\f\r\x85\u2028\u2029]+")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)",
    re.DOTALL,
)
_AUTH_HDR_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:Proxy-)?Authorization(?=[\\'\"]*\s*[:=])",
    re.IGNORECASE,
)
_AUTH_PARAM_NAMES = frozenset({
    "id", "ts", "nonce", "mac", "ext", "hash", "dlg", "app", "payload",
    "username", "realm", "uri", "qop", "nc", "cnonce", "response", "opaque",
    "algorithm", "credential", "signedheaders", "signature",
})
_NON_USERINFO_PREFIXES = frozenset({
    "mailto", "tel", "sms", "urn", "data", "about", "javascript",
    "email", "from", "to", "cc", "bcc", "reply-to", "owner", "author",
    "contact", "maintainer", "assignee", "reviewer", "sender", "recipient",
})
_ASCII_DROP_RE = re.compile(r"[\x00-\x1f\x7f]")
_URL_SCHEME_RE = re.compile(
    r"://|%3[aA]%2[fF]%2[fF]|%253[aA]%252[fF]%252[fF]"
    r"|(?<![A-Za-z0-9:/%])(?://|%2[fF]%2[fF]|%252[fF]%252[fF])"
)
_KV_BOUNDARY = (
    r"(?:(?<![A-Za-z0-9_-])"
    r"|(?<=%23)|(?<=%2523)"
    r"|(?<=%3[fF])|(?<=%253[fF])"
    r"|(?<=%26)|(?<=%2526)"
    r"|(?<=%3[bB])|(?<=%253[bB])"
    r"|(?<=%2[fF])|(?<=%252[fF]))"
)
_ESEP = r"(?:[_-]|%(?:25)?(?:5[fF]|2[dD]))"
_EUS = r"(?:_|%(?:25)?5[fF])"
_SECRET_KEY_ALT = (
    rf"(?:x{_ESEP}amz{_ESEP}(?:credential|signature|security{_ESEP}token)"
    rf"|x{_ESEP}goog{_ESEP}(?:credential|signature)"
    rf"|x{_ESEP}(?:api{_ESEP}key|auth{_ESEP}token|access{_ESEP}token|session{_ESEP}token|csrf{_ESEP}token|xsrf{_ESEP}token|hub{_ESEP}signature(?:{_ESEP}256)?|signature)"
    rf"|aws{_ESEP}(?:access{_ESEP}key{_ESEP}id|secret{_ESEP}access{_ESEP}key|session{_ESEP}token)"
    rf"|(?:access|refresh|id|auth|api|app|bearer|session|csrf|xsrf|bot|slack|github|gh|gitlab|npm|pypi|hf|oauth|service|device|reset|invite|magic|verify|webhook){_ESEP}token"
    rf"|(?:client|api|app|auth|signing|webhook|session|jwt|db|smtp|redis|pg|mysql|mongo|proxy|ldap|bind|admin|user|root|aws|oauth){_ESEP}secret"
    rf"|(?:private|signing|master|encryption|secret|access|auth|api){_ESEP}key(?:{_ESEP}id)?"
    rf"|(?:db|smtp|redis|pg|mysql|mongo|ftp|ssh|proxy|auth|api|app|mail|ldap|bind|admin|user|root|store|trust|key){_ESEP}pass(?:word|wd|phrase)?"
    rf"|password|passwd|pwd|passphrase"
    rf"|apikey|api{_EUS}key|api-key"
    rf"|credentials?|signature|sig"
    rf"|token|secret|jwt|bearer|auth|key"
    rf"|set{_ESEP}cookie|cookie"
    rf"|connect{_ESEP}sid|jsessionid|phpsessid|aspsessionid|session{_ESEP}id|sessionid|session|sid)"
)
_KV_ENTRY_RE = re.compile(
    rf"{_KV_BOUNDARY}(?=[a-z][a-z0-9_%-]{{2}})(?P<key>{_SECRET_KEY_ALT})"
    rf"(?P<kclose>[\\'\"]*)"
    rf"(?P<ws1>[ \t]*)"
    rf"(?P<op>=|%(?:25)?3[dD]|:|%(?:25)?3[aA])"
    rf"(?P<ws2>[ \t]*)",
    re.IGNORECASE,
)
_PCT_DELIM_RE = re.compile(r"%(?:25)?(?:26|23|3[bB]|3[fF])")
_PCT_ENCODED_AT_RE = re.compile(r"%(?:25)?40")
_PCT_ENCODED_SLASH_RE = re.compile(r"%(?:25)?2[fF]")
_PCT_ENCODED_COLON_RE = re.compile(r"%(?:25)?3[aA]")
_AUTH_SCHEME_TOK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<scheme>Bearer|Basic)[ \t]+(?P<val>\[REDACTED\][^\s,;\"'<>]*|[^\s,;\"'<>]+)(?P<tail>(?:[ \t]+[^\s,;\"'<>:=]+)*)",
    re.IGNORECASE,
)
_HAWK_PARAM_NAMES = frozenset({"id", "ts", "nonce", "mac", "ext", "hash", "dlg", "app", "payload"})
_HAWK_RE = re.compile(
    r"(?<![A-Za-z0-9_-])Hawk[ \t]+(?:\[REDACTED\][ \t]*,[ \t]*)?(?=(?:id|ts|nonce|mac|ext|hash|dlg|app|payload)[ \t]*=)",
    re.IGNORECASE,
)
_SLACK_HOOK_RE = re.compile(
    r"hooks\.slack\.com/services/(?P<val>[^\s\"'&;?#<>]+)",
    re.IGNORECASE,
)
_STANDALONE_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"gh[pousr]_[A-Za-z0-9_]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|(?:pk|rk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"
    r"|[A-Z0-9]{12,}/[0-9]{8}/[a-z0-9-]+/[a-z0-9-]+/aws4_request"
    r")",
)
_SAFE_BEARER_WORDS = frozenset({"of", "is", "are", "was", "were", "has", "have", "token", "tokens", "auth", "mode", "usage", "type"})
_COOKIE_HDR_KEYS = frozenset({"cookie", "set-cookie", "set_cookie"})
_KV_WORD_EQ_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*[ \t]*[:=]")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_BARE_STOP_CHARS = frozenset(" \t\r\n,;\"'<>?#{}[]()=/\\")
_URL_SCAN_PLAIN_RE = re.compile(r"[:/@\[\] \t\r\n,;\"'<>?#{}]")
_URL_SCAN_ENC_RE = re.compile(r"[:/@\[\]% \t\r\n,;\"'<>?#{}]")


def _strip_controls(s: str) -> str:
    if s.isascii() and s.isprintable():
        return s
    if not s.isascii() or "\x1b" in s:
        s = _ANSI_SEQ_RE.sub("", s)
    s = _LINE_TAB_CTRL_RE.sub(" ", s)
    if s.isascii():
        return _ASCII_DROP_RE.sub("", s)
    return "".join(
        ch for ch in s
        if unicodedata.category(ch) not in gh._DROP_CATEGORIES and ch not in gh._FILLERS and not gh._smuggler(ch)
    )


def _count_leading_backslashes(s: str, pos: int) -> int:
    bs = 0
    n = len(s)
    while pos + bs < n and s[pos + bs] == "\\":
        bs += 1
    return bs


def _scan_quoted_end(s: str, start: int, bs: int, quote: str) -> tuple[int, int]:
    """Starting just after opening `bs` backslashes + `quote`, return (content_end, after_close)."""
    n = len(s)
    p = start
    while p < n:
        ch = s[p]
        if ch == "\\":
            run = _count_leading_backslashes(s, p)
            if p + run < n and s[p + run] == quote:
                if run == bs:
                    return p, p + run + 1
                p += run + 1
                continue
            p += run
            continue
        if ch == quote and bs == 0:
            return p, p + 1
        p += 1
    return n, n


class _BracketTracker:
    """Monotonic O(N) bracket depth tracker so open-'[' checks never re-scan prefixes."""

    def __init__(self, s: str) -> None:
        self._s = s
        self._enabled = "[" in s
        self._pos = 0
        self._depth = 0

    def has_open(self, pos: int) -> bool:
        if not self._enabled:
            return False
        s = self._s
        i = self._pos
        d = self._depth
        while i < pos:
            ch = s[i]
            if ch == "[":
                d += 1
            elif ch == "]" and d > 0:
                d -= 1
            i += 1
        self._pos = i
        self._depth = d
        return d > 0


def _consume_redacted_trailing_brackets(s: str, p: int, keep_one_close: bool) -> int:
    if not s.startswith(_REDACTED, p):
        return p
    end = p + len(_REDACTED)
    while end < len(s) and s[end] == "]":
        if keep_one_close and (end + 1 == len(s) or s[end + 1] != "]"):
            break
        end += 1
    return end


def _is_next_kv_word(s: str, pos: int, n: int) -> bool:
    wm = _KV_WORD_EQ_RE.match(s, pos)
    if wm is None:
        return False
    word = wm.group(0).rstrip(" \t:=").casefold()
    if word in _AUTH_PARAM_NAMES:
        return False
    if wm.group(0).endswith("=") and (wm.end() >= n or s[wm.end()] in " \t\r\n=,;}]"):
        return False
    return True


def _redact_auth_headers(s: str) -> str:
    n = len(s)
    out: list[str] = []
    cursor = 0
    brackets = _BracketTracker(s)
    while cursor < n:
        m = _AUTH_HDR_RE.search(s, cursor)
        if m is None:
            out.append(s[cursor:])
            break
        out.append(s[cursor:m.start()])
        p = m.end()
        while p < n and s[p] in "\\'\"":
            p += 1
        while p < n and s[p] in " \t":
            p += 1
        if p >= n or s[p] not in ":=":
            out.append(s[m.start():p])
            cursor = p
            continue
        p += 1
        while p < n and s[p] in " \t":
            p += 1
        out.append(s[m.start():p])
        if p >= n:
            cursor = p
            break
        keep_close = brackets.has_open(m.start())
        bs = _count_leading_backslashes(s, p)
        stop_outer_quote = ""
        if p + bs < n and s[p + bs] in "\"'":
            quote = s[p + bs]
            opener_end = p + bs + 1
            out.append(s[p:opener_end])
            _content_end, after_close = _scan_quoted_end(s, opener_end, bs, quote)
            out.append(_REDACTED)
            if after_close > _content_end:
                out.append(s[_content_end:after_close])
            p = after_close
            while p < n and s[p] in " \t":
                p += 1
            if p >= n or s[p] in ";{}" or (bs > 0 and s[p] == quote):
                cursor = after_close
                continue
            if s[p] == ",":
                q = p + 1
                while q < n and s[q] in " \t":
                    q += 1
                im = _IDENT_RE.match(s, q)
                if im is None:
                    cursor = after_close
                    continue
                r = im.end()
                while r < n and s[r] in " \t":
                    r += 1
                if r >= n or s[r] not in ":=" or im.group(0).casefold() not in _AUTH_PARAM_NAMES:
                    cursor = after_close
                    continue
                out.append(s[after_close:q])
                p = q
            else:
                if (keep_close and s[p] == "]") or _is_next_kv_word(s, p, n):
                    cursor = after_close
                    continue
                out.append(s[after_close:p])
            stop_outer_quote = quote if bs > 0 else ""
        val_start = p
        while p < n:
            if s.startswith(_REDACTED, p):
                p = _consume_redacted_trailing_brackets(s, p, keep_close)
                continue
            ch = s[p]
            if ch in ";{}" or (stop_outer_quote and ch == stop_outer_quote):
                break
            if stop_outer_quote and ch == "\\":
                run = _count_leading_backslashes(s, p)
                if p + run < n and s[p + run] == stop_outer_quote:
                    p += run + 1
                    continue
                p += run
                continue
            if ch == "]":
                if keep_close:
                    break
                p += 1
                continue
            if ch == '"' or ch == "'":
                _ce, ac = _scan_quoted_end(s, p + 1, 0, ch)
                p = ac
                continue
            if ch == ",":
                q = p + 1
                while q < n and s[q] in " \t":
                    q += 1
                im = _IDENT_RE.match(s, q)
                if im is not None:
                    r = im.end()
                    while r < n and s[r] in " \t":
                        r += 1
                    if r < n and s[r] in ":=" and im.group(0).casefold() in _AUTH_PARAM_NAMES:
                        p = q
                        continue
                break
            if ch in " \t":
                q = p + 1
                while q < n and s[q] in " \t":
                    q += 1
                if q >= n or s[q] in ";{}" or (stop_outer_quote and s[q] == stop_outer_quote) or _is_next_kv_word(s, q, n):
                    break
                p = q
                continue
            p += 1
        if p > val_start:
            out.append(_REDACTED)
        cursor = p
    return "".join(out)


def _match_enc_tok(s: str, pos: int, pat: re.Pattern[str]) -> int:
    m = pat.match(s, pos)
    return m.end() if m is not None else -1


def _redact_scheme_url_userinfo(s: str) -> str:
    n = len(s)
    out: list[str] = []
    cursor = 0
    scan_plain = _URL_SCAN_PLAIN_RE.search
    scan_enc = _URL_SCAN_ENC_RE.search
    while cursor < n:
        m = _URL_SCHEME_RE.search(s, cursor)
        if m is None:
            out.append(s[cursor:])
            break
        out.append(s[cursor:m.end()])
        start = m.end()
        encoded_mode = "%" in m.group(0)
        scan = scan_enc if encoded_mode else scan_plain
        j = start
        last_at = -1
        first_colon_end = -1
        first_slash = -1
        in_bracket = False
        slash_run = 0
        while j < n:
            sm = scan(s, j)
            if sm is None:
                j = n
                break
            if sm.start() > j:
                slash_run = 0
                j = sm.start()
            if s.startswith("://", j):
                break
            ch = s[j]
            if ch == "[":
                in_bracket = True
                j += 1
                continue
            if ch == "]":
                in_bracket = False
                j += 1
                continue
            if encoded_mode and ch == "%":
                if _PCT_DELIM_RE.match(s, j) is not None:
                    break
                at_end = _match_enc_tok(s, j, _PCT_ENCODED_AT_RE)
                if at_end > 0:
                    if first_slash == -1:
                        last_at = j
                    elif first_colon_end != -1 and first_slash >= first_colon_end:
                        port_seg = s[first_colon_end:first_slash]
                        if not (port_seg and port_seg.isdigit()):
                            last_at = j
                    j = at_end
                    slash_run = 0
                    continue
                sl_end = _match_enc_tok(s, j, _PCT_ENCODED_SLASH_RE)
                if sl_end > 0:
                    if first_slash == -1:
                        first_slash = j
                    if first_colon_end != -1 and slash_run < 4:
                        port_seg = s[first_colon_end:first_slash]
                        if port_seg and port_seg.isdigit():
                            break
                        slash_run += 1
                        j = sl_end
                        continue
                    break
                cl_end = _match_enc_tok(s, j, _PCT_ENCODED_COLON_RE)
                if cl_end > 0:
                    if first_slash == -1 and not in_bracket and first_colon_end == -1:
                        first_colon_end = cl_end
                    j = cl_end
                    continue
                j += 1
                continue
            if ch in " \t\r\n,;\"'<>?#{}":
                break
            if ch == "@":
                if first_slash == -1:
                    last_at = j
                elif first_colon_end != -1 and first_slash >= first_colon_end:
                    port_seg = s[first_colon_end:first_slash]
                    if not (port_seg and port_seg.isdigit()):
                        last_at = j
                slash_run = 0
                j += 1
                continue
            if ch == "/":
                if first_slash == -1:
                    first_slash = j
                if first_colon_end != -1 and slash_run < 4:
                    port_seg = s[first_colon_end:first_slash]
                    if port_seg and port_seg.isdigit():
                        break
                    slash_run += 1
                    j += 1
                    continue
                break
            if ch == ":" and first_slash == -1 and not in_bracket and first_colon_end == -1:
                first_colon_end = j + 1
            slash_run = 0
            j += 1
        if last_at >= start:
            out.append(_REDACTED)
            cursor = last_at
        else:
            advance = first_slash if first_slash >= start else j
            out.append(s[start:advance])
            cursor = advance
    return "".join(out)


def _redact_bare_userinfo(s: str) -> str:
    """Redact bare user:pw@host, user:pw@/, and token@/ without touching emails, org/pkg@1.2.3, or path /@ segments."""
    if "@" not in s or (":" not in s and "@/" not in s):
        return s
    n = len(s)
    replacements: list[tuple[int, int]] = []
    pos = 0
    prev_at = -1
    token_start = -1
    token_colon = -1
    while pos < n:
        at = s.find("@", pos)
        if at < 0:
            break
        pos = at + 1
        if at == 0 or s[at - 1] == "/":
            token_start = -1
            token_colon = -1
            prev_at = at
            continue
        bare_at_slash = at + 1 < n and s[at + 1] == "/"
        # Walk back only as far as prev_at (each character visited at most once: strictly O(N)).
        start = at
        colon = -1
        stopped = False
        while start > 0 and start - 1 > prev_at:
            ch = s[start - 1]
            if ch in _BARE_STOP_CHARS:
                stopped = True
                break
            if ch == ":":
                colon = start - 1
            start -= 1
        if not stopped and prev_at >= 0 and start == prev_at + 1 and token_start >= 0:
            # Same authority token as prev_at (multiple '@', e.g. user:pw@extra@host).
            start = token_start
            if colon < 0:
                colon = token_colon
        else:
            token_start = start
            token_colon = colon
        prev_at = at
        if start >= at:
            continue
        if replacements and start <= replacements[-1][0] and colon >= replacements[-1][0]:
            replacements[-1] = (replacements[-1][0], at)
            continue
        if replacements and start < replacements[-1][1]:
            start = replacements[-1][1]
            if start >= at:
                continue
        seg = s[start:at]
        if seg == _REDACTED and not bare_at_slash:
            continue
        if bare_at_slash:
            if seg != _REDACTED:
                replacements.append((start, at))
            continue
        if colon >= start:
            user_part = s[start:colon]
            if user_part.casefold() in _NON_USERINFO_PREFIXES:
                continue
            if user_part == "" or (user_part.startswith("[") and user_part.endswith("]") and user_part != _REDACTED):
                continue
            if user_part == _REDACTED or ":" in seg:
                replacements.append((start, at))
    if not replacements:
        return s
    out: list[str] = []
    cur = 0
    for a, b in replacements:
        out.append(s[cur:a])
        out.append(_REDACTED)
        cur = b
    out.append(s[cur:])
    return "".join(out)


_KV_VALUE_STOP_RE = re.compile(r"[ \t\r\n,&;#?\"'}\[\]]|%(?:25)?(?:26|23|3[bB]|3[fF])")
_KV_VALUE_STOP_SIMPLE_RE = re.compile(r"[ \t\r\n,&;#?\"'}\[\]]")


def _redact_kv_entries(s: str) -> str:
    if "=" not in s and ":" not in s and "%" not in s:
        return s
    n = len(s)
    out: list[str] = []
    cursor = 0
    brackets = _BracketTracker(s)
    stop_scan = _KV_VALUE_STOP_RE.search if "%" in s else _KV_VALUE_STOP_SIMPLE_RE.search
    has_red = _REDACTED in s
    while cursor < n:
        m = _KV_ENTRY_RE.search(s, cursor)
        if m is None:
            out.append(s[cursor:])
            break
        out.append(s[cursor:m.end()])
        p = m.end()
        if p >= n:
            cursor = p
            break
        op = m.group("op")
        is_eq = op.startswith("=") or op.lower().startswith("%3d") or op.lower().startswith("%253d")
        is_cookie_hdr = not is_eq and m.group("key").casefold() in _COOKIE_HDR_KEYS
        bs = _count_leading_backslashes(s, p)
        if p + bs < n and s[p + bs] in "\"'":
            quote = s[p + bs]
            opener_end = p + bs + 1
            out.append(s[p:opener_end])
            ce, ac = _scan_quoted_end(s, opener_end, bs, quote)
            out.append(_REDACTED)
            if ac > ce:
                out.append(s[ce:ac])
            cursor = ac
            continue
        keep_close = brackets.has_open(m.start())
        val_start = p
        if is_cookie_hdr:
            while p < n:
                if has_red and s.startswith(_REDACTED, p):
                    p = _consume_redacted_trailing_brackets(s, p, keep_close)
                    continue
                ch = s[p]
                if ch in "\r\n\"'}":
                    break
                if ch == "]":
                    if keep_close:
                        break
                    p += 1
                    continue
                p += 1
        else:
            while p < n:
                if has_red and s.startswith(_REDACTED, p):
                    p = _consume_redacted_trailing_brackets(s, p, keep_close)
                    continue
                sm = stop_scan(s, p)
                if sm is None:
                    p = n
                    break
                p = sm.start()
                ch = s[p]
                if ch == "[":
                    if has_red and s.startswith(_REDACTED, p):
                        p = _consume_redacted_trailing_brackets(s, p, keep_close)
                        continue
                    p += 1
                    continue
                if ch == "]":
                    if keep_close:
                        break
                    p += 1
                    continue
                break
        if p > val_start:
            out.append(_REDACTED)
        cursor = p
    return "".join(out)


def _redact_bearer_basic(s: str) -> str:
    def _repl(m: re.Match[str]) -> str:
        scheme = m.group("scheme")
        val = m.group("val")
        tail = m.group("tail")
        if val.startswith(_REDACTED):
            return f"{scheme} {_REDACTED}"
        if scheme.casefold() == "basic":
            looks_secret = len(val) >= 16 or any(c.isdigit() or c in "+/=_" for c in val)
            return f"{scheme} {_REDACTED}{tail}" if looks_secret else m.group(0)
        if val.casefold() in _SAFE_BEARER_WORDS:
            return m.group(0)
        if len(val) >= 6 or any(c.isdigit() for c in val):
            return f"{scheme} {_REDACTED}{tail}"
        return m.group(0)
    return _AUTH_SCHEME_TOK_RE.sub(_repl, s)


def _redact_hawk_tokens(s: str) -> str:
    if "=" not in s or "hawk" not in s.lower():
        return s
    n = len(s)
    out: list[str] = []
    cursor = 0
    brackets = _BracketTracker(s)
    while cursor < n:
        m = _HAWK_RE.search(s, cursor)
        if m is None:
            out.append(s[cursor:])
            break
        prefix_end = m.start() + 4
        while prefix_end < m.end() and s[prefix_end] in " \t":
            prefix_end += 1
        out.append(s[cursor:prefix_end])
        p = m.end()
        keep_close = brackets.has_open(m.start())
        while p < n:
            im = _IDENT_RE.match(s, p)
            if im is None or im.group(0).casefold() not in _HAWK_PARAM_NAMES:
                break
            q = im.end()
            while q < n and s[q] in " \t":
                q += 1
            if q >= n or s[q] != "=":
                break
            p = q + 1
            while p < n and s[p] in " \t":
                p += 1
            if p < n:
                bs = _count_leading_backslashes(s, p)
                if p + bs < n and s[p + bs] in "\"'":
                    _, p = _scan_quoted_end(s, p + bs + 1, bs, s[p + bs])
                else:
                    while p < n and s[p] not in " \t\r\n,;}\"'":
                        if s[p] == "]" and keep_close:
                            break
                        p += 1
            q = p
            while q < n and s[q] in " \t":
                q += 1
            if q < n and s[q] == ",":
                r = q + 1
                while r < n and s[r] in " \t":
                    r += 1
                nm = _IDENT_RE.match(s, r)
                if nm is not None and nm.group(0).casefold() in _HAWK_PARAM_NAMES:
                    u = nm.end()
                    while u < n and s[u] in " \t":
                        u += 1
                    if u < n and s[u] == "=":
                        p = r
                        continue
            break
        out.append(_REDACTED)
        cursor = p
    return "".join(out)


def _redact_slack_hooks(s: str) -> str:
    out: list[str] = []
    cursor = 0
    brackets = _BracketTracker(s)
    for m in _SLACK_HOOK_RE.finditer(s):
        out.append(s[cursor:m.start("val")])
        val = m.group("val")
        keep_close = brackets.has_open(m.start())
        end = len(val)
        if val.startswith(_REDACTED):
            i = len(_REDACTED)
            while i < end and val[i] == "]":
                if keep_close and i + 1 == end:
                    break
                i += 1
            out.append(_REDACTED)
            out.append(val[i:])
        elif keep_close and val.endswith("]"):
            out.append(_REDACTED)
            out.append("]")
        else:
            out.append(_REDACTED)
        cursor = m.end("val")
    out.append(s[cursor:])
    return "".join(out)


def sanitize_diagnostic(text: object, limit: int | None = None) -> str:
    """O(N) idempotent sanitizer removing ANSI/control/BiDi/line-separator chars and redacting secrets/URL creds."""
    raw = "" if text is None else str(text)
    s = _strip_controls(raw)
    s = _PEM_RE.sub(_REDACTED, s)
    s = _redact_auth_headers(s)
    s = _redact_hawk_tokens(s)
    s = _redact_scheme_url_userinfo(s)
    s = _redact_bare_userinfo(s)
    s = _redact_kv_entries(s)
    s = _redact_bearer_basic(s)
    s = _redact_slack_hooks(s)
    s = _STANDALONE_SECRET_RE.sub(_REDACTED, s)
    if limit is not None:
        if not _is_exact_int(limit) or limit < 0:
            raise ValueError("limit must be a non-negative int")
        if len(s) > limit:
            cut = limit
            while cut > 0 and gh._markish(s[cut]):
                cut -= 1
            s = s[:cut] + "…"
    return s


# ---- the ring of system readings --------------------------------------------------------------------------------------------------------------
def hist_add(ring, t, load1, mem):
    """Append one reading [t, load1, compress, pageins, swapins] (a counter is cumulative; None when it could not be read) and keep the last HIST_MAX.
    A time that does not move forward is ignored (a clock set back must not reorder the ring)."""
    if type(ring) is not list or not _is_finite_num(t):
        return
    t_f = round(float(t), 1)
    if not math.isfinite(t_f):
        return
    if ring:
        last = ring[-1]
        if type(last) is list and last and _is_finite_num(last[0]) and float(last[0]) >= float(t):
            return
        if type(last) is list and last and _is_finite_num(last[0]) and float(last[0]) >= t_f:
            return
    mem_d = mem if type(mem) is dict else {}
    ring.append([t_f, _f(load1), _f(mem_d.get("compress")), _f(mem_d.get("pageins")), _f(mem_d.get("swapins"))])
    del ring[:-HIST_MAX]


def clean_hist(raw):
    """The valid rows of a ring read from disk (data: any wrong shape is dropped, the time must increase)."""
    out = []
    for r in raw if type(raw) is list else []:
        if type(r) is list and len(r) == 5 and _is_finite_num(r[0]) and all(x is None or _is_finite_num(x) for x in r[1:]):
            t_f = float(r[0])
            if not out or t_f > out[-1][0]:
                out.append([t_f] + [None if x is None else float(x) for x in r[1:]])
    return out[-HIST_MAX:]


def write_hist(state_dir, ring):
    if type(ring) is not list:
        raise ValueError("ring must be a list")
    rows = clean_hist(ring)
    payload = json.dumps({"v": 1, "rows": rows}, separators=(",", ":"), allow_nan=False).encode("utf-8")
    dfd = _open_gui_dir_fd(state_dir, create=True)
    if dfd is None:
        raise OSError(errno.ENOENT, "gui-hog directory unavailable")
    try:
        _atomic_write_bytes_at_fd(dfd, HIST_FILE, payload, _HIST_MAX_BYTES)
    finally:
        os.close(dfd)


def read_hist(state_dir):
    try:
        dfd = _open_gui_dir_fd(state_dir, create=False)
        if dfd is None:
            return []
        try:
            text = _read_bytes_at_fd(dfd, HIST_FILE, _HIST_MAX_BYTES).decode("utf-8", "strict")
        finally:
            os.close(dfd)
        obj = _safe_json_loads(text)
        if type(obj) is dict and _is_exact_int(obj.get("v")) and obj.get("v") == 1:
            return clean_hist(obj.get("rows"))
        return []
    except (OSError, ValueError, TypeError, OverflowError, RecursionError, UnicodeDecodeError):
        return []


def window_metrics(ring, a, b):
    """{n, span_s, load, compress_s, pageins_s, swapins_s} over the readings with a <= t <= b, or None without any. `load` is the mean 1-minute load;
    a rate is the counter's rise over the time of the consecutive pairs that are at most GAP_S apart (None for a counter that was unreadable, went
    backwards, or has no such pair). The numbers are read as they are: nothing is smoothed or filled in."""
    if type(ring) is not list or not _is_finite_num(a) or not _is_finite_num(b):
        return None
    a_f, b_f = float(a), float(b)
    if a_f > b_f:
        return None
    rows = []
    for r in ring:
        if type(r) is list and len(r) == 5 and _is_finite_num(r[0]) and all(x is None or _is_finite_num(x) for x in r[1:]):
            t_f = float(r[0])
            if a_f <= t_f <= b_f:
                rows.append([t_f] + [None if x is None else float(x) for x in r[1:]])
    if not rows:
        return None
    span = rows[-1][0] - rows[0][0]
    span_s = int(span) if math.isfinite(span) else 0
    loads = [r[1] for r in rows if r[1] is not None]
    load_mean = None
    if loads:
        mean_val = math.fsum(loads) / len(loads)
        if math.isfinite(mean_val):
            load_mean = round(mean_val, 2)
    out = {"n": len(rows), "span_s": span_s, "load": load_mean}
    for i, key in enumerate(RATE_KEYS, start=2):
        num = den = 0.0
        for p, q in zip(rows, rows[1:], strict=False):
            dt = q[0] - p[0]
            if math.isfinite(dt) and 0 < dt <= GAP_S and p[i] is not None and q[i] is not None and q[i] >= p[i]:
                inc = q[i] - p[i]
                next_num = num + inc
                next_den = den + dt
                if math.isfinite(inc) and math.isfinite(next_num) and math.isfinite(next_den):
                    num, den = next_num, next_den
        rate = (num / den) if den > 0 else None
        out[key] = round(rate, 1) if rate is not None and math.isfinite(rate) else None
    return out


# ---- the numbers recorded at a freeze and at its resume ---------------------------------------------------------------------------------------
def window_for(planned_s):
    """The length of the window before a freeze: the freeze's own planned length (10 minutes when it is indefinite), 2 to 30 minutes."""
    val = float(planned_s) if _is_finite_num(planned_s) and float(planned_s) > 0 else DEFAULT_WINDOW_S
    return int(min(MAX_WINDOW_S, max(MIN_WINDOW_S, val)))


def before_measure(ring, now, planned_s, cores, rss_mb):
    """What `freeze` stores in the entry: the app's freeable cores and RSS just before the signal, and the system window just before it."""
    if not _is_finite_num(now) or not _is_finite_num(cores) or not _is_finite_num(rss_mb):
        raise ValueError("now, cores, and rss_mb must be exact finite numbers")
    w = window_for(planned_s)
    now_f = float(now)
    lo = now_f - w
    sys_win = window_metrics(ring, lo, now_f) if math.isfinite(lo) else None
    return {"w": w, "cores": round(max(0.0, float(cores)), 2), "rss_mb": int(max(0.0, float(rss_mb))), "sys": sys_win}


def norm_measure(m):
    """The validated `measure` of a stored entry, or None (frozen.json is data)."""
    try:
        if type(m) is not dict or not _is_finite_num(m.get("w")) or not _is_finite_num(m.get("cores")) or not _is_finite_num(m.get("rss_mb")):
            return None
        s = m.get("sys")
        if type(s) is dict:
            s = {k: (s[k] if _is_finite_num(s.get(k)) else None) for k in ("n", "span_s", "load") + RATE_KEYS}
        else:
            s = None
        return {"w": int(min(MAX_WINDOW_S, max(0.0, float(m["w"])))), "cores": round(float(m["cores"]), 2), "rss_mb": int(float(m["rss_mb"])), "sys": s}
    except (TypeError, ValueError, OverflowError):
        return None


def result(entry, ring, now):
    """The `freeze-result` event body for a resumed entry that carries a `measure`. `delta` is during minus before for every figure present in both."""
    if type(entry) is not dict or not _is_finite_num(now) or not _is_finite_num(entry.get("frozen_at")):
        raise ValueError("entry and now must be valid")
    m = entry.get("measure")
    app = entry.get("app")
    if type(m) is not dict or type(app) is not dict or not _is_finite_num(m.get("w")) or not _is_finite_num(m.get("cores")) or not _is_finite_num(m.get("rss_mb")):
        raise ValueError("entry measure/app malformed")
    frozen_at = float(entry["frozen_at"])
    now_f = float(now)
    during = window_metrics(ring, frozen_at, now_f)
    before = m.get("sys") if type(m.get("sys")) is dict else None
    delta = {}
    if before and during:
        for k in ("load",) + RATE_KEYS:
            bv, dv = before.get(k), during.get(k)
            if _is_finite_num(bv) and _is_finite_num(dv):
                diff = round(float(dv) - float(bv), 2)
                if math.isfinite(diff):
                    delta[k] = diff
    held_raw = now_f - frozen_at
    held_s = int(max(0.0, held_raw)) if math.isfinite(held_raw) else 0
    return {"entry": entry["id"], "app": app, "bundle_id": app.get("bundle_id", ""), "mode": entry["mode"], "froze_by": entry["by"],
            "held_s": held_s, "window_s": m["w"], "cores_before": m["cores"], "rss_mb": m["rss_mb"],
            "cores_freed_est": m["cores"], "rss_freed_mb": 0, "before": before, "during": during, "delta": delta}


# ---- the history on disk ----------------------------------------------------------------------------------------------------------------------
def _lines(path, cap=_LOG_DEFAULT_CAP):
    try:
        raw_path = validate_path(path, label="log_path")
        p = Path(raw_path)
        parent = validate_path(p.parent, label="log_dir")
        fname = _validate_filename(p.name)
        if type(cap) is not int or cap <= 0:
            raise ValueError("cap must be a positive int")
        read_cap = min(cap, _HARD_READ_CAP)
        dfd = _open_dir_fd(parent, private=True)
    except (OSError, ValueError):
        return
    try:
        seen_lines = 0
        for f in (fname + ".1", fname):
            try:
                data = _read_bytes_at_fd(dfd, f, read_cap)
            except OSError:
                continue
            for raw_ln in data.splitlines():
                seen_lines += 1
                if seen_lines > _MAX_LINES:
                    return
                try:
                    ln = raw_ln.decode("utf-8", "strict")
                    r = _safe_json_loads(ln)
                except (UnicodeDecodeError, ValueError, TypeError, OverflowError, RecursionError):
                    continue
                if type(r) is dict and _is_exact_str(r.get("t")):
                    try:
                        r["_t"] = calendar.timegm(time.strptime(r["t"], "%Y-%m-%dT%H:%M:%SZ"))
                    except (ValueError, OverflowError):
                        continue
                    yield r
    finally:
        os.close(dfd)


def _cutoff(days, now):
    if not _is_finite_num(days) or not _is_finite_num(now) or float(days) < 0:
        return None
    cut = float(now) - float(days) * 86400.0
    return cut if math.isfinite(cut) else None


def read_events(state_dir, days, now, event="freeze-result"):
    """The `event` lines of events.jsonl (and its `.1`) from the last `days` days, oldest first."""
    cutoff = _cutoff(days, now)
    if cutoff is None or not _is_exact_str(event):
        return []
    try:
        sd = validate_path(state_dir, label="state_dir")
    except ValueError:
        return []
    return [r for r in _lines(gh.events_path(sd)) if r.get("event") == event and r["_t"] >= cutoff]


def read_would_show(state_dir, days, now):
    """The `would-show` lines of dry-run.jsonl (and its `.1`) from the last `days` days: what the dialog was about to list, with each app's cores and RSS."""
    cutoff = _cutoff(days, now)
    if cutoff is None:
        return []
    try:
        sd = validate_path(state_dir, label="state_dir")
    except ValueError:
        return []
    return [r for r in _lines(gh.dry_run_path(sd)) if r.get("event") == "would-show" and r["_t"] >= cutoff]


# ---- suggestions --------------------------------------------------------------------------------------------------------------------------------
def _safe_median(vals: list[float]) -> float | None:
    if not vals:
        return None
    sv = sorted(vals)
    n = len(sv)
    mid = n // 2
    med = sv[mid] if n % 2 else (sv[mid - 1] / 2.0 + sv[mid] / 2.0)
    return med if math.isfinite(med) else None


def _stats(vals):
    if type(vals) is not list:
        return None
    clean_vals = [float(v) for v in vals if _is_finite_num(v)]
    if not clean_vals:
        return None
    med = _safe_median(clean_vals)
    mx = max(clean_vals)
    if med is None or not math.isfinite(mx):
        return None
    return {"n": len(clean_vals), "median": round(med, 2), "max": round(mx, 2)}


def collect(results, shows):
    """{bundle id (casefolded): {name, freezes: [cores_before], rss: [..], held: [..], load_delta: [..], shows: [cores_5m], show_rss: [..], hosts_build: n}}."""
    per = {}

    def slot(bid, name):
        clean_bid = sanitize_diagnostic(bid, 80)   # a hand-edited events file must not put terminal text or secrets into the output
        if not clean_bid:
            return None
        clean_name = sanitize_diagnostic(name, 60) if _is_exact_str(name) else ""
        return per.setdefault(
            clean_bid.casefold(),
            {"bundle_id": clean_bid, "name": clean_name or clean_bid, "freezes": [], "rss": [], "held": [], "load_delta": [],
             "shows": [], "show_rss": [], "hosts_build": 0},
        )

    for r in results if type(results) is list else []:
        if type(r) is not dict:
            continue
        bid = r.get("bundle_id")
        if not _is_exact_str(bid) or not bid or not _is_finite_num(r.get("cores_before")) or not _is_finite_num(r.get("held_s")) or float(r["held_s"]) < 60:
            continue   # a freeze held under a minute (an immediate Resume, a rollback) says nothing about what it saves
        app = r.get("app")
        app_name = app.get("name") if type(app) is dict else ""
        s = slot(bid, app_name)
        if s is None:
            continue
        s["freezes"].append(float(r["cores_before"]))
        rss_val = r.get("rss_mb")
        s["rss"].append(float(rss_val) if _is_finite_num(rss_val) and float(rss_val) >= 0 else 0.0)
        s["held"].append(float(r["held_s"]))
        d = r.get("delta") if type(r.get("delta")) is dict else {}
        if _is_finite_num(d.get("load")):
            s["load_delta"].append(float(d["load"]))
    for line in shows if type(shows) is list else []:
        if type(line) is not dict:
            continue
        apps = line.get("apps")
        for a in apps if type(apps) is list else []:
            if type(a) is dict and _is_exact_str(a.get("bundle_id")) and a["bundle_id"] and _is_finite_num(a.get("cores_5m")):
                s = slot(a["bundle_id"], a.get("name"))
                if s is None:
                    continue
                s["shows"].append(float(a["cores_5m"]))
                rss_val = a.get("rss_mb")
                s["show_rss"].append(float(rss_val) if _is_finite_num(rss_val) and float(rss_val) >= 0 else 0.0)
                hb = a.get("hosts_build")
                s["hosts_build"] += 1 if (hb is True or (_is_exact_int(hb) and hb > 0)) else 0
    return per


def suggest(cfg, results, shows, my_uid=None):
    """The proposals, from the history and the config. Nothing is edited. Returns {"never_auto": [...], "always": [...], "notes": [...], "apps": {...}}:
    each proposal is {bundle_id, name, why, evidence: [text, ...]}.

    never-auto (`[freeze.auto] skip`) when the app is not on it already and EITHER freezing it breaks something we depend on (the config's
    `[freeze.depends]`: the Beeper MCP port, the CodexBar quota feeder), OR at least `min_events` measured freezes (or dialog sightings, when it was
    never frozen) show a median under `negligible_cores`.
    always (`[freeze.auto] always`) when it is on neither list, nothing we know depends on it, it never hosted a build and is not protected, and
    at least `min_events` freezes (or sightings) show a median of `large_cores` or more."""
    if type(cfg) is not dict:
        raise ValueError("cfg must be a dict")
    sg = cfg.get("suggest") if type(cfg.get("suggest")) is dict else {}

    def num(key, default, kind, lo):   # a bad `[suggest]` value falls back to its default instead of raising (adversary N4 of #872)
        v = sg.get(key, default)
        if not _is_finite_num(v) or float(v) < lo:
            return default
        return kind(v)

    min_n, neg, large = num("min_events", 3, int, 1), num("negligible_cores", 0.10, float, 0.0), num("large_cores", 0.50, float, 0.0)
    fz = cfg.get("freeze") if type(cfg.get("freeze")) is dict else {}
    au = fz.get("auto") if type(fz.get("auto")) is dict else {}
    skip = {sanitize_diagnostic(x, 80).casefold() for x in (au.get("skip") if type(au.get("skip")) is list else []) if _is_exact_str(x) and x.strip()}
    always = {sanitize_diagnostic(x, 80).casefold() for x in (au.get("always") if type(au.get("always")) is list else []) if _is_exact_str(x) and x.strip()}
    raw_deps = fz.get("depends") if type(fz.get("depends")) is dict else {}
    deps = {}
    for k, v in raw_deps.items():
        if _is_exact_str(k) and k.strip() and type(v) is list:
            ck = sanitize_diagnostic(k, 80).casefold()
            if ck:
                deps[ck] = [sanitize_diagnostic(item, 120) for item in v if _is_exact_str(item) and item.strip()]
    per = collect(results, shows)
    if my_uid is None:
        uid = os.getuid()
    elif _is_exact_int(my_uid) and my_uid >= 0:
        uid = my_uid
    else:
        raise ValueError("my_uid must be a non-negative int")
    never, alw, notes, apps = [], [], [], {}
    for key in sorted(set(per) | set(deps) | skip | always):
        s = per.get(key, {"bundle_id": key, "name": key, "freezes": [], "rss": [], "held": [], "load_delta": [], "shows": [], "show_rss": [], "hosts_build": 0})
        bid, name = sanitize_diagnostic(s["bundle_id"], 80), sanitize_diagnostic(s["name"], 60)
        measured, seen = _stats(s["freezes"]), _stats(s["shows"])
        basis, label = (measured, "measured freezes") if measured and measured["n"] >= min_n else ((seen, "dialog sightings") if seen and seen["n"] >= min_n else (None, ""))
        ev = []
        if measured:
            rss_med = _safe_median(s["rss"]) or 0.0
            ld_med = _safe_median(s["load_delta"]) if s["load_delta"] else None
            ev.append(
                f"{measured['n']} freezes: cores before the freeze median {measured['median']:.2f}, max {measured['max']:.2f}; RSS median "
                f"{rss_med:.0f} MB (a freeze frees none of it)"
                + (f"; load during minus before: median {ld_med:+.2f}" if ld_med is not None else "")
            )
        if seen:
            ev.append(f"{seen['n']} dialog sightings: cores (5-min mean) median {seen['median']:.2f}, max {seen['max']:.2f}")
        apps[bid] = {"name": name, "freezes": measured, "sightings": seen, "hosts_build": s["hosts_build"], "depends": deps.get(key, [])}
        if gh.protect_reason(bid, None, None, uid, uid, cfg):
            if key in always:
                notes.append(f"{bid} is protected: it is ignored on the always-freeze list")
            continue
        dep = deps.get(key) or []
        if key in always and key in skip:
            notes.append(f"{bid} is on the always-freeze list but also on the never-auto list (that wins)")
        elif key in always and dep:
            notes.append(f"{bid} is on the always-freeze list but something depends on it ({'; '.join(dep)})")
        if key not in skip:
            if dep:
                never.append({"bundle_id": bid, "name": name, "why": "freezing it breaks something we depend on", "evidence": [*dep, *ev]})
            elif basis and basis["median"] < neg:
                never.append({"bundle_id": bid, "name": name, "why": f"negligible savings (median under {neg:g} cores over {basis['n']} {label})",
                                          "evidence": ev})
        if key not in always and key not in skip and not dep and not s["hosts_build"] and basis and basis["median"] >= large:
            alw.append({"bundle_id": bid, "name": name, "why": f"large savings (median {basis['median']:.2f} cores over {basis['n']} {label}) "
                                  "and nothing known depends on it", "evidence": ev})
    return {"never_auto": never, "always": alw, "notes": notes, "apps": apps}


def suggest_lines(sug, days):
    """The text `gui-hog suggest` prints. It states every figure's source and ends by saying nothing was edited."""
    if type(sug) is not dict:
        raise ValueError("sug must be a dict")
    days_n = int(days) if _is_finite_num(days) and float(days) >= 0 else 0
    lines = [f"gui-hog suggest: history of the last {days_n} days (events.jsonl freeze-result lines, dry-run.jsonl would-show lines)"]
    for title, key, target in (("Propose for the never-auto list ([freeze.auto] skip)", "never_auto", "skip"),
                               ("Propose for the always-freeze list ([freeze.auto] always)", "always", "always")):
        raw_rows = sug.get(key)
        rows = raw_rows if type(raw_rows) is list else []
        lines.append(f"{title}: " + ("none" if not rows else ""))
        for r in rows:
            if type(r) is not dict:
                continue
            bid = sanitize_diagnostic(r.get("bundle_id", ""), 80)
            name = sanitize_diagnostic(r.get("name", ""), 60)
            why = sanitize_diagnostic(r.get("why", ""), 240)
            lines.append(f"  {bid}  ({name}): {why}")
            ev = r.get("evidence") if type(r.get("evidence")) is list else []
            lines.extend(f"      {sanitize_diagnostic(e, 240)}" for e in ev)
            lines.append(f"      to adopt, add \"{bid}\" to {target} in config/gui-hog.toml")
    raw_notes = sug.get("notes")
    for n in raw_notes if type(raw_notes) is list else []:
        lines.append(f"note: {sanitize_diagnostic(n, 240)}")
    if not sug.get("apps"):
        lines.append("no history yet: freezes write `freeze-result` events, the dialog's would-show lines carry app cores; both fill as it runs")
    lines.append("Nothing was edited. A SIGSTOP frees CPU, not memory; RSS above is what the app holds, not what a freeze returns.")
    return lines
