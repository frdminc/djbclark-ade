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

_REDACTED = "[REDACTED]"
_OPEN_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_MARKER_MAX_BYTES = 4096

_FORBIDDEN_INPUT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff\ufeff]"
)

# ---------- diagnostic sanitization (shared lib/ade_diag_redact.py) ----------

_RESOLVED_FILE = Path(__file__).resolve()
_LIB_DIR = str(_RESOLVED_FILE.parents[2] / "lib") if len(_RESOLVED_FILE.parents) > 2 else ""

_FALLBACK_MAX_RAW_CHARS = 65_536
_FALLBACK_PLACEHOLDERS = frozenset({"", "...", "[redacted]", "<redacted>", "***", "none", "null", "true", "false"})
_FALLBACK_KV_STOP = frozenset(" \t\r\n,;\"'}]&)")
_FALLBACK_BEARER_STOP = frozenset(" \t\r\n\"'\\,;})]")
_FALLBACK_ESC_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x9c\x1b\r\n]*(?:\x07|\x9c|\x1b\\|(?=[\r\n\x1b])|$)"
    r"|\x1b[PX^_][^\x1b\x9c\r\n]*(?:\x1b\\|\x9c|(?=[\r\n\x1b])|$)"
    r"|\x1b\$(?:[()*+][ -~]|[@AB])"
    r"|\x1b[()*+\-./][ -~]"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c\x1b\r\n]*(?:\x9c|\x07|\x1b\\|(?=[\r\n\x1b])|$)"
    r"|[\x90\x98\x9e\x9f][^\x9c\x1b\r\n]*(?:\x9c|\x1b\\|(?=[\r\n\x1b])|$)"
)
_FALLBACK_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_FALLBACK_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e\u200b-\u200f"
    r"\u202a-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]+"
)
_FALLBACK_URL_USERINFO_RE = re.compile(
    r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,15}://)[^/\s@]+@"
)
_FALLBACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"sk-(?:proj|svcacct|admin|ant|or-v1|live|test)-[A-Za-z0-9_-]{12,}"
    r"|sk-(?!redacted\b)[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]{20,}|GOCSPX-[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])|xox[baprs]-[0-9A-Za-z-]{10,}"
    r"|(?:rk|pk|sk)_(?:live|test)_[0-9A-Za-z]{16,}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{20,}"
    r")",
    re.ASCII,
)
_FALLBACK_BEARER_HEAD_RE = re.compile(r"(?<![A-Za-z0-9_-])Bearer[ \t\n]+", re.IGNORECASE)
_FALLBACK_KV_HEAD_RE = re.compile(
    r"(?<![A-Za-z0-9])(?=[acdprstwx])(?:api[-_]?key|access[-_]?key|secret[-_]?key|client[-_]?secret|private[-_]?key"
    r"|auth[-_]?token|refresh[-_]?token|session[-_]?id|session[-_]?token|signing[-_]?key"
    r"|webhook[-_]?secret|webhook[-_]?url|consumer[-_]?key"
    r"|(?:db[-_]?)?password|passphrase|passwd|pwd|secret|token|cookie|credentials?|x-api-key)"
    r"(?![A-Za-z0-9_-])(?:\\?[\"'])?[ \t\n]*[:=][ \t\n]*",
    re.IGNORECASE | re.ASCII,
)
_FALLBACK_WS_RE = re.compile(r"\s+")


def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR] if _LIB_DIR else []
    try:
        marker = _RESOLVED_FILE.parent / ".skill-everywhere"
        fd = os.open(marker, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | _OPEN_CLOEXEC)
        try:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    raw = fh.read(_MARKER_MAX_BYTES)
                lines = raw.decode("utf-8", errors="ignore").splitlines()
                if lines:
                    first_line = lines[0].strip()
                    if first_line.startswith("source="):
                        src_raw = first_line[len("source="):].strip()
                        if src_raw and "\x00" not in src_raw and Path(src_raw).is_absolute():
                            src_resolved = Path(src_raw).resolve()
                            if len(src_resolved.parents) > 1:
                                dirs.append(str(src_resolved.parents[1] / "lib"))
        finally:
            if fd != -1:
                os.close(fd)
    except (OSError, IndexError, ValueError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and "\x00" not in ade_root and Path(ade_root).is_absolute():
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _fallback_scan_quoted(text: str, start: int, quote: str) -> tuple[int, int]:
    """Scan a single- or double-quoted value (or unclosed quote) in O(N)."""
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] != "\n":
            i += 2
            continue
        if ch == quote:
            return i, i + 1
        if ch == "\n":
            return i, i
        i += 1
    return n, n


def _fallback_scan_escaped_quoted(text: str, start: int, quote: str) -> tuple[int, int]:
    """Scan a JSON-escaped quoted value (\\\" or \\', including unclosed) in O(N)."""
    q_char = quote[1]
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            j = i
            while j < n and text[j] == "\\":
                j += 1
            bs = j - i
            if j < n and text[j] == q_char:
                if bs % 4 == 1:
                    return j - 1, j + 1
                i = j + 1
                continue
            if j < n and text[j] == "\n":
                return j, j
            i = j + (1 if (bs % 2 == 1 and j < n) else 0)
            continue
        if ch == "\n":
            return i, i
        i += 1
    return n, n


def _fallback_redact_values(
    text: str,
    head_re: re.Pattern[str],
    stop_chars: frozenset[str],
    *,
    single_line: bool,
) -> str:
    """Redact quoted, JSON-escaped quoted, unclosed-quoted, and unquoted values in O(N)."""
    out: list[str] = []
    pos = 0
    n = len(text)
    red_len = len(_REDACTED)
    red_lower = _REDACTED.lower()
    for match in head_re.finditer(text):
        if match.start() < pos:
            continue
        start = match.end()
        if start + 1 < n and text[start] == "\\" and text[start + 1] in "\"'":
            quote = text[start : start + 2]
            val_start = start + 2
            val_end, after = _fallback_scan_escaped_quoted(text, val_start, quote)
        elif start < n and text[start] in "\"'":
            quote = text[start]
            val_start = start + 1
            val_end, after = _fallback_scan_quoted(text, val_start, quote)
        else:
            quote = ""
            val_start = start
            i = val_start
            while i < n:
                if text[i] == "[" and text[i : i + red_len].lower() == red_lower:
                    i += red_len
                    continue
                if text[i] in stop_chars:
                    break
                i += 1
            val_end = after = i
        val = text[val_start:val_end]
        if val.strip().lower() in _FALLBACK_PLACEHOLDERS:
            continue
        closing = quote if (single_line and quote and val_end == after) else text[val_end:after]
        out.append(text[pos:start] + quote + _REDACTED + closing)
        pos = after
    out.append(text[pos:])
    return "".join(out)


def _fallback_sanitize_diagnostic(
    value: object,
    *,
    max_len: int | None = None,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal O(N) fallback sanitizer when copied outside the repository without lib/ade_diag_redact.py."""
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (max_bytes is not None and max_bytes <= 0):
        return ""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        raw_bytes = bytes(value)
        if (max_len is not None or max_bytes is not None) and len(raw_bytes) > _FALLBACK_MAX_RAW_CHARS * 4:
            raw_bytes = raw_bytes[: _FALLBACK_MAX_RAW_CHARS * 4]
        s = raw_bytes.decode("utf-8", errors="replace")
    else:
        s = str(value)
        if (max_len is not None or max_bytes is not None) and len(s) > _FALLBACK_MAX_RAW_CHARS:
            s = s[:_FALLBACK_MAX_RAW_CHARS]
    if not s:
        return ""
    s = _FALLBACK_ESC_RE.sub("", s)
    s = _FALLBACK_LINE_SEP_RE.sub("\n", s)
    s = _FALLBACK_CTRL_RE.sub("", s)
    if "://" in s and "@" in s:
        s = _FALLBACK_URL_USERINFO_RE.sub(rf"\1{_REDACTED}@", s)
    s = _FALLBACK_TOKEN_RE.sub(_REDACTED, s)
    s = _fallback_redact_values(s, _FALLBACK_BEARER_HEAD_RE, _FALLBACK_BEARER_STOP, single_line=single_line)
    s = _fallback_redact_values(s, _FALLBACK_KV_HEAD_RE, _FALLBACK_KV_STOP, single_line=single_line)
    if single_line:
        s = _FALLBACK_WS_RE.sub(" ", s).strip()
    if max_len is not None and len(s) > max_len:
        ellipsis = "..." if max_len >= 3 else ""
        cut = max(0, max_len - len(ellipsis))
        if 0 < cut < len(s):
            span = len(_REDACTED)
            idx = s.find(_REDACTED, max(0, cut - span + 1), min(len(s), cut + span - 1))
            if idx != -1 and idx < cut < idx + span:
                cut = idx
        s = s[:cut] + ellipsis
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            ellipsis = "..." if max_bytes >= 3 else ""
            budget = max(0, max_bytes - len(ellipsis))
            cut_b = budget
            while cut_b > 0 and (enc[cut_b] & 0xC0) == 0x80:
                cut_b -= 1
            head = enc[:cut_b].decode("utf-8")
            marker_pos = head.rfind("[")
            if marker_pos != -1 and len(head) - marker_pos < len(_REDACTED) and _REDACTED.startswith(head[marker_pos:]):
                head = head[:marker_pos]
            s = head + ellipsis
    return s


if _LIB_DIR and Path(_LIB_DIR, "ade_diag_redact.py").is_file() and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

try:
    from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
except ImportError:
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic
    for _cand in _candidate_lib_dirs():
        if _cand != _LIB_DIR and Path(_cand, "ade_diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
                break
            except ImportError:
                pass


def _require_int(value: object, name: str, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, not {type(value).__name__}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")
    return value


def sanitize_diagnostic(value: object, *, max_bytes: int | None = None) -> str:
    """Delegate single-line diagnostic sanitization and secret redaction to lib/ade_diag_redact.py."""
    if max_bytes is not None:
        _require_int(max_bytes, "max_bytes", minimum=0)
    return _shared_sanitize_diagnostic(value, max_len=None, max_bytes=max_bytes, single_line=True)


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


class _BoundedLineReader:
    """Stream raw bytes split strictly on LF, CRLF, or CR while bounding bytes per line."""

    def __init__(self, stream, max_line_bytes: int) -> None:
        self._stream = stream
        self._max_line_bytes = max_line_bytes
        self._buf = bytearray()
        self._search_from = 0
        self._eof = False

    def readline(self) -> bytes:
        limit = self._max_line_bytes + 1
        chunk_size = min(65_536, limit)
        while True:
            span = min(len(self._buf), limit)
            lf = self._buf.find(b"\n", self._search_from, span)
            cr = self._buf.find(b"\r", self._search_from, span)
            if lf != -1 or cr != -1:
                if lf == -1:
                    end = cr
                elif cr == -1:
                    end = lf
                else:
                    end = min(lf, cr)
                if self._buf[end] == 0x0D:
                    if end + 1 == len(self._buf) and not self._eof:
                        extra = self._stream.read(1)
                        if extra:
                            self._buf.extend(extra)
                        else:
                            self._eof = True
                    if end + 1 < len(self._buf) and self._buf[end + 1] == 0x0A:
                        end += 2
                    else:
                        end += 1
                else:
                    end += 1
                line = bytes(self._buf[:end])
                del self._buf[:end]
                self._search_from = 0
                return line
            self._search_from = span
            if len(self._buf) >= limit:
                line = bytes(self._buf[:limit])
                del self._buf[:limit]
                self._search_from = 0
                return line
            if self._eof:
                line = bytes(self._buf)
                self._buf.clear()
                self._search_from = 0
                return line
            data = self._stream.read(min(chunk_size, limit - len(self._buf)))
            if not data:
                self._eof = True
            else:
                self._buf.extend(data)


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
        reader = _BoundedLineReader(raw, line_cap)
        total_bytes = 0
        count = 0
        while True:
            line = reader.readline()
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
            reader = _BoundedLineReader(fh, HEADER_MAX)
            for _ in range(line_limit):
                line = reader.readline()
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
