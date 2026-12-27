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

_REDACTED = "[REDACTED]"
_OPEN_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_OPEN_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_OPEN_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

_FORBIDDEN_INPUT_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff\ufeff]"
)

_RESOLVED_FILE = Path(__file__).resolve()
_LIB_DIR = str(_RESOLVED_FILE.parents[3] / "lib") if len(_RESOLVED_FILE.parents) > 3 else ""

_FALLBACK_PLACEHOLDERS = frozenset({"", "[redacted]", "<redacted>", "***", "none", "null", "true", "false"})
_FALLBACK_KV_STOP = frozenset(" \t\r\n,;\"'}]&)")
_FALLBACK_ESC_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x9c\x1b\r\n]*(?:\x07|\x9c|\x1b\\|(?=[\r\n\x1b])|$)"
)
_FALLBACK_LINE_SEP_RE = re.compile(r"\r\n|\r|\u2028|\u2029")
_FALLBACK_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u034f\u061c\u180e\u200b-\u200f"
    r"\u202a-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]"
)
_FALLBACK_BEARER_HEAD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])Bearer[ \t]+")
_FALLBACK_KV_HEAD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:token|secret|password|api[-_]?key)"
    r"(?![A-Za-z0-9_-])(?:\\?[\"'])?[ \t]*[:=][ \t]*"
)


def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR] if _LIB_DIR else []
    try:
        if len(_RESOLVED_FILE.parents) > 1:
            skill_dir = _RESOLVED_FILE.parents[1]
            marker = skill_dir / ".skill-everywhere"
            if marker.is_file() and not marker.is_symlink():
                lines = marker.read_text(encoding="utf-8", errors="ignore").splitlines()
                if lines:
                    first_line = lines[0].strip()
                    if first_line.startswith("source="):
                        src_raw = first_line[len("source="):].strip()
                        if src_raw and "\x00" not in src_raw and Path(src_raw).is_absolute():
                            src_resolved = Path(src_raw).resolve()
                            if len(src_resolved.parents) > 1:
                                dirs.append(str(src_resolved.parents[1] / "lib"))
    except (OSError, IndexError, ValueError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and "\x00" not in ade_root and os.path.isabs(ade_root):
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _redact_fallback_values(
    text: str,
    head_re: re.Pattern[str],
    *,
    single_line: bool,
) -> str:
    """Redact single-, double-, JSON-, unclosed-quoted, and unquoted values in O(N) time."""
    out: list[str] = []
    pos = 0
    n = len(text)
    for match in head_re.finditer(text):
        if match.start() < pos:
            continue
        start = match.end()
        if start + 1 < n and text[start] == "\\" and text[start + 1] in "\"'":
            quote = text[start : start + 2]
            val_start = start + 2
            q_char = quote[1]
            i = val_start
            val_end = after = n
            while i < n:
                ch = text[i]
                if ch == "\\":
                    j = i
                    while j < n and text[j] == "\\":
                        j += 1
                    if j < n and text[j] == q_char:
                        if (j - i) % 4 == 1:
                            val_end, after = j - 1, j + 1
                            break
                        i = j + 1
                        continue
                    if j < n and text[j] == "\n":
                        val_end = after = j
                        break
                    i = j + (1 if ((j - i) % 2 == 1 and j < n) else 0)
                    continue
                if ch == "\n":
                    val_end = after = i
                    break
                i += 1
        elif start < n and text[start] in "\"'":
            quote = text[start]
            val_start = start + 1
            i = val_start
            val_end = after = n
            while i < n:
                ch = text[i]
                if ch == "\\" and i + 1 < n and text[i + 1] != "\n":
                    i += 2
                    continue
                if ch == quote:
                    val_end, after = i, i + 1
                    break
                if ch == "\n":
                    val_end = after = i
                    break
                i += 1
        else:
            quote = ""
            val_start = start
            i = val_start
            while i < n:
                ch = text[i]
                if ch == "[" and text[i : i + len(_REDACTED)].lower() == _REDACTED.lower():
                    i += len(_REDACTED)
                    continue
                if ch in _FALLBACK_KV_STOP:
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
    s = bytes(value).decode("utf-8", errors="replace") if isinstance(value, (bytes, bytearray)) else str(value)
    s = _FALLBACK_ESC_RE.sub("", s)
    s = _FALLBACK_LINE_SEP_RE.sub("\n", s)
    s = _FALLBACK_CTRL_RE.sub("", s)
    if "://" in s and "@" in s:
        s = re.sub(r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,15}://)[^/\s@]+@", rf"\1{_REDACTED}@", s)
    s = re.sub(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})", _REDACTED, s)
    s = _redact_fallback_values(s, _FALLBACK_BEARER_HEAD_RE, single_line=single_line)
    s = _redact_fallback_values(s, _FALLBACK_KV_HEAD_RE, single_line=single_line)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        cut = max(0, max_len - 3)
        if 0 < cut < len(s):
            idx = s.find(_REDACTED, max(0, cut - len(_REDACTED) + 1), min(len(s), cut + len(_REDACTED) - 1))
            if idx != -1 and idx < cut < idx + len(_REDACTED):
                cut = idx
        s = s[:cut] + "..." if max_len >= 3 else s[:max_len]
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            if max_bytes >= 3:
                cut_b = max_bytes - 3
                while cut_b > 0 and (enc[cut_b] & 0xC0) == 0x80:
                    cut_b -= 1
                head = enc[:cut_b].decode("utf-8")
                marker_pos = head.rfind("[")
                if marker_pos != -1 and len(head) - marker_pos < len(_REDACTED) and _REDACTED.startswith(head[marker_pos:]):
                    head = head[:marker_pos]
                s = head + "..."
            else:
                cut_b = max_bytes
                while cut_b > 0 and (enc[cut_b] & 0xC0) == 0x80:
                    cut_b -= 1
                s = enc[:cut_b].decode("utf-8")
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


def sanitize_diagnostic(value: object, *, max_bytes: int | None = None) -> str:
    """Delegate single-line diagnostic sanitization and secret redaction to lib/ade_diag_redact.py."""
    return _shared_sanitize_diagnostic(value, max_len=None, max_bytes=max_bytes, single_line=True)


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
