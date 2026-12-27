"""Read Claude Code transcripts and associate them with retained Paseo agents."""
from __future__ import annotations

from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import unicodedata
import uuid

_RESOLVED_FILE = Path(__file__).resolve()
_SHARED_DIR = str(_RESOLVED_FILE.parent.parent)
if _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)  # the shared reader lives beside session-history.py
_LIB_DIR = str(_RESOLVED_FILE.parents[3] / "lib") if len(_RESOLVED_FILE.parents) > 3 else ""


def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR] if _LIB_DIR else []
    try:
        skill_dir = _RESOLVED_FILE.parents[1]
        marker = skill_dir / ".skill-everywhere"
        if marker.is_file() and not marker.is_symlink():
            first_line = marker.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            if first_line.startswith("source="):
                src_raw = first_line[len("source="):].strip()
                if src_raw and "\x00" not in src_raw:
                    src_lib = Path(src_raw).resolve().parents[1] / "lib"
                    dirs.append(str(src_lib))
    except (OSError, IndexError, ValueError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and "\x00" not in ade_root and os.path.isabs(ade_root):
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


_FALLBACK_PLACEHOLDERS = frozenset({"", "[redacted]", "<redacted>", "***", "none", "null", "true", "false"})
_FALLBACK_KV_STOP = frozenset(" \t\r\n,;\"'}]&)")
_FALLBACK_KV_HEAD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:token|secret|password|api[-_]?key)"
    r"(?![A-Za-z0-9_-])(?:\\?[\"'])?\s*[:=]\s*"
)


def _redact_fallback_kv(text: str, *, single_line: bool) -> str:
    """Redact quoted and unquoted sensitive key/value pairs in linear time."""
    out: list[str] = []
    pos = 0
    n = len(text)
    for match in _FALLBACK_KV_HEAD_RE.finditer(text):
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
                if ch == "[" and text[i : i + 10].lower() == "[redacted]":
                    i += 10
                    continue
                if ch in _FALLBACK_KV_STOP:
                    break
                i += 1
            val_end = after = i
        val = text[val_start:val_end]
        if val.strip().lower() in _FALLBACK_PLACEHOLDERS:
            continue
        closing = quote if (single_line and quote and val_end == after) else text[val_end:after]
        out.append(text[pos:start] + quote + "[REDACTED]" + closing)
        pos = after
    out.append(text[pos:])
    return "".join(out)


def _fallback_sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal fallback sanitizer when copied outside the repository without lib/ade_diag_redact.py."""
    if isinstance(max_len, bool) or (max_len is not None and not isinstance(max_len, int)):
        raise TypeError("max_len must be an int or None")
    if max_len is not None and max_len <= 0:
        return ""
    if text is None:
        return ""
    s = text.decode("utf-8", errors="replace") if isinstance(text, (bytes, bytearray)) else str(text)
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]",
        "",
        s,
    )
    s = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@", r"\1[REDACTED]@", s)
    s = re.sub(r"(?i)(Bearer\s+)[^\s\"']+", r"\1[REDACTED]", s)
    s = re.sub(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})", "[REDACTED]", s)
    s = _redact_fallback_kv(s, single_line=single_line)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max(0, max_len - 3)] + "..." if max_len >= 3 else s[:max_len]
    return s


if _LIB_DIR and _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

try:
    from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
except ImportError:
    _shared_sanitize_diagnostic = _fallback_sanitize_diagnostic  # type: ignore[assignment]
    for _cand in _candidate_lib_dirs():
        if _cand != _LIB_DIR and Path(_cand, "ade_diag_redact.py").is_file():
            if _cand not in sys.path:
                sys.path.insert(0, _cand)
            try:
                from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
                break
            except ImportError:
                pass

from jsonl_session import open_regular

AGENT = "claude"
METADATA_BYTES = 512 * 1024
METADATA_SCAN_BYTES = 256 * 1024 * 1024
METADATA_SCAN_FILES = 30_000
MAX_BUCKETS = 10_000
MAX_SCAN_FILES = 100_000
RECORD_BYTES = 8 * 1024 * 1024
TRANSCRIPT_BYTES = 128 * 1024 * 1024
MESSAGE_CHARS = 256 * 1024
TRANSCRIPT_CHARS = 16 * 1024 * 1024
TRANSCRIPT_RECORDS = 100_000

_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _default_root(*parts: str) -> Path | None:
    try:
        return Path.home().joinpath(*parts)
    except (RuntimeError, KeyError, OSError):
        return None


ROOT = _default_root(".claude", "projects")
PASEO_ROOT = _default_root(".paseo", "agents")


def sanitize_diagnostic(value: object, *, max_len: int | None = None) -> str:
    """Return a single-line, ANSI/BiDi/control-stripped, secret-redacted diagnostic string."""
    return _shared_sanitize_diagnostic(value, max_len=max_len, single_line=True)


def _reject_json_constant(token: str) -> None:
    raise ValueError(f"Invalid JSON constant: {sanitize_diagnostic(token, max_len=64)}")


def _strict_json_loads(text: str):
    return json.loads(text, parse_constant=_reject_json_constant)


@contextmanager
def _directory(path, *, dir_fd=None):
    raw = os.fspath(path)
    if (isinstance(raw, str) and "\x00" in raw) or (isinstance(raw, bytes) and b"\x00" in raw):
        raise ValueError("directory path contains NUL byte")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC
    fd = os.open(raw, flags, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


@contextmanager
def _optional_directory(path, *, dir_fd=None):
    cm = _directory(path, dir_fd=dir_fd)
    try:
        fd = cm.__enter__()
    except (OSError, ValueError):
        yield None
        return
    try:
        yield fd
    except BaseException as exc:
        if not cm.__exit__(type(exc), exc, exc.__traceback__):
            raise
    else:
        cm.__exit__(None, None, None)


def _source_files(root, suffix):
    """Yield open regular files under a pinned root and project directory."""
    try:
        root_path = Path(root)
    except (TypeError, ValueError):
        return
    with _optional_directory(root_path) as root_fd:
        if root_fd is None:
            return
        try:
            buckets_cm = os.scandir(root_fd)
        except (OSError, ValueError):
            return
        scanned_buckets = 0
        scanned_files = 0
        with buckets_cm as buckets:
            while True:
                try:
                    bucket = next(buckets)
                except StopIteration:
                    break
                except (OSError, ValueError):
                    return
                scanned_buckets += 1
                if scanned_buckets > MAX_BUCKETS:
                    raise ValueError("Claude source directory exceeds bucket scan budget")
                with _optional_directory(bucket.name, dir_fd=root_fd) as bucket_fd:
                    if bucket_fd is None:
                        continue
                    try:
                        files_cm = os.scandir(bucket_fd)
                    except (OSError, ValueError):
                        continue
                    with files_cm as files:
                        while True:
                            try:
                                entry = next(files)
                            except StopIteration:
                                break
                            except (OSError, ValueError):
                                break
                            scanned_files += 1
                            if scanned_files > MAX_SCAN_FILES:
                                raise ValueError("Claude source directory exceeds file scan budget")
                            if not entry.name.endswith(suffix):
                                continue
                            try:
                                fh = open_regular(entry.name, dir_fd=bucket_fd)
                            except (OSError, ValueError):
                                continue
                            with fh:
                                yield root_path / bucket.name / entry.name, fh


def _uuid(value):
    if isinstance(value, str):
        try:
            return str(uuid.UUID(value)) == value
        except ValueError:
            pass
    return False


def _paseo_session_id(data):
    for key in ("persistence", "runtimeInfo"):
        block = data.get(key)
        sid = block.get("sessionId") if isinstance(block, dict) else None
        if _uuid(sid):
            return sid
    return None


def _agents(root):
    result = {}
    total_bytes = 0
    with closing(_source_files(root, ".json")) as files:
        for number, (_, fh) in enumerate(files, 1):
            if number > METADATA_SCAN_FILES:
                raise ValueError("Paseo metadata exceeds scan file budget")
            try:
                raw = fh.read(METADATA_BYTES + 1)
            except OSError:
                continue
            total_bytes += len(raw)
            if total_bytes > METADATA_SCAN_BYTES:
                raise ValueError("Paseo metadata exceeds scan byte budget")
            try:
                if len(raw) > METADATA_BYTES:
                    continue
                data = _strict_json_loads(raw.decode("utf-8"))
                if not isinstance(data, dict) or data.get("provider") != "claude":
                    continue
                sid = _paseo_session_id(data)
                agent_id = data.get("id")
                if sid is None or not _uuid(agent_id):
                    continue
                raw_fields = [data.get(key) for key in ("updatedAt", "title", "cwd")]
                fields = tuple("" if value is None else value for value in raw_fields)
                if any(not isinstance(value, str) for value in fields):
                    continue
                if any(len(value.encode("utf-8")) > limit
                       for value, limit in zip(fields, (64, 512, 4096), strict=True)):
                    continue
                updated, title, cwd = fields
                candidate = (updated, agent_id, title, cwd)
                if candidate > result.get(sid, ("", "", "", "")):
                    result[sid] = candidate
            except (OSError, ValueError, RecursionError):
                continue
    return result


def _join_content_blocks(content: list, *, max_chars: int) -> str:
    parts: list[str] = []
    pending_ws: list[str] = []
    text_len = 0
    pending_len = 0
    for block in content:
        if not (isinstance(block, dict) and block.get("type") == "text"
                and isinstance(block.get("text"), str)):
            continue
        raw_text = block["text"]
        if not parts:
            stripped = raw_text.lstrip()
            if not stripped:
                continue
            content_part = stripped.rstrip()
            if len(content_part) > max_chars:
                raise ValueError("Claude transcript exceeds indexed text budget")
            parts.append(content_part)
            text_len = len(content_part)
            tail = stripped[text_len:]
            if tail:
                pending_len = len(tail)
                if text_len + pending_len <= max_chars:
                    pending_ws.append(tail)
            continue
        if not raw_text or raw_text.isspace():
            next_pending = pending_len + 1 + len(raw_text)
            if text_len + next_pending <= max_chars:
                pending_ws.append("\n")
                pending_ws.append(raw_text)
            pending_len = next_pending
            continue
        content_part = raw_text.rstrip()
        new_len = text_len + pending_len + 1 + len(content_part)
        if new_len > max_chars:
            raise ValueError("Claude transcript exceeds indexed text budget")
        parts.extend(pending_ws)
        parts.append("\n")
        parts.append(content_part)
        text_len = new_len
        tail = raw_text[len(content_part):]
        pending_len = len(tail)
        pending_ws = [tail] if tail and text_len + pending_len <= max_chars else []
    return "".join(parts)


def _read(path, fh, agent, snapshot):
    cwd, title = agent[3], agent[2]
    messages, records, total_bytes, total_chars = [], 0, 0, 0
    if snapshot.st_size > TRANSCRIPT_BYTES:
        raise ValueError("Claude transcript exceeds byte budget")
    while raw := fh.readline(RECORD_BYTES + 1):
        records += 1
        total_bytes += len(raw)
        if (len(raw) > RECORD_BYTES or total_bytes > TRANSCRIPT_BYTES
                or records > TRANSCRIPT_RECORDS):
            raise ValueError("Claude transcript exceeds record or byte budget")
        if not raw.strip():
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Claude session record is not valid UTF-8: {sanitize_diagnostic(str(exc), max_len=256)}"
            ) from None
        try:
            entry = _strict_json_loads(decoded)
        except RecursionError as exc:
            raise ValueError(
                f"Claude session record exceeds JSON nesting limit: {sanitize_diagnostic(str(exc), max_len=256)}"
            ) from None
        except ValueError as exc:
            raise ValueError(
                f"Claude session record is invalid JSON: {sanitize_diagnostic(str(exc), max_len=256)}"
            ) from None
        if not isinstance(entry, dict):
            raise ValueError("Claude session record is not a JSON object")
        role = entry.get("type")
        message = entry.get("message")
        if role not in ("user", "assistant") or not isinstance(message, dict):
            continue
        if not cwd and isinstance(entry.get("cwd"), str):
            cwd = entry["cwd"]
        content = message.get("content")
        if isinstance(content, str):
            text = content.strip()
        elif isinstance(content, list):
            remaining = TRANSCRIPT_CHARS - total_chars
            text = _join_content_blocks(content, max_chars=min(MESSAGE_CHARS, remaining))
        else:
            continue
        if text:
            total_chars += len(text)
            if len(text) > MESSAGE_CHARS or total_chars > TRANSCRIPT_CHARS:
                raise ValueError("Claude transcript exceeds indexed text budget")
            messages.append((role, text))
    try:
        current = os.fstat(fh.fileno())
    except OSError as exc:
        raise ValueError(
            f"Claude transcript changed during refresh: {sanitize_diagnostic(str(exc), max_len=256)}"
        ) from None
    try:
        named = path.stat(follow_symlinks=False)
    except OSError:
        raise ValueError("Claude transcript moved during refresh") from None
    if (current.st_size, current.st_mtime_ns) != (snapshot.st_size, snapshot.st_mtime_ns):
        raise ValueError("Claude transcript changed during refresh")
    if (named.st_dev, named.st_ino) != (snapshot.st_dev, snapshot.st_ino):
        raise ValueError("Claude transcript moved during refresh")
    if not title:
        title = " ".join(next((text for role, text in messages if role == "user"), "").split())[:80]
    return cwd, title, messages


def _has_bad_path_char(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or unicodedata.category(ch) in ("Cs", "Zl", "Zp"):
            return True
    return False


def _resolve_root(env_name: str, default: Path | str | None, *, absolute: bool) -> Path | None:
    raw = os.environ.get(env_name)
    if raw is None or raw == "":
        if default is None:
            return None
        try:
            path = Path(default).expanduser()
        except (RuntimeError, KeyError, OSError):
            return None
    else:
        if _has_bad_path_char(raw):
            raise ValueError(f"{env_name} contains invalid control character")
        if (raw == "~" or raw.startswith("~/")) and "HOME" in os.environ and not os.environ["HOME"].strip():
            raise ValueError(f"{env_name} cannot expand ~ with empty HOME")
        try:
            expanded = Path(raw).expanduser()
        except (RuntimeError, KeyError, OSError):
            raise ValueError(
                f"{env_name} could not expand path: {sanitize_diagnostic(raw, max_len=256)}"
            ) from None
        if raw.startswith("~") and str(expanded).startswith("~"):
            raise ValueError(
                f"{env_name} could not expand ~: {sanitize_diagnostic(raw, max_len=256)}"
            )
        if _has_bad_path_char(str(expanded)):
            raise ValueError(f"{env_name} expanded path contains invalid control character")
        path = expanded
    return path.absolute() if absolute else path


def sessions():
    root = _resolve_root("CLAUDE_PROJECTS_DIR", ROOT, absolute=True)
    paseo_root = _resolve_root("PASEO_AGENTS_DIR", PASEO_ROOT, absolute=False)
    if root is None:
        return
    agents = _agents(paseo_root) if paseo_root is not None else {}
    with closing(_source_files(root, ".jsonl")) as files:
        for path, fh in files:
            sid = path.stem
            if not _uuid(sid):
                continue
            try:
                snapshot = os.fstat(fh.fileno())
            except OSError:
                continue
            agent = agents.get(sid, ("", "", "", ""))
            fingerprint = json.dumps(
                [snapshot.st_dev, snapshot.st_ino, snapshot.st_size,
                 snapshot.st_mtime_ns, agent],
                allow_nan=False,
            )
            yield {
                "key": f"claude:{path}",
                "sid": sid,
                "fp": hashlib.sha256(fingerprint.encode("ascii")).hexdigest(),
                "mtime": snapshot.st_mtime,
                "paseo_id": agent[1],
                "paseo_updated": agent[0],
                "load": lambda p=path, f=fh, a=agent, s=snapshot: _read(p, f, a, s),
            }
