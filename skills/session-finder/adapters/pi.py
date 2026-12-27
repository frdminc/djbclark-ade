"""Pi's native JSONL session history (session-format.md, verified 2026-11-03).

Index user/assistant text only, not system prompts, tool results or thinking.
Session names are append-only session_info records; the last nonempty name wins.
"""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys
import unicodedata

_RESOLVED_FILE = Path(__file__).resolve()
_ADAPTER_PARENT = str(_RESOLVED_FILE.parent.parent)
if _ADAPTER_PARENT not in sys.path:
    sys.path.insert(0, _ADAPTER_PARENT)  # the shared reader lives beside session-history.py
from jsonl_session import HEADER_MAX, SID, STAMP

_LIB_DIR = str(_RESOLVED_FILE.parents[3] / "lib") if len(_RESOLVED_FILE.parents) > 3 else ""


def _candidate_lib_dirs() -> list[str]:
    dirs: list[str] = [_LIB_DIR] if _LIB_DIR else []
    skill_dir = _RESOLVED_FILE.parents[1]
    marker = skill_dir / ".skill-everywhere"
    try:
        if marker.is_file() and not marker.is_symlink():
            first_line = marker.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            if first_line.startswith("source="):
                src_raw = first_line[len("source="):].strip()
                if src_raw:
                    src_lib = Path(src_raw).resolve().parents[1] / "lib"
                    dirs.append(str(src_lib))
    except (OSError, IndexError, ValueError):
        pass
    ade_root = os.environ.get("ADE_ROOT", "").strip()
    if ade_root and os.path.isabs(ade_root) and "\x00" not in ade_root:
        dirs.append(str(Path(ade_root) / "lib"))
    return dirs


def _fallback_sanitize_diagnostic(
    text: object,
    *,
    max_len: int | None = None,
    max_bytes: int | None = None,
    single_line: bool = True,
) -> str:
    """Minimal fallback sanitizer when copied outside the repository without lib/ade_diag_redact.py."""
    if text is None:
        return ""
    if isinstance(max_len, bool) or isinstance(max_bytes, bool):
        raise TypeError("max_len and max_bytes must be int or None, not bool")
    if (max_len is not None and max_len <= 0) or (max_bytes is not None and max_bytes <= 0):
        return ""
    s = bytes(text).decode("utf-8", errors="replace") if isinstance(text, (bytes, bytearray)) else str(text)
    s = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]",
        "",
        s,
    )
    s = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@", r"\1[REDACTED]@", s)
    s = re.sub(r"(?i)(Bearer\s+)[^\s\"']+", r"\1[REDACTED]", s)
    s = re.sub(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{16,})", "[REDACTED]", s)
    s = re.sub(r"(?i)((?:token|secret|password|api[-_]?key)\s*[:=]\s*)[^\s,;\"']+", r"\1[REDACTED]", s)
    if single_line:
        s = re.sub(r"\s+", " ", s).strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max(0, max_len - 3)] + "..." if max_len >= 3 else s[:max_len]
    if max_bytes is not None:
        enc = s.encode("utf-8", errors="replace")
        if len(enc) > max_bytes:
            cut = max(0, max_bytes - 3)
            s = (
                enc[:cut].decode("utf-8", errors="ignore") + "..."
                if max_bytes >= 3
                else enc[:max_bytes].decode("utf-8", errors="ignore")
            )
    return s


if _LIB_DIR and Path(_LIB_DIR, "ade_diag_redact.py").is_file() and _LIB_DIR not in sys.path:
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

AGENT = "pi"
ROOT_ENV = ("PI_CODING_AGENT_DIR", "PI_CODING_AGENT_SESSION_DIR")
RESUME_USES_KEY = True

TRANSCRIPT_RECORDS = 100_000
MESSAGE_CHARS = 256 * 1024
TRANSCRIPT_CHARS = 16 * 1024 * 1024
RECORD_BYTES = 8 * 1024 * 1024
TRANSCRIPT_BYTES = 128 * 1024 * 1024
MAX_SCAN_FILES = 30_000
MAX_SCAN_BUCKETS = 4_096

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def sanitize_diagnostic(value: object) -> str:
    """Return a single-line, ANSI/BiDi/control-stripped, secret-redacted diagnostic string."""
    return _shared_sanitize_diagnostic(value, max_len=None, single_line=True)


def _has_unsafe_char(value: str) -> bool:
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        for ch in value
    )


def _default_root() -> Path | None:
    try:
        home = Path.home()
    except (RuntimeError, KeyError, OSError):
        return None
    home_str = str(home)
    if not home_str or _has_unsafe_char(home_str) or not home.is_absolute():
        return None
    return home / ".pi/agent/sessions"


def RESUME(key, cwd):
    # File targets bypass directory-sensitive ID lookup, including custom roots.
    # Pi restores the recorded cwd itself; a missing cwd gets Pi's normal prompt.
    if not isinstance(key, str) or not key.startswith("pi:/") or _has_unsafe_char(key):
        return ""
    return shlex.join(["pi", "--session", key[3:]])


ROOT = _default_root()


@contextmanager
def _open_dir(path: str | os.PathLike[str], *, dir_fd: int | None = None):
    fd = os.open(path, _DIR_FLAGS, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _open_regular(path: str | os.PathLike[str], *, dir_fd: int | None = None):
    fd = os.open(path, _FILE_FLAGS, dir_fd=dir_fd)
    fh = None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        fh = os.fdopen(fd, "rb")
        fd = -1
        yield fh
    finally:
        if fh is not None:
            fh.close()
        elif fd >= 0:
            os.close(fd)


def _header_id_fd(fh) -> str:
    line = fh.readline(HEADER_MAX + 1)
    if not line or len(line) > HEADER_MAX:
        return ""
    try:
        entry = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        return ""
    if isinstance(entry, dict) and entry.get("type") == "session":
        sid = entry.get("id")
        return sid if isinstance(sid, str) and SID.fullmatch(sid) else ""
    return ""


def _resolve_env_path(name: str) -> Path | None:
    raw = os.environ.get(name)
    if not raw:
        return None
    if _has_unsafe_char(raw):
        raise ValueError(f"invalid {name}: contains NUL or control character")
    if raw == "~" or raw.startswith("~/"):
        home_env = os.environ.get("HOME", "")
        if not home_env.strip() or _has_unsafe_char(home_env):
            raise ValueError(f"invalid {name}: unexpanded ~ with blank or invalid HOME")
        home_path = Path(home_env)
        expanded = home_path / raw[2:] if raw.startswith("~/") else home_path
    else:
        try:
            expanded = Path(raw).expanduser()
        except (RuntimeError, KeyError, OSError):
            raise ValueError(f"invalid {name}: {sanitize_diagnostic(raw)}") from None
    expanded_str = str(expanded)
    if _has_unsafe_char(expanded_str) or expanded_str.startswith("~"):
        raise ValueError(f"invalid {name}: {sanitize_diagnostic(raw)}")
    return expanded


def _valid_entry_name(name: str) -> bool:
    return bool(name) and name not in (".", "..") and "/" not in name and "\\" not in name and not _has_unsafe_char(name)


def _entry_sid_and_stat(name: str, dir_fd: int) -> tuple[str, os.stat_result] | None:
    stem = name[:-6]
    timestamp, separator, sid = stem.partition("_")
    if separator and STAMP.fullmatch(timestamp) and SID.fullmatch(sid):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode):
            return None
        return sid, st
    with _open_regular(name, dir_fd=dir_fd) as fh:
        st = os.fstat(fh.fileno())
        parsed_sid = _header_id_fd(fh)
    if not parsed_sid:
        return None
    return parsed_sid, st


def _text(content) -> str:
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    size = 0
    for block in content:
        if isinstance(block, dict) and block.get("type") == "text":
            chunk = block.get("text")
            if isinstance(chunk, str) and chunk:
                parts.append(chunk)
                size += len(chunk) + (1 if len(parts) > 1 else 0)
                if size > RECORD_BYTES:
                    raise ValueError("Pi transcript exceeds message character budget")
    return "\n".join(parts).strip()


def _parse_stream(fh, path_label: str, snapshot: os.stat_result) -> tuple[str, str, list[tuple[str, str]]]:
    if snapshot.st_size > TRANSCRIPT_BYTES:
        raise ValueError(f"Pi transcript exceeds byte budget: {sanitize_diagnostic(path_label)}")
    cwd, title = "", ""
    messages: list[tuple[str, str]] = []
    record_count = 0
    total_bytes = 0
    total_chars = 0
    while raw := fh.readline(RECORD_BYTES + 1):
        record_count += 1
        total_bytes += len(raw)
        if len(raw) > RECORD_BYTES or total_bytes > TRANSCRIPT_BYTES or record_count > TRANSCRIPT_RECORDS:
            raise ValueError(f"Pi transcript exceeds record or byte budget: {sanitize_diagnostic(path_label)}")
        if not raw.strip():
            continue
        try:
            entry = json.loads(raw.decode("utf-8"))
        except (RecursionError, ValueError) as exc:
            raise ValueError(
                f"invalid Pi session record in {sanitize_diagnostic(path_label)}: {sanitize_diagnostic(exc)}"
            ) from None
        if not isinstance(entry, dict):
            raise ValueError(f"Pi session record is not a JSON object: {sanitize_diagnostic(path_label)}")
        entry_type = entry.get("type")
        if entry_type == "session" and isinstance(entry.get("cwd"), str):
            cwd = entry["cwd"]
        elif entry_type == "session_info" and isinstance(entry.get("name"), str):
            title = entry["name"].strip()  # an empty name clears the title (Pi getSessionName)
        elif entry_type == "message":
            message = entry.get("message")
            if not isinstance(message, dict):
                continue
            role = message.get("role")
            if not isinstance(role, str) or role not in ("user", "assistant"):
                continue
            text = _text(message.get("content"))
            if text:
                if len(text) > MESSAGE_CHARS:
                    raise ValueError(f"Pi transcript exceeds message character budget: {sanitize_diagnostic(path_label)}")
                total_chars += len(text)
                if total_chars > TRANSCRIPT_CHARS:
                    raise ValueError(f"Pi transcript exceeds total character budget: {sanitize_diagnostic(path_label)}")
                messages.append((role, text))
    current = os.fstat(fh.fileno())
    if (current.st_size, current.st_mtime_ns) != (snapshot.st_size, snapshot.st_mtime_ns):
        raise ValueError(f"Pi transcript changed during refresh: {sanitize_diagnostic(path_label)}")
    if not title:
        title = " ".join(next((t for r, t in messages if r == "user"), "").split())[:80]
    return cwd, title, messages


def _read(path, *, _root: Path | None = None, _bucket: str | None = None,
          _name: str | None = None, _snapshot: os.stat_result | None = None):
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(path)}")
    try:
        path_str = os.fspath(path)
    except TypeError as exc:
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(exc)}") from None
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        raise ValueError(f"invalid Pi session path: {sanitize_diagnostic(path_str)}")
    if _root is not None and _name is not None and _snapshot is not None:
        with _open_dir(_root) as root_fd:
            if _bucket is not None:
                with _open_dir(_bucket, dir_fd=root_fd) as bucket_fd:
                    with _open_regular(_name, dir_fd=bucket_fd) as fh:
                        current = os.fstat(fh.fileno())
                        if (current.st_dev, current.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                            raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                        result = _parse_stream(fh, path_str, _snapshot)
                        named = os.stat(_name, dir_fd=bucket_fd, follow_symlinks=False)
                        if (named.st_dev, named.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                            raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                        return result
            with _open_regular(_name, dir_fd=root_fd) as fh:
                current = os.fstat(fh.fileno())
                if (current.st_dev, current.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                    raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                result = _parse_stream(fh, path_str, _snapshot)
                named = os.stat(_name, dir_fd=root_fd, follow_symlinks=False)
                if (named.st_dev, named.st_ino) != (_snapshot.st_dev, _snapshot.st_ino):
                    raise ValueError(f"Pi transcript moved during refresh: {sanitize_diagnostic(path_str)}")
                return result
    with _open_regular(path_str) as fh:
        snapshot = os.fstat(fh.fileno())
        return _parse_stream(fh, path_str, snapshot)


def _scan_root(root: Path) -> list[dict]:
    items: list[dict] = []
    seen_keys: set[str] = set()
    seen_dirs: set[tuple[int, int]] = set()
    scanned_files = 0
    scanned_buckets = 0
    bucket_names: list[str] = []
    max_raw_entries = max(MAX_SCAN_FILES * 16, 100_000)

    def _collect(dir_fd: int, bucket_name: str | None, name: str) -> None:
        nonlocal scanned_files
        if scanned_files >= MAX_SCAN_FILES or not _valid_entry_name(name):
            return
        scanned_files += 1
        try:
            parsed = _entry_sid_and_stat(name, dir_fd)
            if parsed is None:
                return
            sid, st = parsed
            path = (root / bucket_name / name) if bucket_name is not None else (root / name)
            resolved = path.resolve(strict=True)
            resolved_str = str(resolved)
            if _has_unsafe_char(resolved_str):
                return
            key = f"pi:{resolved_str}"
            if key in seen_keys:
                return
            seen_keys.add(key)
            items.append({
                "key": key,
                "sid": sid,
                "supersedes": [f"pi:{sid}"],  # retire the old, globally colliding key after a successful load
                "fp": f"{st.st_size}:{st.st_mtime_ns}",
                "mtime": st.st_mtime,
                "load": lambda p=path, r=root, b=bucket_name, n=name, s=st: _read(
                    p, _root=r, _bucket=b, _name=n, _snapshot=s
                ),
            })
        except (OSError, RuntimeError, ValueError):
            return

    try:
        with _open_dir(root) as root_fd:
            root_stat = os.fstat(root_fd)
            seen_dirs.add((root_stat.st_dev, root_stat.st_ino))
            with os.scandir(root_fd) as entries:
                raw_count = 0
                for entry in entries:
                    raw_count += 1
                    if raw_count > max_raw_entries:
                        break
                    name = entry.name
                    if not _valid_entry_name(name):
                        continue
                    if name.endswith(".jsonl"):
                        if scanned_files < MAX_SCAN_FILES:
                            _collect(root_fd, None, name)
                        continue
                    if len(bucket_names) < MAX_SCAN_BUCKETS:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                bucket_names.append(name)
                        except OSError:
                            continue
            for bucket_name in bucket_names:
                if scanned_buckets >= MAX_SCAN_BUCKETS or scanned_files >= MAX_SCAN_FILES:
                    break
                try:
                    with _open_dir(bucket_name, dir_fd=root_fd) as bucket_fd:
                        bucket_stat = os.fstat(bucket_fd)
                        dir_id = (bucket_stat.st_dev, bucket_stat.st_ino)
                        if dir_id in seen_dirs:
                            continue
                        seen_dirs.add(dir_id)
                        scanned_buckets += 1
                        with os.scandir(bucket_fd) as sub_entries:
                            sub_raw = 0
                            for sub_entry in sub_entries:
                                sub_raw += 1
                                if sub_raw > max_raw_entries or scanned_files >= MAX_SCAN_FILES:
                                    break
                                if sub_entry.name.endswith(".jsonl"):
                                    _collect(bucket_fd, bucket_name, sub_entry.name)
                except (OSError, RuntimeError, ValueError):
                    continue
    except OSError:
        return items
    return items


def sessions():
    agent_dir = _resolve_env_path("PI_CODING_AGENT_DIR")
    session_dir = _resolve_env_path("PI_CODING_AGENT_SESSION_DIR")
    if session_dir is not None:
        root: Path | None = session_dir
    elif agent_dir is not None:
        root = agent_dir / "sessions"
    else:
        root = ROOT
    if root is None:
        return
    root_str = str(root)
    if not root_str or _has_unsafe_char(root_str):
        raise ValueError(f"invalid Pi session root: {sanitize_diagnostic(root_str)}")
    yield from _scan_root(root)
