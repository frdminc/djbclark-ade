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
import shlex
import stat
import subprocess
import sys
import unicodedata

_SHARED_DIR = str(Path(__file__).resolve().parent.parent)
if _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)  # the shared reader lives beside session-history.py
_LIB_DIR = str(Path(__file__).resolve().parents[3] / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)
from ade_diag_redact import sanitize_diagnostic as _shared_sanitize_diagnostic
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


def sanitize_diagnostic(value: object) -> str:
    """Return a single-line, ANSI/BiDi/control-stripped, secret-redacted diagnostic string."""
    return _shared_sanitize_diagnostic(value, max_len=None, single_line=True)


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


def _validate_path(path: object) -> str:
    try:
        path_str = os.fspath(path)
    except TypeError as exc:
        raise ValueError(sanitize_diagnostic(f"invalid session path: {exc}")) from exc
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        raise ValueError("invalid session path")
    return path_str


@contextmanager
def _directory(path: str | Path, *, dir_fd: int | None = None):
    if dir_fd is not None and (not isinstance(path, str) or not path or "\x00" in path):
        raise ValueError("invalid directory name")
    fd = os.open(path, _DIR_FLAGS, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _open_regular(path: str | Path, *, dir_fd: int | None = None):
    if dir_fd is not None and (not isinstance(path, str) or not path or "\x00" in path):
        raise ValueError("invalid file name")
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
            raise ValueError("omp message exceeds character budget")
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
                raise ValueError("omp message exceeds character budget")
            parts.append(t[ls:])
            last_rs = rs - ls
            pending_ws = len(t) - rs
            seen_nonws = True
        else:
            content_len += pending_ws + 1 + rs
            if content_len > limit:
                raise ValueError("omp message exceeds character budget")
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
        raise ValueError("invalid session file path")
    cwd, title, msgs = "", "", []
    record_count = 0
    total_bytes = 0
    total_chars = 0
    with _directory(target.parent) as parent_fd:
        fh, st = _open_regular(target.name, dir_fd=parent_fd)
        with fh:
            if st.st_size > TRANSCRIPT_BYTES:
                raise ValueError("omp transcript exceeds byte budget")
            while raw := fh.readline(RECORD_BYTES + 1):
                record_count += 1
                total_bytes += len(raw)
                if (
                    len(raw) > RECORD_BYTES
                    or total_bytes > TRANSCRIPT_BYTES
                    or record_count > TRANSCRIPT_RECORDS
                ):
                    raise ValueError("omp transcript exceeds record or byte budget")
                if not raw.strip():
                    continue
                try:
                    decoded = raw.decode("utf-8")
                    d = json.loads(decoded, parse_constant=_reject_nonfinite)
                except (ValueError, RecursionError) as exc:
                    raise ValueError(sanitize_diagnostic(f"invalid omp session record at line {record_count}: {exc}")) from exc
                if not isinstance(d, dict):
                    raise ValueError("omp session record is not a JSON object")
                kind = d.get("type")
                if kind is not None and not isinstance(kind, str):
                    raise ValueError("omp session record type is not a string")
                if kind == "title":
                    raw_title = d.get("title")
                    if isinstance(raw_title, str):
                        cleaned = raw_title.strip()
                        if len(cleaned) > MESSAGE_CHARS:
                            raise ValueError("omp session title exceeds character budget")
                        title = cleaned
                elif kind == "session":
                    raw_cwd = d.get("cwd")
                    if isinstance(raw_cwd, str) and raw_cwd:
                        if len(raw_cwd) > MESSAGE_CHARS:
                            raise ValueError("omp session cwd exceeds character budget")
                        cwd = raw_cwd
                elif kind == "message":
                    m = d.get("message")
                    if isinstance(m, dict) and m.get("role") in ("user", "assistant"):
                        text = _text(m.get("content"), MESSAGE_CHARS)
                        if len(text) > 3:
                            total_chars += len(text)
                            if total_chars > TRANSCRIPT_CHARS:
                                raise ValueError("omp transcript exceeds indexed text budget")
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
                raise TypeError("lease stdout is not text")
            if len(p.stdout) > MAX_LEASE_STDOUT_BYTES:
                raise ValueError("lease stdout exceeds byte budget")
            if len(p.stdout.encode("utf-8", errors="replace")) > MAX_LEASE_STDOUT_BYTES:
                raise ValueError("lease stdout exceeds byte budget")
            answer = json.loads(p.stdout, parse_constant=_reject_nonfinite)
            if not isinstance(answer, dict):
                raise TypeError("lease answer is not a JSON object")
            h, u = answer["held"], answer["unknown"]
            if not (isinstance(h, list) and isinstance(u, list) and all(isinstance(x, str) for x in (*h, *u))):
                raise TypeError("lease answer is two lists of ids")
        except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
            unknown.update(batch)
            continue
        asked = set(batch)
        held |= asked & set(h)
        unknown |= asked & set(u)
    return held, unknown - held
