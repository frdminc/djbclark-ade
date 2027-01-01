"""ade_codex_doc_budget: detect and fix Codex's `project_doc_max_bytes` budget.

Codex loads the global `$CODEX_HOME/AGENTS.override.md` (else `AGENTS.md`) and, for the
working directory, the project `AGENTS.override.md` (else `AGENTS.md`, else the
`project_doc_fallback_filenames`) of every directory from the project root (nearest
ancestor holding a `project_root_markers` entry, default `.git`) down to the cwd.
`project_doc_max_bytes` (default 32768) caps only the **project** files: the
concatenated project docs are truncated to that budget. Separately Codex warns when the
combined text (global + thread + project, with separators) is over the same number.
Sources and citations: docs/codex-doc-budget.md.

Public surface:
    check(...)  -> dict   read-only report (never writes, no network)
    fix(...)    -> dict   raise-only atomic edit of the one top-level key; refuses symlinks
    scan_sessions(...)    recent session logs for the over-budget warnings (byte & wall-time bounded)
CLI: bin/ade-codex-doc-budget (check | fix).

Concurrency note (F5): `fix` takes an advisory `flock` on `config.toml.ade-lock` to serialize
concurrent `ade-codex-doc-budget fix` runs, and commits via `mkstemp` + `fsync` + `os.replace`
so `config.toml` is never partially written. External writers that do not hold that lock (e.g.,
a human editor or Codex itself) are not serialized, leaving an accepted narrow lost-update
window between reading `config.toml` and `os.replace`; the pre-edit backup preserves prior bytes.
"""
from __future__ import annotations

import errno
import fcntl
import json
import math
import os
import re
import stat
import subprocess
import tempfile
import time
import tomllib
import unicodedata
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

KEY = "project_doc_max_bytes"
DEFAULT_LIMIT = 32768          # Codex DEFAULT_PROJECT_DOC_MAX_BYTES (32 KiB)
FLOOR_TARGET = 262144          # never target less than this
MAX_TARGET = 1 << 20           # sane ceiling (1 MiB); a project needing more is reported loudly
LOCAL_NAME = "AGENTS.override.md"
DEFAULT_NAME = "AGENTS.md"
# Codex AGENTS_MD_SEPARATOR: between global and the first project entry.
PROJECT_SEPARATOR = "\n\n--- project-doc ---\n\n"
ENTRY_SEPARATOR = "\n\n"
DEFAULT_ROOT_MARKERS = [".git"]
MAX_PROJECTS = 200
MAX_WORKTREES_PER_REPO = 64
MAX_NESTED_DIRS = 400          # bound on the nested-directory scan per project
NESTED_DEPTH = 2
SKIP_DIRS = {".git", "node_modules", "graft", ".venv", "venv", "target", "dist", "build", "__pycache__"}
MAX_DOC_READ = 4 << 20         # a doc larger than this is sized by stat, not read
GIT_TIMEOUT_S = 10
CHECK_WORKTREE_MAX_SECONDS = 10.0  # total wall-time budget across all git worktree calls in check()
BACKUP_KEEP = 3
BACKUP_RE = re.compile(r"^config\.toml\.docbudget-bak-\d{8}T\d{6}Z$")
LOCK_WAIT_S = 30.0
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_UNSAFE_CATEGORIES = ("Cc", "Cf", "Zl", "Zp")

SESSION_FILES = 40             # newest session files examined
SESSION_HEAD_BYTES = 1 << 20   # per file
SESSION_TOTAL_BYTES = 16 << 20 # total bytes across all session files
SESSION_MAX_SECONDS = 5.0      # total wall-time cap for session-log scan
SESSION_MAX_STAT_ENTRIES = 1000
COMBINED_RE = re.compile(
    rb"Combined user instructions use (\d{1,20}) bytes, above the (\d{1,20})-byte `project_doc_max_bytes` setting"
)
TRUNC_RE = re.compile(
    rb"Loaded only (\d{1,20}) of (\d{1,20}) bytes from `[^`\r\n]{0,1024}`[^\"\r\n]{0,200}?under the (\d{1,20})-byte project instruction budget"
)
EXHAUSTED_RE = re.compile(
    rb"The (\d{1,20})-byte project instruction budget was exhausted"
    rb"|Skipped project (?:instructions|doc)[^\"\r\n]{0,1024}?because the (\d{1,20})-byte budget was exhausted"
)


class BudgetError(Exception):
    """A usage, parse or I/O problem (CLI exit 2)."""


# --------------------------------------------------------------------------- safety helpers

def _has_unsafe_path_chars(raw: str) -> bool:
    return "\0" in raw or any(unicodedata.category(ch) in _UNSAFE_CATEGORIES for ch in raw)


def _sanitize_text(text: str) -> str:
    """Strip control, bidi/format, and Unicode line/paragraph separator characters."""
    return "".join(ch for ch in text if unicodedata.category(ch) not in _UNSAFE_CATEGORIES)


def _close_fd_quiet(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def _validate_path(path: Any, label: str = "path") -> str:
    if isinstance(path, (Path, str)):
        raw = str(path)
    else:
        try:
            raw = os.fspath(path)
        except TypeError as exc:
            raise BudgetError(f"invalid {label}: expected a filesystem path") from exc
        if not isinstance(raw, str):
            raise BudgetError(f"invalid {label}: expected a text path")
    if not raw or _has_unsafe_path_chars(raw):
        raise BudgetError(f"invalid {label}: empty or contains control/bidi characters")
    return raw


def _safe_home(env: Mapping[str, str] | None = None) -> Path:
    """Return validated absolute HOME from env without any pwd fallback."""
    e = os.environ if env is None else env
    raw = e.get("HOME", "")
    if not isinstance(raw, str) or not raw:
        raise BudgetError("HOME is unset or empty")
    if raw != raw.strip():
        raise BudgetError("invalid HOME: leading or trailing whitespace")
    if _has_unsafe_path_chars(raw):
        raise BudgetError("invalid HOME: contains control or bidi characters")
    p = Path(raw)
    if not p.is_absolute():
        raise BudgetError("invalid HOME: must be an absolute path")
    return p


def _expand_user_path(raw: str, env: Mapping[str, str], label: str) -> Path:
    if not isinstance(raw, str):
        raise BudgetError(f"invalid {label}: expected a string path")
    if not raw or raw != raw.strip() or _has_unsafe_path_chars(raw):
        raise BudgetError(f"invalid {label}: empty, outer whitespace, or control/bidi characters")
    if raw == "~":
        return _safe_home(env)
    if raw.startswith("~/"):
        rest = raw[2:].lstrip("/")
        return _safe_home(env) / rest if rest else _safe_home(env)
    if raw.startswith("~"):
        raise BudgetError(f"invalid {label}: unsupported user expansion")
    return Path(raw)


def _resolve_home(home: Path | None) -> Path:
    if home is None:
        return codex_home()
    raw = _validate_path(home, "home")
    if raw.startswith("~"):
        return _expand_user_path(raw, os.environ, "home")
    return Path(raw)


# --------------------------------------------------------------------------- paths / config

def codex_home(env: Mapping[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    raw = e.get("CODEX_HOME")
    if raw is None or raw == "":
        return _safe_home(e) / ".codex"
    return _expand_user_path(raw, e, "CODEX_HOME")


def config_path(home: Path) -> Path:
    return home / "config.toml"


def read_config(path: Path) -> tuple[str, dict[str, Any]]:
    """(raw text, parsed table). A missing file is ('', {}); malformed/symlink TOML raises BudgetError."""
    raw, cfg, _ = _read_config_nofollow(path, verb="read")
    return raw, cfg


def effective_limit(cfg: dict[str, Any]) -> tuple[int, bool]:
    """(limit, key_present). Codex has no per-profile override of this key (top-level only)."""
    if KEY not in cfg:
        return DEFAULT_LIMIT, False
    value = cfg[KEY]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise BudgetError(f"{KEY} must be a non-negative integer")
    return value, True


def root_markers(cfg: dict[str, Any]) -> list[str]:
    value = cfg.get("project_root_markers")
    if isinstance(value, list) and all(isinstance(m, str) for m in value):
        return list(value)
    return list(DEFAULT_ROOT_MARKERS)


def fallback_names(cfg: dict[str, Any]) -> list[str]:
    names = [LOCAL_NAME, DEFAULT_NAME]
    extra = cfg.get("project_doc_fallback_filenames")
    if isinstance(extra, list):
        for n in extra:
            if (isinstance(n, str) and n and n not in (".", "..") and "/" not in n
                    and "\0" not in n and n not in names):
                names.append(n)
    return names


# --------------------------------------------------------------------------- doc sizing

def _exists(p: Path) -> bool:
    try:
        return p.exists()
    except OSError:  # e.g. PermissionError on an unreadable worktree
        return False


def _is_dir(p: Path) -> bool:
    try:
        return p.is_dir()
    except OSError:
        return False


def _doc_bytes(path: Path) -> int | None:
    """Bytes Codex would load from `path` (None: not a regular file, or blank)."""
    try:
        raw_path = _validate_path(path, "doc")
        # Follows symlinks, like Codex, while avoiding FIFO blocking via O_NONBLOCK.
        fd = os.open(raw_path, os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC)
    except (BudgetError, OSError):
        return None
    fh = None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > MAX_DOC_READ:
            return st.st_size
        fh = os.fdopen(fd, "rb")
        with fh:
            data = fh.read(MAX_DOC_READ + 1)
    except OSError:
        return None
    finally:
        if fh is None:
            _close_fd_quiet(fd)
    if len(data) > MAX_DOC_READ:
        return len(data)
    return len(data) if data.decode("utf-8", "replace").strip() else None


def global_doc(home: Path) -> tuple[Path, int] | None:
    """Global user instructions: AGENTS.override.md, else AGENTS.md; Codex trims the text."""
    for name in (LOCAL_NAME, DEFAULT_NAME):
        p = home / name
        try:
            raw_path = _validate_path(p, "global doc")
            # Follows symlinks, like Codex, while avoiding FIFO blocking via O_NONBLOCK.
            fd = os.open(raw_path, os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC)
        except (BudgetError, OSError):
            continue
        fh = None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size > MAX_DOC_READ:
                return p, st.st_size
            fh = os.fdopen(fd, "rb")
            with fh:
                data = fh.read(MAX_DOC_READ + 1)
        except OSError:
            continue
        finally:
            if fh is None:
                _close_fd_quiet(fd)
        if len(data) > MAX_DOC_READ:
            return p, len(data)
        text = data.decode("utf-8", "replace").strip()
        if text:
            return p, len(text.encode("utf-8"))
    return None


def project_docs(cwd: Path, markers: list[str], names: list[str]) -> list[tuple[Path, int]]:
    """Project instruction files Codex loads for `cwd`, root first."""
    cwd = cwd.resolve()
    chain = [cwd]
    if markers:
        root = None
        for d in [cwd, *cwd.parents]:
            if any(_exists(d / m) for m in markers):
                root = d
                break
        if root is not None:
            chain = []
            cur = cwd
            while True:
                chain.append(cur)
                if cur == root or cur.parent == cur:
                    break
                cur = cur.parent
            chain.reverse()
    found: list[tuple[Path, int]] = []
    for d in chain:
        for name in names:  # first existing candidate per directory wins
            p = d / name
            try:
                is_file = p.is_file()
            except OSError:
                is_file = False
            if is_file:
                size = _doc_bytes(p)
                if size is not None:
                    found.append((p, size))
                break
    return found


def combined_bytes(global_size: int, project_sizes: list[int]) -> int:
    """Length of the model-visible text Codex builds (legacy single-environment layout)."""
    total = global_size
    has_previous = global_size > 0
    for i, size in enumerate(project_sizes):
        if has_previous:
            total += len(PROJECT_SEPARATOR) if i == 0 else len(ENTRY_SEPARATOR)
        total += size
        has_previous = True
    return total


def next_pow2(n: int) -> int:
    return 1 if n <= 1 else 1 << (n - 1).bit_length()


def target_limit(largest_combined: int) -> tuple[int, bool]:
    """(target, over_cap). max(262144, next pow2 >= 2 x largest), capped at MAX_TARGET."""
    want = max(FLOOR_TARGET, next_pow2(2 * largest_combined))
    if want > MAX_TARGET:
        return MAX_TARGET, True
    return want, False


# --------------------------------------------------------------------------- projects

def _git_worktrees(repo: Path, *, timeout: float = GIT_TIMEOUT_S) -> list[Path]:
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    try:
        r = subprocess.run(
            ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
            capture_output=True, text=True, timeout=max(0.01, timeout), env=env, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if r.returncode != 0:
        return []
    out: list[Path] = []
    for line in r.stdout.splitlines():
        if line.startswith("worktree "):
            p = Path(line[len("worktree "):])
            if _is_dir(p):
                out.append(p)
        if len(out) >= MAX_WORKTREES_PER_REPO:
            break
    return out


def enumerate_projects(
    cfg: dict[str, Any],
    *,
    worktree_max_seconds: float = CHECK_WORKTREE_MAX_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[list[tuple[Path, str]], list[str]]:
    """[(path, source)] for every trusted `[projects."<path>"]` entry that exists, plus each git
    worktree of those repos (bounded by count and wall-time). Untrusted projects are skipped."""
    notes: list[str] = []
    projects = cfg.get("projects")
    seen: set[Path] = set()
    rows: list[tuple[Path, str]] = []
    if not isinstance(projects, dict):
        return rows, notes
    wt_deadline = clock() + max(0.0, worktree_max_seconds)
    wt_capped = False
    for raw, meta in projects.items():
        if len(rows) >= MAX_PROJECTS:
            notes.append(f"project list capped at {MAX_PROJECTS}")
            break
        if isinstance(meta, dict) and meta.get("trust_level") == "untrusted":
            continue
        p = Path(raw)
        if not p.is_absolute() or not _is_dir(p):
            continue
        try:
            real = p.resolve()
        except OSError:
            continue
        if real not in seen:
            seen.add(real)
            rows.append((real, "config"))
        if wt_capped:
            continue
        remaining = wt_deadline - clock()
        if remaining <= 0:
            wt_capped = True
            notes.append(f"worktree enumeration stopped after {worktree_max_seconds:g}s wall-time budget")
            continue
        for wt in _git_worktrees(real, timeout=min(float(GIT_TIMEOUT_S), remaining)):
            if len(rows) >= MAX_PROJECTS:
                break
            try:
                wreal = wt.resolve()
            except OSError:
                continue
            if wreal not in seen:
                seen.add(wreal)
                rows.append((wreal, "worktree"))
    return rows, notes


def _nested_instruction_dirs(root: Path, names: list[str]) -> list[Path]:
    """Subdirectories (depth <= NESTED_DEPTH) of `root` holding their own instruction file."""
    found: list[Path] = []
    budget = MAX_NESTED_DIRS
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack and budget > 0:
        d, depth = stack.pop()
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except OSError:
            continue
        for e in entries:
            budget -= 1
            if budget <= 0:
                break
            try:
                if not e.is_dir(follow_symlinks=False) or e.name in SKIP_DIRS or e.name.startswith("."):
                    continue
            except OSError:
                continue
            sub = Path(e.path)
            if any(_exists(sub / n) for n in names):
                found.append(sub)
            if depth + 1 < NESTED_DEPTH:
                stack.append((sub, depth + 1))
    return found


# --------------------------------------------------------------------------- session logs

def _string_values(obj: Any, depth: int = 0):
    if depth > 8:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _string_values(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            yield from _string_values(v, depth + 1)


def _newest_session_files(
    root: Path,
    limit: int,
    *,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[list[Path], bool, bool]:
    """Newest `limit` rollout files by walking the YYYY/MM/DD tree newest-first (bounded).

    Returns `(paths, has_more_files, timed_out)`.
    """
    out: list[tuple[float, Path]] = []
    if not _is_dir(root):
        return [], False, False

    def expired() -> bool:
        return deadline is not None and clock() >= deadline

    def names_desc(d: Path) -> list[os.DirEntry]:
        try:
            return sorted(os.scandir(d), key=lambda e: e.name, reverse=True)
        except OSError:
            return []

    has_more = False
    stat_count = 0
    for y in names_desc(root):
        if expired():
            out.sort(key=lambda t: t[0], reverse=True)
            return [p for _, p in out[:max(0, limit)]], has_more, True
        if not y.is_dir(follow_symlinks=False):
            continue
        for m in names_desc(Path(y.path)):
            if expired():
                out.sort(key=lambda t: t[0], reverse=True)
                return [p for _, p in out[:max(0, limit)]], has_more, True
            if not m.is_dir(follow_symlinks=False):
                continue
            for day in names_desc(Path(m.path)):
                if expired():
                    out.sort(key=lambda t: t[0], reverse=True)
                    return [p for _, p in out[:max(0, limit)]], has_more, True
                if not day.is_dir(follow_symlinks=False):
                    continue
                for f in names_desc(Path(day.path)):
                    if expired():
                        out.sort(key=lambda t: t[0], reverse=True)
                        return [p for _, p in out[:max(0, limit)]], has_more, True
                    if f.is_file(follow_symlinks=False) and f.name.endswith(".jsonl"):
                        if limit <= 0:
                            return [], True, False
                        stat_count += 1
                        if stat_count > SESSION_MAX_STAT_ENTRIES:
                            has_more = True
                            break
                        try:
                            out.append((f.stat(follow_symlinks=False).st_mtime, Path(f.path)))
                        except OSError:
                            continue
                if len(out) > limit or has_more:
                    has_more = True
                    break
            if has_more:
                break
        if has_more:
            break
    out.sort(key=lambda t: t[0], reverse=True)
    return [p for _, p in out[:max(0, limit)]], has_more, False


def _parse_session_hit(b: bytes, rel: str, mtime: str) -> dict[str, Any] | None:
    """Match a Codex budget warning at position 0; guard int() against ValueError (F1)."""
    try:
        m = COMBINED_RE.match(b)
        if m:
            return {
                "file": rel, "mtime": mtime, "kind": "combined-over-budget",
                "bytes": int(m.group(1)), "limit": int(m.group(2)),
            }
        m = TRUNC_RE.match(b)
        if m:
            return {
                "file": rel, "mtime": mtime, "kind": "project-doc-truncated",
                "bytes": int(m.group(2)), "loaded": int(m.group(1)), "limit": int(m.group(3)),
            }
        m = EXHAUSTED_RE.match(b)
        if m:
            return {
                "file": rel, "mtime": mtime, "kind": "budget-exhausted",
                "limit": int(m.group(1) or m.group(2)),
            }
    except ValueError:
        return None
    return None


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float: {token!r}")
    return val


def _strict_json_loads(raw: bytes) -> Any:
    """Parse JSON rejecting duplicate keys, NaN/Infinity, and overflowing floats while keeping parse_int=str."""
    return json.loads(
        raw,
        parse_int=str,
        parse_float=_parse_finite_float,
        parse_constant=_reject_non_finite_constant,
        object_pairs_hook=_no_duplicate_keys,
    )


def scan_sessions(
    home: Path,
    *,
    max_files: int = SESSION_FILES,
    head_bytes: int = SESSION_HEAD_BYTES,
    total_bytes: int = SESSION_TOTAL_BYTES,
    max_seconds: float = SESSION_MAX_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Look for Codex's budget warnings in recent session logs. Ids, paths and numbers only.

    A hit is a JSON string value that *starts with* the warning (an agent quoting it mid-sentence
    does not count). Reads at most `head_bytes` per file, `total_bytes` overall, `max_files` files,
    and stops once `max_seconds` of wall time has elapsed; reports truncation metadata in the result.
    """
    home = Path(_validate_path(home, "home"))
    root = home / "sessions"
    budget = {
        "max_files": max_files,
        "head_bytes": head_bytes,
        "total_bytes": total_bytes,
        "max_seconds": max_seconds,
    }
    hits: list[dict[str, Any]] = []
    scanned = 0
    spent = 0
    if not _is_dir(root):
        return {
            "scanned_files": 0, "scanned_bytes": 0, "hits": [],
            "truncated": False, "stop_reason": None, "budget": budget,
        }
    start = clock()
    deadline = start + max(0.0, max_seconds)
    if max_seconds <= 0 or clock() >= deadline:
        return {
            "scanned_files": 0, "scanned_bytes": 0, "hits": [],
            "truncated": True, "stop_reason": "time_budget", "budget": budget,
        }

    files, has_more_files, timed_out = _newest_session_files(
        root, max_files, deadline=deadline, clock=clock,
    )
    stop_reason: str | None = "time_budget" if timed_out else None
    truncated = timed_out
    head_capped = False

    if not timed_out:
        for path in files:
            if clock() >= deadline:
                truncated = True
                stop_reason = "time_budget"
                break
            if spent >= total_bytes:
                truncated = True
                stop_reason = "byte_budget"
                break
            try:
                raw_path = _validate_path(path, "session file")
                fd = os.open(raw_path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
            except (BudgetError, OSError):
                continue
            fh = None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                fh = os.fdopen(fd, "rb")
                with fh:
                    remaining_total = max(0, total_bytes - spent)
                    to_read = min(max(0, head_bytes), remaining_total)
                    blob = fh.read(to_read)
            except OSError:
                continue
            finally:
                if fh is None:
                    _close_fd_quiet(fd)
            spent += len(blob)
            scanned += 1
            if st.st_size > to_read:
                if remaining_total < st.st_size and remaining_total <= max(0, head_bytes):
                    truncated = True
                    if stop_reason is None:
                        stop_reason = "byte_budget"
                else:
                    head_capped = True
            if not (COMBINED_RE.search(blob) or TRUNC_RE.search(blob) or EXHAUSTED_RE.search(blob)):
                continue
            rel = str(path.relative_to(root)) if path.is_relative_to(root) else path.name
            mtime = datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            for line in blob.split(b"\n"):
                if clock() >= deadline:
                    truncated = True
                    stop_reason = "time_budget"
                    break
                if not (COMBINED_RE.search(line) or TRUNC_RE.search(line) or EXHAUSTED_RE.search(line)):
                    continue
                try:
                    rec = _strict_json_loads(line)
                except (ValueError, OverflowError, RecursionError):
                    continue
                for s in _string_values(rec):
                    hit = _parse_session_hit(s.encode("utf-8", "replace"), rel, mtime)
                    if hit is not None:
                        hits.append(hit)
                        break
            if stop_reason == "time_budget":
                break

    if stop_reason is None:
        if has_more_files:
            truncated = True
            stop_reason = "file_budget"
        elif head_capped:
            truncated = True
            stop_reason = "head_bytes"

    return {
        "scanned_files": scanned,
        "scanned_bytes": spent,
        "hits": hits,
        "truncated": truncated,
        "stop_reason": stop_reason,
        "budget": budget,
    }


# --------------------------------------------------------------------------- check

def check(
    home: Path | None = None,
    *,
    scan: bool = True,
    session_max_files: int = SESSION_FILES,
    session_head_bytes: int = SESSION_HEAD_BYTES,
    session_total_bytes: int = SESSION_TOTAL_BYTES,
    session_max_seconds: float = SESSION_MAX_SECONDS,
    worktree_max_seconds: float = CHECK_WORKTREE_MAX_SECONDS,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Read-only report. Raises BudgetError on unreadable/malformed config."""
    home = _resolve_home(home)
    report: dict[str, Any] = {
        "codex_home": str(home), "installed": _is_dir(home), "config": str(config_path(home)),
        "limit": DEFAULT_LIMIT, "key_present": False, "target": FLOOR_TARGET,
        "status": "ok", "warnings": [], "projects": [], "sessions": None,
    }
    if not _is_dir(home):
        report["status"] = "not-installed"
        return report
    _, cfg = read_config(config_path(home))
    limit, present = effective_limit(cfg)
    report["limit"], report["key_present"] = limit, present
    markers, names = root_markers(cfg), fallback_names(cfg)
    g = global_doc(home)
    gsize = g[1] if g else 0
    report["global"] = {"path": str(g[0]) if g else None, "bytes": gsize}
    rows: list[dict[str, Any]] = []
    plist, notes = enumerate_projects(cfg, worktree_max_seconds=worktree_max_seconds, clock=clock)
    report["warnings"].extend(notes)
    for path, source in plist:
        docs = project_docs(path, markers, names)
        variants = [("", docs)]
        for sub in _nested_instruction_dirs(path, names):
            variants.append((str(sub.relative_to(path)), project_docs(sub, markers, names)))
        for rel, d in variants:
            sz = [s for _, s in d]
            comb = combined_bytes(gsize, sz)
            rows.append({
                "path": str(path / rel) if rel else str(path), "source": source,
                "project_bytes": sum(sz), "docs": len(d), "combined_bytes": comb,
                "headroom": limit - comb, "project_truncated": sum(sz) > limit,
                "over_warning_threshold": comb > limit,
            })
    report["projects"] = rows
    largest = max([r["combined_bytes"] for r in rows] + [combined_bytes(gsize, [])])
    report["largest_combined"] = largest
    report["largest_project"] = max((r["path"] for r in rows if r["combined_bytes"] == largest), default=None)
    target, over_cap = target_limit(largest)
    report["target"] = target
    if over_cap:
        report["warnings"].append(
            f"LOUD: largest combined instruction text is {largest} bytes; 2x does not fit the "
            f"{MAX_TARGET}-byte cap. An instruction file grew absurdly: trim it ({report['largest_project']})."
        )
    elif largest > MAX_TARGET // 2:
        report["warnings"].append(f"largest combined instruction text {largest} bytes is over half the cap; trim it")
    if limit == 0:
        report["status"] = "disabled"  # 0 turns project docs off in Codex: deliberate, never raised
    elif limit < target:
        report["status"] = "below"
    if scan:
        report["sessions"] = scan_sessions(
            home,
            max_files=session_max_files,
            head_bytes=session_head_bytes,
            total_bytes=session_total_bytes,
            max_seconds=session_max_seconds,
            clock=clock,
        )
    return report


def exit_code(report: dict[str, Any]) -> int:
    return 1 if report.get("status") == "below" else 0


def format_text(report: dict[str, Any]) -> str:
    if report["status"] == "not-installed":
        return f"codex-doc-budget: no Codex home at {report['codex_home']} (nothing to check)"
    lines = [
        f"codex-doc-budget: limit {report['limit']} ({'set' if report['key_present'] else 'default, key absent'}),"
        f" target {report['target']}, largest combined {report.get('largest_combined', 0)}"
        f" -> {report['status'].upper()}",
        f"  global: {report['global']['bytes']} B ({report['global']['path']})",
    ]
    for r in sorted(report["projects"], key=lambda r: -r["combined_bytes"])[:12]:
        flag = " TRUNCATED" if r["project_truncated"] else (" warn" if r["over_warning_threshold"] else "")
        lines.append(f"  {r['combined_bytes']:>8} B  headroom {r['headroom']:>8}  {r['path']}{flag}")
    if len(report["projects"]) > 12:
        lines.append(f"  ... {len(report['projects']) - 12} more rows (use --json)")
    for w in report["warnings"]:
        lines.append(f"  WARNING {w}")
    s = report.get("sessions")
    if s is not None:
        suffix = f" (truncated: {s['stop_reason']})" if s.get("truncated") else ""
        lines.append(
            f"  session logs: {len(s['hits'])} warning(s) in {s['scanned_files']} recent file(s),"
            f" {s['scanned_bytes']} B{suffix}"
        )
        for h in s["hits"][:5]:
            lines.append(f"    {h['mtime']} {h['kind']} {h.get('bytes', '')} limit {h['limit']} {h['file']}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- fix

_TABLE_RE = re.compile(r"^\s*\[")
_KEY_RE = re.compile(rf"^(\s*{KEY}\s*=\s*)([0-9_]+)(\s*(?:#.*)?)$")


def edit_text(raw: str, new_value: int) -> str:
    """Set the one top-level key; every other byte of `raw` is preserved."""
    lines = raw.splitlines(keepends=True)
    first_table = next((i for i, ln in enumerate(lines) if _TABLE_RE.match(ln)), len(lines))
    for i in range(first_table):
        m = _KEY_RE.match(lines[i].rstrip("\r\n"))
        if m:
            eol = lines[i][len(lines[i].rstrip("\r\n")):] or "\n"
            lines[i] = f"{m.group(1)}{new_value}{m.group(3)}{eol}"
            return "".join(lines)
    note = "# Raised by ade-codex-doc-budget (docs/codex-doc-budget.md); raise-only.\n"
    new = [note, f"{KEY} = {new_value}\n"]
    insert_at = first_table
    while insert_at > 0 and not lines[insert_at - 1].strip():
        insert_at -= 1
    if insert_at > 0 and not lines[insert_at - 1].endswith("\n"):
        lines[insert_at - 1] += "\n"
    lines[insert_at:insert_at] = new
    return "".join(lines)


def _prune_backups(directory: Path, *, dir_fd: int | None = None) -> None:
    mine = sorted(p for p in directory.iterdir() if BACKUP_RE.match(p.name))
    for old in mine[:-BACKUP_KEEP]:
        try:
            if dir_fd is None:
                old.unlink()
            else:
                os.unlink(old.name, dir_fd=dir_fd)
        except OSError:
            pass


def _lstat_real_dir(path: Path, label: str = "directory") -> os.stat_result:
    """Verify `path` is a real (non-symlink) directory via lstat."""
    raw = _validate_path(path, label)
    try:
        lst = os.lstat(raw)
    except OSError as exc:
        raise BudgetError(f"cannot stat {label} {raw}: {exc.__class__.__name__}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise BudgetError(f"refusing to use symlinked {label}: {raw}")
    if not stat.S_ISDIR(lst.st_mode):
        raise BudgetError(f"refusing to use non-directory {label}: {raw}")
    return lst


def _lstat_regular_or_missing(
    path: Path,
    label: str = "config",
    *,
    verb: str = "edit",
    dir_fd: int | None = None,
) -> os.stat_result | None:
    """Return lstat for a regular file, None if absent, or raise BudgetError on symlink/non-regular."""
    raw = _validate_path(path, label)
    target = Path(raw).name if dir_fd is not None else raw
    if dir_fd is not None and (not target or target in (".", "..")):
        raise BudgetError(f"invalid {label}: bad basename")
    try:
        lst = os.lstat(target) if dir_fd is None else os.lstat(target, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise BudgetError(f"cannot stat {label} {raw}: {exc.__class__.__name__}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise BudgetError(f"refusing to {verb} symlinked {label}: {raw}")
    if not stat.S_ISREG(lst.st_mode):
        raise BudgetError(f"refusing to {verb} non-regular {label}: {raw}")
    return lst


def _read_config_nofollow(
    path: Path,
    *,
    verb: str = "read",
    dir_fd: int | None = None,
) -> tuple[str, dict[str, Any], int | None]:
    """Read and parse TOML without following symlinks (F4). Returns (raw, table, file_mode | None)."""
    raw_path = _validate_path(path, "config")
    p = Path(raw_path)
    if dir_fd is not None and (not p.name or p.name in (".", "..")):
        raise BudgetError(f"invalid config: bad basename: {raw_path}")
    if _lstat_regular_or_missing(p, "config", verb=verb, dir_fd=dir_fd) is None:
        return "", {}, None
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(raw_path, flags) if dir_fd is None else os.open(p.name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return "", {}, None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BudgetError(f"refusing to {verb} symlinked config: {raw_path}") from exc
        raise BudgetError(f"cannot read {raw_path}: {exc.__class__.__name__}") from exc
    fh = None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise BudgetError(f"refusing to {verb} non-regular config: {raw_path}")
        mode = fst.st_mode & 0o777
        fh = os.fdopen(fd, "rb")
        with fh:
            raw_bytes = fh.read()
    except BudgetError:
        raise
    except OSError as exc:
        raise BudgetError(f"cannot read {raw_path}: {exc.__class__.__name__}") from exc
    finally:
        if fh is None:
            _close_fd_quiet(fd)
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BudgetError(f"cannot read {raw_path}: {exc.__class__.__name__}") from exc
    try:
        return raw, tomllib.loads(raw), mode
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        raise BudgetError(f"{raw_path} is not valid TOML: {exc}") from exc


def _acquire_lock(path: Path) -> int:
    raw_path = _validate_path(path, "lock")
    p = Path(raw_path)
    _lstat_real_dir(p.parent, "lock directory")
    flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(raw_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BudgetError(f"refusing to lock symlink: {raw_path}") from exc
        raise BudgetError(f"cannot lock {raw_path}: {exc.strerror or exc.__class__.__name__}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BudgetError(f"refusing to lock non-regular file: {raw_path}")
        os.fchmod(fd, 0o600)
    except BudgetError:
        _close_fd_quiet(fd)
        raise
    except OSError as exc:
        _close_fd_quiet(fd)
        raise BudgetError(f"cannot lock {raw_path}: {exc.strerror or exc.__class__.__name__}") from exc
    except BaseException:
        _close_fd_quiet(fd)
        raise
    deadline = time.monotonic() + LOCK_WAIT_S
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EACCES):
                _close_fd_quiet(fd)
                raise BudgetError(f"cannot lock {raw_path}: {exc.strerror or exc.__class__.__name__}") from exc
            if time.monotonic() >= deadline:
                _close_fd_quiet(fd)
                raise BudgetError(f"timed out waiting for the lock {raw_path}") from exc
            time.sleep(0.1)


def _release_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    _close_fd_quiet(fd)


def fix(home: Path | None = None, *, dry_run: bool = False, target: int | None = None) -> dict[str, Any]:
    """Raise `project_doc_max_bytes` to the target; never lower, never touch another key.

    Refuses a symlinked `config.toml` or parent directory (fail closed, F4) instead of replacing
    a symlink with a regular file or writing outside `$CODEX_HOME`. Uses `flock` on
    `config.toml.ade-lock` to serialize concurrent `fix` runs and commits via atomic `os.replace`.
    Against a concurrent external editor that does not hold `config.toml.ade-lock`, there is an
    accepted narrow lost-update window between reading `config.toml` and `os.replace` (F5); the
    pre-edit backup preserves prior contents and the atomic rename ensures `config.toml` is never
    half-written.
    """
    if target is not None and (type(target) is not int or target <= 0 or target > MAX_TARGET):
        raise BudgetError(f"target must be an integer between 1 and {MAX_TARGET}")
    home = _resolve_home(home)
    try:
        hst = os.lstat(home)
    except FileNotFoundError:
        return {"action": "skipped", "reason": "no Codex home", "codex_home": str(home)}
    except OSError as exc:
        raise BudgetError(f"cannot stat Codex home {home}: {exc.__class__.__name__}") from exc
    if stat.S_ISLNK(hst.st_mode):
        raise BudgetError(f"refusing to edit config in symlinked directory: {home}")
    if not stat.S_ISDIR(hst.st_mode):
        return {"action": "skipped", "reason": "no Codex home", "codex_home": str(home)}
    cfg_path = config_path(home)
    try:
        dir_fd = os.open(str(cfg_path.parent), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise BudgetError(f"refusing to edit config in symlinked directory: {cfg_path.parent}") from exc
        raise BudgetError(
            f"cannot open config directory {cfg_path.parent}: {exc.strerror or exc.__class__.__name__}"
        ) from exc
    lock_fd: int | None = None
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise BudgetError(f"refusing to edit config in non-directory: {cfg_path.parent}")
        # Fail closed before taking a lock or touching the directory if config.toml is a symlink (F4).
        _lstat_regular_or_missing(cfg_path, "config", verb="edit", dir_fd=dir_fd)
        # A dry run changes nothing, so it takes no lock and leaves no lock file behind.
        lock_fd = None if dry_run else _acquire_lock(cfg_path.parent / (cfg_path.name + ".ade-lock"))
        raw, cfg, orig_mode = _read_config_nofollow(cfg_path, verb="edit", dir_fd=dir_fd)
        limit, present = effective_limit(cfg)
        if limit == 0:
            return {"action": "noop", "limit": 0, "key_present": present, "reason": "0 disables project docs; left alone"}
        wanted = target if target is not None else check(home, scan=False)["target"]
        if limit >= wanted:
            return {"action": "noop", "limit": limit, "target": wanted, "key_present": present}
        new_raw = edit_text(raw, wanted)
        try:
            new_cfg = tomllib.loads(new_raw)
        except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
            raise BudgetError(f"refusing to write: edited TOML does not parse: {exc}") from exc
        expect = dict(cfg)
        expect[KEY] = wanted
        if new_cfg != expect:
            raise BudgetError("refusing to write: edit would change more than the one key")
        result = {"action": "would-raise" if dry_run else "raised", "from": limit, "limit": wanted,
                  "target": wanted, "key_present": present, "config": str(cfg_path)}
        if dry_run:
            return result
        mode = orig_mode if orig_mode is not None else 0o600
        backup = None
        if orig_mode is not None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = cfg_path.parent / f"config.toml.docbudget-bak-{stamp}"
            _lstat_regular_or_missing(backup, "backup", verb="write", dir_fd=dir_fd)
            try:
                bfd = os.open(
                    backup.name,
                    os.O_WRONLY | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise BudgetError(f"refusing to write symlinked backup: {backup}") from exc
                if exc.errno == errno.ENXIO:
                    raise BudgetError(f"refusing to write non-regular backup: {backup}") from exc
                raise BudgetError(
                    f"cannot write backup {backup}: {exc.strerror or exc.__class__.__name__}"
                ) from exc
            fh_b = None
            try:
                if not stat.S_ISREG(os.fstat(bfd).st_mode):
                    raise BudgetError(f"refusing to write non-regular backup: {backup}")
                os.fchmod(bfd, 0o600)
                os.ftruncate(bfd, 0)
                fh_b = os.fdopen(bfd, "wb")
                with fh_b:
                    fh_b.write(raw.encode("utf-8"))
                    fh_b.flush()
                    os.fsync(fh_b.fileno())
            except BudgetError:
                raise
            except OSError as exc:
                raise BudgetError(
                    f"cannot write backup {backup}: {exc.strerror or exc.__class__.__name__}"
                ) from exc
            finally:
                if fh_b is None:
                    _close_fd_quiet(bfd)
        fd, tmp = tempfile.mkstemp(prefix=".config.toml.", dir=str(cfg_path.parent))
        tmp_name = os.path.basename(tmp)
        fh_t = None
        try:
            try:
                os.fchmod(fd, mode)
                fh_t = os.fdopen(fd, "wb")
                with fh_t:
                    fh_t.write(new_raw.encode("utf-8"))
                    fh_t.flush()
                    os.fsync(fh_t.fileno())
            finally:
                if fh_t is None:
                    _close_fd_quiet(fd)
            _, back, _ = _read_config_nofollow(Path(tmp), verb="verify", dir_fd=dir_fd)
            if back != expect:
                raise BudgetError("verification failed on the temp file; nothing replaced")
            # Re-verify target is not a symlink immediately before atomic rename (F4).
            # Accepted narrow lost-update window vs uncoordinated concurrent editors (F5).
            _lstat_regular_or_missing(cfg_path, "config", verb="edit", dir_fd=dir_fd)
            os.replace(tmp_name, cfg_path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            raise
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            raise BudgetError(
                f"cannot sync config directory {cfg_path.parent}: {exc.strerror or exc.__class__.__name__}"
            ) from exc
        if backup is not None:
            result["backup"] = str(backup)
            _prune_backups(cfg_path.parent, dir_fd=dir_fd)
        return result
    finally:
        if lock_fd is not None:
            _release_lock(lock_fd)
        _close_fd_quiet(dir_fd)


# --------------------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    ap = argparse.ArgumentParser(
        prog="ade-codex-doc-budget",
        description="Detect and fix Codex's project_doc_max_bytes budget (docs/codex-doc-budget.md).",
        epilog="Exit: 0 ok, 1 limit below target (check), 2 error.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    pc = sub.add_parser("check", help="read-only report (no network)")
    pc.add_argument("--json", action="store_true")
    pc.add_argument("--no-sessions", action="store_true", help="skip the session-log scan")
    pf = sub.add_parser("fix", help="raise-only atomic edit of the one key")
    pf.add_argument("--dry-run", action="store_true")
    pf.add_argument("--json", action="store_true")
    try:
        raw_args = sys.argv[1:] if argv is None else argv
        if any(_has_unsafe_path_chars(a) for a in raw_args):
            raise BudgetError("invalid argument: contains control or bidi characters")
        args = ap.parse_args(argv)
        if args.cmd == "check":
            report = check(scan=not args.no_sessions)
            print(
                json.dumps(report, indent=2, sort_keys=True, allow_nan=False)
                if args.json
                else format_text(report)
            )
            return exit_code(report)
        result = fix(dry_run=args.dry_run)
        print(
            json.dumps(result, sort_keys=True, allow_nan=False)
            if args.json
            else " ".join(f"{k}={v}" for k, v in result.items())
        )
        return 0
    except KeyboardInterrupt:
        return 130
    except (BudgetError, OSError, ValueError, OverflowError, RecursionError) as exc:
        msg = _sanitize_text(str(exc)) or exc.__class__.__name__
        print(f"ade-codex-doc-budget: {msg}", file=sys.stderr)
        return 2
