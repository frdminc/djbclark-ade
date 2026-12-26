"""Deterministic SHA-256 digest of active agent instruction files (Issue #1106).

Pure stdlib, read-only, zero subprocesses. Computes per-file SHA-256 hashes and one
combined SHA-256 over the active global (`~`) and repository instruction files so any
seat or handoff record can prove which ruleset was in force without a central authority.
"""
from __future__ import annotations

from collections.abc import Iterable
import glob
import hashlib
import os
import stat
from typing import Any

SCHEMA_VERSION = 1
DEFAULT_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md")
READ_CAP = 2 << 20  # 2 MiB per file cap (matches bin/instruction-lint)


def _coerce_path_str(value: object, field: str) -> str:
    """Validate and convert a path-like input to a non-empty, NUL-free `str`."""
    if not isinstance(value, (str, os.PathLike)):
        raise ValueError(f"invalid {field}: expected str or PathLike[str]")
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {field}: {exc}") from exc
    if not isinstance(raw, str):
        raise ValueError(f"invalid {field}: expected str path, got {type(raw).__name__}")
    if not raw.strip():
        raise ValueError(f"invalid {field}: path must not be empty")
    if "\x00" in raw:
        raise ValueError(f"invalid {field}: path contains NUL byte")
    return raw


def _read_regular_bytes(path: str) -> tuple[bytes | None, str | None]:
    """Read up to READ_CAP bytes from a regular file (following symlinks via realpath).

    Returns (bytes, None) on success or (None, reason) when skipped/unreadable.
    """
    if not isinstance(path, str) or "\x00" in path:
        return None, "invalid path"
    try:
        st = os.stat(path)
    except (OSError, ValueError) as exc:
        return None, f"stat failed: {type(exc).__name__}"
    if not stat.S_ISREG(st.st_mode):
        return None, "not a regular file"
    if st.st_size > READ_CAP:
        return None, f"exceeds {READ_CAP} byte cap"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
    except (OSError, ValueError) as exc:
        return None, f"open failed: {type(exc).__name__}"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "not a regular file"
        if fst.st_size > READ_CAP:
            return None, f"exceeds {READ_CAP} byte cap"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, READ_CAP + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > READ_CAP:
                return None, f"exceeds {READ_CAP} byte cap"
            chunks.append(chunk)
        return b"".join(chunks), None
    except OSError as exc:
        return None, f"read failed: {type(exc).__name__}"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _collect_dir_candidates(base_dir: str, scope: str, prefix: str) -> list[tuple[str, str, str, str]]:
    """Return ordered `(scope, label, abs_path, base_real)` candidates for default instruction files under `base_dir`."""
    if not isinstance(base_dir, str) or "\x00" in base_dir:
        return []
    try:
        base_real = os.path.realpath(base_dir)
    except (OSError, RuntimeError, ValueError):
        return []
    out: list[tuple[str, str, str, str]] = []
    for name in DEFAULT_FILES:
        abs_path = os.path.join(base_dir, name)
        try:
            exists = os.path.lexists(abs_path)
        except (OSError, ValueError):
            continue
        if exists:
            out.append((scope, f"{prefix}{name}", abs_path, base_real))
    try:
        mdc_glob = os.path.join(glob.escape(base_dir), ".cursor", "rules", "*.mdc")
        mdc_paths = sorted(glob.glob(mdc_glob))
    except (OSError, RuntimeError, ValueError):
        mdc_paths = []
    for abs_path in mdc_paths:
        try:
            rel = os.path.relpath(abs_path, base_dir).replace(os.sep, "/")
        except (OSError, RuntimeError, ValueError):
            continue
        out.append((scope, f"{prefix}{rel}", abs_path, base_real))
    return out


def _within_base(real_path: str, base_real: str) -> bool:
    return real_path == base_real or real_path.startswith(base_real.rstrip(os.sep) + os.sep)


def _is_instruction_filename(real_path: str) -> bool:
    base = os.path.basename(real_path)
    return base in DEFAULT_FILES or base.endswith(".mdc")


def _is_unexpanded_tilde(path: str) -> bool:
    """Return True when `expanduser` left a leading `~` or `~/` unexpanded."""
    return path == "~" or path.startswith("~/") or path.startswith("~" + os.sep)


def compute_instruction_digest(
    root: str | os.PathLike[str],
    *,
    home: str | os.PathLike[str] | None = None,
    include_home: bool = True,
    extra_files: Iterable[str | os.PathLike[str]] | None = None,
) -> dict[str, Any]:
    """Compute per-file and combined SHA-256 digests over active instruction files.

    Two checkouts or worktrees of the same repository with identical home and repo
    instruction file contents produce the exact same `combined_sha256` (hashed over
    `(scope, label, file_sha256)` rather than worktree paths). Deduplication by realpath
    is scoped per `(scope, realpath)` so home symlinks into a primary checkout never drop
    the repo-scope file relative to a worktree. Default-collected symlinks whose realpath
    escapes their scope root (`~` for home, `--root` for repo) are allowed only when the
    target basename is itself an instruction-file name (`AGENTS.md`, `CLAUDE.md`,
    `GEMINI.md`, or `*.mdc`, e.g. shared sibling `~/src/cfengine-all/AGENTS.md`); all
    other out-of-root targets (secrets, keys, device nodes) are skipped fail-closed.
    Passing an empty `extra_files` iterable behaves the same as `None` (scans default
    home/repo instruction files).
    """
    root_str = _coerce_path_str(root, "root")
    try:
        abs_root = os.path.abspath(os.path.expanduser(root_str))
        root_is_dir = os.path.isdir(abs_root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValueError(f"invalid root: {exc}") from exc
    if not root_is_dir:
        raise ValueError(f"root is not a directory: {abs_root}")

    extra_list: list[str | os.PathLike[str]] | None = None
    if extra_files is not None:
        if isinstance(extra_files, (str, bytes, bytearray, memoryview)) or not isinstance(extra_files, Iterable):
            raise ValueError("invalid extra_files: expected an iterable of file paths")
        extra_list = list(extra_files)

    candidates: list[tuple[str, str, str, str | None]] = []
    if extra_list:
        for raw in extra_list:
            raw_str = _coerce_path_str(raw, "extra_files entry")
            try:
                expanded_raw = os.path.expanduser(raw_str)
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError(f"invalid extra_files entry: {exc}") from exc
            if _is_unexpanded_tilde(expanded_raw):
                raise ValueError(f"cannot expand home directory in path: {raw_str}")
            try:
                expanded = os.path.abspath(expanded_raw)
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError(f"invalid extra_files entry: {exc}") from exc
            try:
                st = os.stat(expanded)
            except (FileNotFoundError, NotADirectoryError) as exc:
                raise ValueError(f"file does not exist: {raw_str}") from exc
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError(f"cannot access {raw_str}: {type(exc).__name__}") from exc
            if stat.S_ISDIR(st.st_mode):
                raise ValueError(f"is a directory: {raw_str}")
            try:
                rel = os.path.relpath(expanded, abs_root).replace(os.sep, "/")
                label = os.path.realpath(expanded) if (rel == ".." or rel.startswith("../")) else rel
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValueError(f"invalid extra_files entry: {exc}") from exc
            candidates.append(("explicit", label, expanded, None))
    else:
        if include_home:
            abs_home: str | None = None
            if home is not None:
                home_str = _coerce_path_str(home, "home")
                try:
                    expanded_home = os.path.expanduser(home_str)
                except (OSError, RuntimeError, ValueError) as exc:
                    raise ValueError(f"invalid home: {exc}") from exc
                if _is_unexpanded_tilde(expanded_home):
                    raise ValueError(f"cannot expand home directory in path: {home_str}")
                try:
                    abs_home = os.path.abspath(expanded_home)
                except (OSError, RuntimeError, ValueError) as exc:
                    raise ValueError(f"invalid home: {exc}") from exc
            else:
                try:
                    raw_home = os.path.expanduser("~")
                except (OSError, RuntimeError, ValueError):
                    raw_home = ""
                if raw_home and not _is_unexpanded_tilde(raw_home) and "\x00" not in raw_home:
                    try:
                        abs_home = os.path.abspath(raw_home)
                    except (OSError, RuntimeError, ValueError):
                        abs_home = None
            if abs_home is not None:
                try:
                    root_real = os.path.realpath(abs_root)
                except (OSError, RuntimeError, ValueError) as exc:
                    raise ValueError(f"invalid root: {exc}") from exc
                try:
                    home_is_dir = os.path.isdir(abs_home)
                    home_real = os.path.realpath(abs_home) if home_is_dir else None
                except (OSError, RuntimeError, ValueError):
                    home_is_dir = False
                    home_real = None
                if home_is_dir and home_real is not None and home_real != root_real:
                    candidates.extend(_collect_dir_candidates(abs_home, "home", "~/"))
        candidates.extend(_collect_dir_candidates(abs_root, "repo", ""))

    seen_real: dict[tuple[str, str], str] = {}
    entries: list[dict[str, Any]] = []
    skipped: list[str] = []

    for scope, label, abs_path, base_real in candidates:
        try:
            os.stat(abs_path)
        except (FileNotFoundError, NotADirectoryError) as exc:
            if extra_list:
                raise ValueError(f"file does not exist: {label}") from exc
            skipped.append(f"{label}: broken link")
            continue
        except (OSError, RuntimeError, ValueError) as exc:
            if extra_list:
                raise ValueError(f"cannot access {label}: {type(exc).__name__}") from exc
            skipped.append(f"{label}: {type(exc).__name__}")
            continue
        try:
            real = os.path.realpath(abs_path)
        except (OSError, RuntimeError, ValueError) as exc:
            if extra_list:
                raise ValueError(f"cannot resolve {label}: {type(exc).__name__}") from exc
            skipped.append(f"{label}: {type(exc).__name__}")
            continue
        if base_real is not None and not _within_base(real, base_real) and not _is_instruction_filename(real):
            skipped.append(f"{label}: target outside {scope} root")
            continue
        dedup_key = (scope, real)
        if dedup_key in seen_real:
            skipped.append(f"{label}: same file as {seen_real[dedup_key]}")
            continue
        data, err = _read_regular_bytes(real)
        if data is None:
            if extra_list:
                raise ValueError(f"cannot read {label}: {err}")
            skipped.append(f"{label}: {err}")
            continue
        seen_real[dedup_key] = label
        digest = hashlib.sha256(data).hexdigest()
        entries.append({
            "scope": scope,
            "label": label,
            "path": real,
            "sha256": digest,
            "bytes": len(data),
        })

    entries.sort(key=lambda e: (e["scope"], e["label"]))
    combined = hashlib.sha256()
    for e in entries:
        combined.update(f"{e['scope']}:{e['label']}\0{e['sha256']}\n".encode("utf-8"))

    return {
        "schema_version": SCHEMA_VERSION,
        "root": abs_root,
        "combined_sha256": combined.hexdigest(),
        "file_count": len(entries),
        "files": entries,
        "skipped": skipped,
    }
