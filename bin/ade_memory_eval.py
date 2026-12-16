"""ade_memory_eval: read-only, zero-token health check for Markdown memory stores.

Reports staleness/undated share, forgetting health (offline Git deletion/move history or
snapshot stats), and churn/size-cap pressure. Emits only scrubbed paths, 1-based line numbers,
counts, sizes, ratios, and ages in days (never note text or raw dates).
Prior art: gizmax/Sandcastle memory-eval pattern (ideas only, clean-room).
"""
from __future__ import annotations

import argparse
import contextlib
import datetime
import errno
import json
import os
import re
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPORT_VERSION, EXIT_OK, EXIT_WARN, EXIT_USAGE, EXIT_ERROR = 1, 0, 1, 2, 3
DAY, MAX_FILE_BYTES, MAX_CONFIG_BYTES = 86400.0, 4 * 1024 * 1024, 256 * 1024
MAX_GIT_SNAPSHOT_BYTES, MAX_GIT_SNAPSHOT_FILES = 64 * 1024 * 1024, 10_000
MAX_LOCATIONS, MAX_CHURN_FILES, GIT_TIMEOUT_S = 20, 10, 15
DEFAULT_MAX_AGE_DAYS, DEFAULT_WINDOW_DAYS = 90, 90
CHURN_MIN_REVISIONS, DEFAULT_HERMES_CHAR_LIMIT, DEFAULT_CLAUDE_MEMORY_LINE_LIMIT = 5, 5000, 200

_ALLOWED_GIT_CMDS = frozenset({"rev-parse", "config", "ls-tree", "log"})
_GIT_SAFE_FLAGS = (
    "--no-pager", "--no-optional-locks", "--no-replace-objects",
    "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.useBuiltinFSMonitor=false",
    "-c", "core.attributesFile=/dev/null", "-c", "core.useReplaceRefs=false", "-c", "core.commitGraph=false",
    "-c", "core.quotePath=false", "-c", "diff.external=", "-c", "log.showSignature=false",
    "-c", "log.mailmap=false", "-c", "mailmap.file=", "-c", "mailmap.blob=",
)
_GIT_LOG_FLAGS = ("--no-mailmap", "--no-notes", "--no-show-signature", "--no-ext-diff", "--no-textconv")
_GIT_BASE_ENV = {
    "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1",
    "GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_CONFIG_GLOBAL": "/dev/null", "XDG_CONFIG_HOME": "/dev/null", "GIT_LITERAL_PATHSPECS": "1",
    "GIT_PAGER": "cat", "GIT_ADVICE": "0", "LC_ALL": "C",
}
_GIT_PACK_EXTS = (".pack", ".idx", ".rev", ".bitmap", ".mtimes")
_HEX2_RE, _OID_RE = re.compile(r"^[0-9a-f]{2}$"), re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_CFG_SEC_RE = re.compile(r'\[([A-Za-z0-9-]+(?:\.[A-Za-z0-9.-]+)?)[ \t]*(?:"(?:[^"\\\n]|\\[^\n])*"[ \t]*)?\]')
_CFG_KEY_RE = re.compile(r"([A-Za-z][A-Za-z0-9-]*)[ \t]*(?:(=)[ \t]*|(?=[\n#;]|$))")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SCRUB_RE = re.compile(
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}"
    r"|(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{8,}|S[AOUCNX][A-Z2-7]{56}(?![A-Za-z0-9])|eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+){0,2})"
    r"|-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE|PUBLIC KEY|SIGNATURE)[A-Z ]*-----"
)
_ISO_DATE_RE, _FENCE_RE = re.compile(r"(?<![0-9])(\d{4})-(\d{2})-(\d{2})(?![0-9])"), re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_BULLET_RE, _HEADING_RE = re.compile(r"^[-*+]\s+\S"), re.compile(r"^#{2,3}\s+\S")
_FM_DATE_KEYS = frozenset({"date", "updated", "updated_at", "last_verified", "verified", "verified_at", "modified", "modified_at", "created", "created_at"})
_FM_KEY_RE, _UINT_RE = re.compile(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$"), re.compile(r"^[0-9]{1,9}$")
_GLOB_CHARS, _GLOB_TOK_RE = frozenset("*?["), re.compile(r"\*\*/|\*\*|\*|\?|\[[^\]]+\]|.")


class UsageOrConfigError(Exception):
    """Usage or config error (exit 2, fixed message)."""


class _FixedErrorParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise UsageOrConfigError("invalid arguments (use --help for usage)")


@dataclass
class StoreSpec:
    name: str
    kind: str
    root: Path
    rel_files: list[Path]
    file_caps: dict[str, tuple[int, str, str]] = field(default_factory=dict)
    top_level_only: bool = False
    explicit_subset: bool = False
    glob_rx: re.Pattern[str] | None = None
    anchor: Path | None = None
    anchor_prefix: Path = Path(".")


def scrub(text: str) -> str:
    return _SCRUB_RE.sub("[redacted]", _CONTROL_RE.sub("?", text))


def _expand_home(raw: str, home: Path) -> Path:
    return home if raw == "~" else (home / raw[2:] if raw.startswith(("~/", f"~{os.sep}")) else Path(raw))


@contextlib.contextmanager
def _open_dir_beneath(root: Path, relative: Path):
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("path escapes root")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for part in relative.parts:
            if part not in ("", "."):
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
        yield fd
    finally:
        os.close(fd)


def _read_fd_bounded(dir_fd: int, name: str, limit: int) -> tuple[bytes, float]:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(f"exceeds {limit} byte limit")
        return raw, st.st_mtime
    finally:
        if fd >= 0:
            os.close(fd)


def _read_regular_beneath(root: Path, relative: Path, limit: int) -> tuple[bytes, float]:
    """Open regular file beneath root via dir_fd + O_NOFOLLOW; verify S_ISREG on fd and read <= limit + 1."""
    if relative.is_absolute() or ".." in relative.parts or not relative.name:
        raise ValueError("path escapes root")
    with _open_dir_beneath(root, relative.parent) as dir_fd:
        return _read_fd_bounded(dir_fd, relative.name, limit)


def _walk_md_beneath(anchor: Path, *, prefix: Path = Path("."), recursive: bool = True, skip_missing_root: bool = False) -> tuple[list[Path], list[str], bool]:
    """Bounded root-relative walker for regular .md files; opens every segment via dir_fd + O_NOFOLLOW."""
    files, errors, stack, root_ok = [], [], [Path(".")], True
    display_root = anchor if prefix == Path(".") else anchor / prefix
    while stack:
        rel_dir = stack.pop()
        open_rel = prefix if rel_dir == Path(".") else (rel_dir if prefix == Path(".") else prefix / rel_dir)
        try:
            with _open_dir_beneath(anchor, open_rel) as dir_fd, os.scandir(dir_fd) as it:
                subdirs = []
                for e in sorted(it, key=lambda x: x.name):
                    if e.name.startswith(".") or e.is_symlink():
                        continue
                    rel = Path(e.name) if rel_dir == Path(".") else rel_dir / e.name
                    if e.is_dir(follow_symlinks=False):
                        if recursive:
                            subdirs.append(rel)
                    elif e.name.lower().endswith(".md") and e.is_file(follow_symlinks=False):
                        files.append(rel)
                stack.extend(reversed(subdirs))
        except OSError as exc:
            if skip_missing_root and rel_dir == Path(".") and exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
                root_ok = False
                continue
            errors.append(f"{scrub(str(display_root if rel_dir == Path('.') else display_root / rel_dir))}: {exc.strerror or type(exc).__name__}")
    return sorted(files, key=lambda p: p.as_posix()), errors, root_ok


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    tbl = {"**/": "(?:.+/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
    def _rep(m: re.Match[str]) -> str:
        t = m.group(0)
        if t in tbl:
            return tbl[t]
        if t.startswith("["):
            if len(t) <= 2 or not t.endswith("]"):
                raise UsageOrConfigError("invalid glob pattern")
            inner = t[1:-1].replace("/", "")
            return f"[^{inner[1:]}]" if inner.startswith("!") else f"[{inner}]"
        return re.escape(t)
    try:
        return re.compile("^" + _GLOB_TOK_RE.sub(_rep, pattern) + "$")
    except re.error as exc:
        raise UsageOrConfigError("invalid glob pattern") from exc


def _home_scandir(home_real: Path, rel: Path, *, dirs_only: bool = False) -> list[str] | None:
    """List names inside rel beneath home_real with O_NOFOLLOW on every component; None if absent/symlink."""
    try:
        with _open_dir_beneath(home_real, rel) as fd, os.scandir(fd) as it:
            return sorted(e.name for e in it if not dirs_only or (not e.is_symlink() and e.is_dir(follow_symlinks=False)))
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return None
        raise


def read_hermes_limits(home: Path) -> tuple[dict[str, int], str | None]:
    """Read plain block-mapping memory/user char limits; reject unsupported YAML with exit 2."""
    if not home.is_dir():
        return {}, None
    home_real = Path(os.path.realpath(home))
    try:
        names = _home_scandir(home_real, Path(".hermes"))
    except OSError as exc:
        raise UsageOrConfigError("hermes config: unreadable .hermes directory") from exc
    cfg = next((n for n in ("config.yaml", "config.yml") if names and n in names), None)
    if cfg is None:
        return {}, None
    try:
        raw, _ = _read_regular_beneath(home_real, Path(".hermes") / cfg, MAX_CONFIG_BYTES)
    except (OSError, ValueError) as exc:
        raise UsageOrConfigError("hermes config: unreadable or oversized config.yaml") from exc
    limits, in_mem, child_indent = {}, False, None
    for line in raw.decode("utf-8", errors="replace").lstrip("\ufeff").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if indent == 0:
            if re.match(r"^['\"]memory['\"]\s*:", line) or (re.match(r"^memory\s*:", line) and line.split(":", 1)[1].split("#", 1)[0].strip()):
                raise UsageOrConfigError("hermes config: unsupported memory section syntax")
            in_mem, child_indent = bool(re.match(r"^memory\s*:", line)), None
        elif in_mem:
            child_indent = indent if child_indent is None else child_indent
            if indent != child_indent:
                continue
            if s.startswith("-") or re.match(r"^\s*(?:['\"]<<['\"]|<<)\s*:", line):
                raise UsageOrConfigError("hermes config: unsupported YAML syntax under memory")
            if re.match(r"^\s+['\"](?:memory|user)_char_limit['\"]\s*:", line):
                raise UsageOrConfigError("hermes config: unsupported quoted limit key")
            if m := re.match(r"^\s+(memory_char_limit|user_char_limit)\s*:(.*)$", line):
                val = m.group(2).split("#", 1)[0].strip()
                if not _UINT_RE.fullmatch(val) or int(val) <= 0:
                    raise UsageOrConfigError(f"hermes config: invalid {m.group(1)}")
                limits["MEMORY.md" if m.group(1) == "memory_char_limit" else "USER.md"] = int(val)
    return limits, str(home_real / ".hermes" / cfg)


def read_basic_memory_projects(home: Path) -> list[tuple[str, Path]]:
    """Read project paths from <home>/.basic-memory/config.json (bounded, fail-closed -> exit 2)."""
    if not home.is_dir():
        return []
    home_real = Path(os.path.realpath(home))
    try:
        names = _home_scandir(home_real, Path(".basic-memory"))
    except OSError as exc:
        raise UsageOrConfigError("basic-memory config: unreadable .basic-memory directory") from exc
    if not (names and "config.json" in names):
        return []
    try:
        raw, _ = _read_regular_beneath(home_real, Path(".basic-memory/config.json"), MAX_CONFIG_BYTES)
        data = json.loads(raw.decode("utf-8").lstrip("\ufeff"))
    except (OSError, ValueError, RecursionError) as exc:
        raise UsageOrConfigError("basic-memory config: invalid or unreadable config.json") from exc
    if not isinstance(data, dict) or (data.get("projects") is not None and not isinstance(data.get("projects"), dict)):
        raise UsageOrConfigError("basic-memory config: invalid top-level schema")
    out = []
    for name in sorted(data.get("projects") or {}):
        val = data["projects"][name]
        raw_p = val if isinstance(val, str) else (val.get("path") if isinstance(val, dict) else None)
        if not isinstance(raw_p, str) or not raw_p.strip() or _CONTROL_RE.search(raw_p):
            raise UsageOrConfigError("basic-memory config: invalid project path")
        out.append((str(name), _expand_home(raw_p, home)))
    return out


def _caps_for(is_hermes: bool, home: Path, pre: tuple[dict[str, int], str | None] | None = None) -> dict[str, tuple[int, str, str]]:
    if not is_hermes:
        return {"MEMORY.md": (DEFAULT_CLAUDE_MEMORY_LINE_LIMIT, "lines", "claude-auto-memory-default")}
    limits, cfg = pre if pre is not None else read_hermes_limits(home)
    return {fn: (limits[fn], "chars", cfg) if fn in limits and cfg else (DEFAULT_HERMES_CHAR_LIMIT, "chars", "hermes-default") for fn in ("MEMORY.md", "USER.md")}


def discover_stores(raw_inputs: list[str], home: Path) -> tuple[list[StoreSpec], int, list[str]]:
    """Discover default stores under home, or resolve explicit paths/Markdown globs via one walker."""
    stores, errors, seen, skipped = [], [], set(), 0
    home_real = Path(os.path.realpath(home)) if home.is_dir() else None
    try:
        hreal = str(home_real / ".hermes/memories") if (home_real and _home_scandir(home_real, Path(".hermes/memories")) is not None) else ""
    except OSError:
        hreal = ""

    def _add(name: str, kind: str, root: Path, rels: list[Path], *, caps: dict[str, tuple[int, str, str]], top_only: bool = False, subset: bool = False, glob_rx: re.Pattern[str] | None = None, anchor: Path | None = None, prefix: Path = Path(".")) -> None:
        key = (str(root), ("glob", glob_rx.pattern) if glob_rx else (tuple(rf.as_posix() for rf in rels) if subset else ("*",)))
        if key not in seen:
            seen.add(key)
            stores.append(StoreSpec(name, kind, root, rels, caps, top_level_only=top_only, explicit_subset=subset, glob_rx=glob_rx, anchor=anchor, anchor_prefix=prefix))

    def _scan_default(name: str, kind: str, anchor: Path, prefix: Path, caps: dict[str, tuple[int, str, str]], *, recursive: bool = True) -> None:
        nonlocal skipped
        root = anchor if prefix == Path(".") else anchor / prefix
        if (str(root), ("*",)) in seen:
            return
        rels, werrs, existed = _walk_md_beneath(anchor, prefix=prefix, recursive=recursive, skip_missing_root=prefix != Path("."))
        errors.extend(werrs)
        if not existed:
            return
        if rels:
            _add(name, kind, root, rels, caps=caps, top_only=not recursive, anchor=anchor, prefix=prefix)
        else:
            seen.add((str(root), ("*",)))
            if not werrs:
                skipped += 1

    if not raw_inputs:
        if home_real is None:
            return stores, skipped, errors
        hpre = read_hermes_limits(home)
        _scan_default("hermes", "hermes", home_real, Path(".hermes/memories"), _caps_for(True, home, hpre), recursive=False)
        for pname, ppath in read_basic_memory_projects(home):
            if ppath.is_dir():
                _scan_default(f"basic-memory:{pname}", "basic-memory", Path(os.path.realpath(ppath)), Path("."), _caps_for(False, home))
        try:
            pnames = _home_scandir(home_real, Path(".claude/projects"), dirs_only=True) or []
        except OSError as exc:
            errors.append(f"{scrub(str(home_real / '.claude/projects'))}: {exc.strerror or type(exc).__name__}")
            pnames = []
        for pname in pnames:
            _scan_default(f"claude:{pname}", "claude", home_real, Path(".claude/projects") / pname / "memory", _caps_for(False, home))
        return stores, skipped, errors

    for raw in raw_inputs:
        if "\x00" in raw:
            raise UsageOrConfigError("invalid path argument")
        p = _expand_home(raw, home)
        if any(ch in p.as_posix() for ch in _GLOB_CHARS):
            idx = next(i for i, part in enumerate(p.parts) if any(ch in part for ch in _GLOB_CHARS))
            base_dir, rel_pat = (Path(*p.parts[:idx]) if idx else Path(".")), "/".join(p.parts[idx:])
            rx = _glob_to_regex(rel_pat)
            if not base_dir.is_dir():
                errors.append(f"{scrub(raw)}: glob root does not exist")
                continue
            root = Path(os.path.realpath(base_dir))
            all_md, werrs, _ = _walk_md_beneath(root, recursive=("**" in rel_pat or "/" in rel_pat))
            errors.extend(werrs)
            matched = [rf for rf in all_md if rx.fullmatch(rf.as_posix())]
            if not matched:
                errors.append(f"{scrub(raw)}: glob matched no regular Markdown files")
                continue
            is_h = str(root) == hreal
            _add(root.name or str(root), "explicit", root, matched, caps=_caps_for(is_h, home), top_only=is_h, glob_rx=rx)
        elif not (p.exists() or p.is_symlink()):
            errors.append(f"{scrub(raw)}: path does not exist")
        elif p.is_dir():
            root = Path(os.path.realpath(p))
            is_h = str(root) == hreal
            rels, werrs, _ = _walk_md_beneath(root, recursive=not is_h)
            errors.extend(werrs)
            _add(p.name or str(root), "explicit", root, rels, caps=_caps_for(is_h, home), top_only=is_h)
        else:
            parent = Path(os.path.realpath(p.parent))
            is_h = str(parent) == hreal
            _add(p.name, "explicit", parent, [Path(p.name)], caps=_caps_for(is_h, home), top_only=is_h, subset=True)
    return stores, skipped, errors


def parse_markdown_entries(text: str, today: datetime.date) -> list[tuple[int, int | None]]:
    """Return (1-based line, age_days | None) tuples without retaining note text or raw dates."""
    if not text.strip():
        return []
    max_date, raw_lines = today + datetime.timedelta(days=1), text.splitlines()

    def _dates(s: str) -> list[datetime.date]:
        ds = []
        for m in _ISO_DATE_RE.finditer(s):
            try:
                d = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                if d <= max_date:
                    ds.append(d)
            except ValueError:
                pass
        return ds

    age = lambda ds: max(0, (today - max(ds)).days) if ds else None  # noqa: E731
    has_fm, fm_dates, body_start = False, [], 0
    if raw_lines[0].strip() == "---":
        for i in range(1, len(raw_lines)):
            if raw_lines[i].strip() in ("---", "..."):
                has_fm, body_start = True, i + 1
                for fl in raw_lines[1:i]:
                    if (km := _FM_KEY_RE.match(fl.strip())) and km.group(1).lower() in _FM_DATE_KEYS:
                        fm_dates.extend(_dates(km.group(2)))
                break
    body, fchar, flen = [], "", 0
    for ln in raw_lines[body_start:]:
        m = _FENCE_RE.match(ln)
        if not fchar and m:
            fchar, flen = m.group(1)[0], len(m.group(1))
            body.append("")
        elif fchar:
            if m and m.group(1)[0] == fchar and len(m.group(1)) >= flen:
                fchar, flen = "", 0
            body.append("")
        else:
            body.append(ln)

    if any(ln.strip() == "§" for ln in body):
        entries, seg = [], []
        for idx, ln in enumerate([*body, "§"]):
            if ln.strip() == "§":
                if nb := [(n, t) for n, t in seg if t.strip()]:
                    entries.append((nb[0][0], age(_dates("\n".join(t for _, t in nb)) or fm_dates)))
                seg = []
            else:
                seg.append((body_start + idx + 1, ln))
        return entries
    if has_fm:
        return [(1, age(fm_dates or _dates("\n".join(body))))]
    for rx, stop_h in ((_BULLET_RE, True), (_HEADING_RE, False)):
        if starts := [i for i, ln in enumerate(body) if rx.match(ln)]:
            return [
                (body_start + st + 1, age(_dates("\n".join(body[st:(next((j for j in range(st + 1, end) if body[j].startswith("#")), end) if stop_h else end)]))))
                for idx, st in enumerate(starts) for end in (starts[idx + 1] if idx + 1 < len(starts) else len(body),)
            ]
    return [(1, age(_dates("\n".join(body))))]


class _GitUnavailable(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


def _parse_git_config(raw: bytes) -> tuple[set[str], list[tuple[str, str, str]]]:
    """Strict, fail-closed .git/config parser returning (sections_seen, [(sec, key, val)])."""
    if b"\x00" in raw:
        raise ValueError("NUL byte")
    s = raw.decode("utf-8").lstrip("\ufeff").replace("\r\n", "\n")
    if "\r" in s:
        raise ValueError("bare CR")
    n, i, cur_sec = len(s), 0, None
    sections: set[str] = set()
    entries: list[tuple[str, str, str]] = []
    esc_map = {"n": "\n", "t": "\t", "b": "\b", "\\": "\\", '"': '"'}
    while i < n:
        ch = s[i]
        if ch in " \t\n":
            i += 1
        elif ch in "#;":
            nl = s.find("\n", i)
            i = n if nl < 0 else nl + 1
        elif ch == "[":
            m = _CFG_SEC_RE.match(s, i)
            if not m or m.group(1).endswith(".") or ("." in m.group(1) and '"' in m.group(0)):
                raise ValueError("bad section")
            cur_sec = m.group(1).split(".", 1)[0].lower()
            sections.add(cur_sec)
            i = m.end()
        else:
            m = _CFG_KEY_RE.match(s, i) if cur_sec is not None else None
            if not m:
                raise ValueError("bad config key")
            key, i = m.group(1).lower(), m.end()
            if m.group(2) is None:
                entries.append((cur_sec, key, "true"))
                continue
            vbuf, in_q, end_idx = [], False, 0
            while i < n and (in_q or s[i] not in "\n#;"):
                c = s[i]
                i += 1
                if c == '"':
                    in_q, end_idx = not in_q, len(vbuf)
                elif c == "\\":
                    if i >= n:
                        raise ValueError("dangling escape")
                    esc = s[i]
                    i += 1
                    if esc == "\n":
                        continue
                    if esc not in esc_map:
                        raise ValueError("bad escape")
                    vbuf.append(esc_map[esc])
                    if in_q or esc_map[esc] not in " \t":
                        end_idx = len(vbuf)
                elif c == "\n":
                    raise ValueError("newline in quote")
                else:
                    vbuf.append(c)
                    if in_q or c not in " \t":
                        end_idx = len(vbuf)
            if in_q:
                raise ValueError("unclosed quote")
            entries.append((cur_sec, key, "".join(vbuf[:end_idx])))
    return sections, entries


def _validate_git_config(raw: bytes) -> tuple[str, str]:
    try:
        sections, entries = _parse_git_config(raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise _GitUnavailable("anchor_unavailable") from exc
    if "include" in sections or "includeif" in sections:
        raise _GitUnavailable("anchor_unavailable")
    repo_fmt, obj_fmt, ref_sto, partial = 0, "sha1", "files", False
    for sec, key, val in entries:
        vl = val.lower()
        if sec == "core":
            if key == "repositoryformatversion":
                if val not in ("0", "1"):
                    raise _GitUnavailable("anchor_unavailable")
                repo_fmt = int(val)
            elif key in ("worktree", "splitindex"):
                raise _GitUnavailable("anchor_unavailable")
        elif sec == "extensions":
            if key == "partialclone":
                partial = True
            elif key == "objectformat" and vl in ("sha1", "sha256"):
                obj_fmt = vl
            elif key == "refstorage" and vl in ("files", "reftable"):
                ref_sto = vl
            elif key not in ("preciousobjects", "relativeworktrees", "noop", "noop-v1"):
                raise _GitUnavailable("anchor_unavailable")
        elif sec == "remote" and key == "promisor" and vl not in ("false", "0", "no", "off", ""):
            partial = True
    if partial:
        raise _GitUnavailable("partial_clone")
    return (obj_fmt, ref_sto) if repo_fmt == 1 else ("sha1", "files")


def _must_not_exist(dir_fd: int, name: str) -> None:
    try:
        os.lstat(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    raise _GitUnavailable("anchor_unavailable")


def _snapshot_anchored_git(anchor: Path, anchor_prefix: Path, outer_stack: contextlib.ExitStack) -> tuple[Path, str] | None:
    """Walk anchor->anchor_prefix via dir_fd+O_NOFOLLOW, validate .git, and copy bounded allow-listed metadata."""
    if anchor_prefix.is_absolute() or ".." in anchor_prefix.parts:
        raise _GitUnavailable("anchor_unavailable")
    dflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        with contextlib.ExitStack() as walk:
            def _open_d(parent_fd: int | None, name: str | Path, *, optional: bool = False) -> int:
                try:
                    fd = os.open(name, dflags) if parent_fd is None else os.open(name, dflags, dir_fd=parent_fd)
                except FileNotFoundError:
                    if optional:
                        return -1
                    raise
                walk.callback(os.close, fd)
                return fd

            cur_fd, cur_rel, ancestors = _open_d(None, anchor), Path("."), []
            for part in anchor_prefix.parts:
                if part not in ("", "."):
                    cur_fd = _open_d(cur_fd, part)
                    cur_rel = Path(part) if cur_rel == Path(".") else cur_rel / part
                    ancestors.append((cur_rel, cur_fd))

            git_fd, rel_root = -1, "."
            for rel_anc, d_fd in reversed(ancestors):
                try:
                    st = os.lstat(".git", dir_fd=d_fd)
                except FileNotFoundError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise _GitUnavailable("anchor_unavailable")
                git_fd, rel_root = _open_d(d_fd, ".git"), anchor_prefix.relative_to(rel_anc).as_posix()
                break
            if git_fd < 0:
                return None

            _must_not_exist(git_fd, "commondir")
            _must_not_exist(git_fd, "config.worktree")
            cfg_raw, _ = _read_fd_bounded(git_fd, "config", MAX_CONFIG_BYTES)
            obj_fmt, ref_sto = _validate_git_config(cfg_raw)

            objs_fd = _open_d(git_fd, "objects")
            if (info_fd := _open_d(objs_fd, "info", optional=True)) >= 0:
                _must_not_exist(info_fd, "alternates")
                _must_not_exist(info_fd, "http-alternates")
            pack_fd, pack_names = _open_d(objs_fd, "pack", optional=True), []
            if pack_fd >= 0:
                with os.scandir(pack_fd) as pit:
                    for pe in sorted(pit, key=lambda x: x.name):
                        if pe.is_symlink() or not pe.is_file(follow_symlinks=False):
                            raise _GitUnavailable("anchor_unavailable")
                        if pe.name.endswith(".promisor"):
                            raise _GitUnavailable("partial_clone")
                        if pe.name.endswith(_GIT_PACK_EXTS):
                            pack_names.append(pe.name)
            if (refs_fd := _open_d(git_fd, "refs", optional=True)) >= 0:
                _must_not_exist(refs_fd, "replace")
            rt_fd = _open_d(git_fd, "reftable") if ref_sto == "reftable" else -1

            snap = Path(os.path.realpath(outer_stack.enter_context(tempfile.TemporaryDirectory(prefix="ade-mem-git-"))))
            (snap / "objects").mkdir()
            (snap / "refs").mkdir()
            total_bytes = total_files = 0

            def _copy_file(src_fd: int, name: str, dst: Path) -> None:
                nonlocal total_bytes, total_files
                if total_files + 1 > MAX_GIT_SNAPSHOT_FILES:
                    raise _GitUnavailable("git_snapshot_limit")
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=src_fd)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise _GitUnavailable("anchor_unavailable")
                    if total_bytes + st.st_size > MAX_GIT_SNAPSHOT_BYTES:
                        raise _GitUnavailable("git_snapshot_limit")
                    with os.fdopen(fd, "rb") as src_fh:
                        fd = -1
                        with dst.open("wb") as dst_fh:
                            while chunk := src_fh.read(65536):
                                total_bytes += len(chunk)
                                if total_bytes > MAX_GIT_SNAPSHOT_BYTES:
                                    raise _GitUnavailable("git_snapshot_limit")
                                dst_fh.write(chunk)
                    total_files += 1
                finally:
                    if fd >= 0:
                        os.close(fd)

            def _copy_tree(src_fd: int, dst_dir: Path, *, dirs_allowed: bool, forbid_top: str = "", depth: int = 32) -> None:
                if depth <= 0:
                    raise _GitUnavailable("anchor_unavailable")
                dst_dir.mkdir(parents=True, exist_ok=True)
                with os.scandir(src_fd) as it:
                    ents = sorted(it, key=lambda x: x.name)
                for e in ents:
                    if e.is_symlink() or (forbid_top and e.name == forbid_top):
                        raise _GitUnavailable("anchor_unavailable")
                    if e.is_dir(follow_symlinks=False):
                        if not dirs_allowed:
                            raise _GitUnavailable("anchor_unavailable")
                        sub_fd = os.open(e.name, dflags, dir_fd=src_fd)
                        try:
                            _copy_tree(sub_fd, dst_dir / e.name, dirs_allowed=True, depth=depth - 1)
                        finally:
                            os.close(sub_fd)
                    elif e.is_file(follow_symlinks=False):
                        _copy_file(src_fd, e.name, dst_dir / e.name)
                    else:
                        raise _GitUnavailable("anchor_unavailable")

            _copy_file(git_fd, "HEAD", snap / "HEAD")
            try:
                os.lstat("packed-refs", dir_fd=git_fd)
            except FileNotFoundError:
                pass
            else:
                pr_dst = snap / "packed-refs"
                _copy_file(git_fd, "packed-refs", pr_dst)
                for ln in pr_dst.read_bytes().decode("utf-8", errors="replace").splitlines():
                    if ln and ln[0] not in "#^" and len(ps := ln.split()) >= 2 and ps[1].startswith("refs/replace/"):
                        raise _GitUnavailable("anchor_unavailable")
            if refs_fd >= 0:
                _copy_tree(refs_fd, snap / "refs", dirs_allowed=True, forbid_top="replace")
            if rt_fd >= 0:
                _copy_tree(rt_fd, snap / "reftable", dirs_allowed=False)
            if pack_names:
                (snap / "objects" / "pack").mkdir()
                for pname in pack_names:
                    _copy_file(pack_fd, pname, snap / "objects" / "pack" / pname)

            with os.scandir(objs_fd) as it:
                for e in sorted(it, key=lambda x: x.name):
                    if _HEX2_RE.fullmatch(e.name):
                        if e.is_symlink() or not e.is_dir(follow_symlinks=False):
                            raise _GitUnavailable("anchor_unavailable")
                        fan_fd = os.open(e.name, dflags, dir_fd=objs_fd)
                        try:
                            _copy_tree(fan_fd, snap / "objects" / e.name, dirs_allowed=False)
                        finally:
                            os.close(fan_fd)

            v1 = obj_fmt == "sha256" or ref_sto == "reftable"
            cfg_lines = ["[core]", f"\trepositoryformatversion = {1 if v1 else 0}", "\tbare = true"]
            if v1:
                cfg_lines.append("[extensions]")
                if obj_fmt == "sha256":
                    cfg_lines.append("\tobjectformat = sha256")
                if ref_sto == "reftable":
                    cfg_lines.append("\trefstorage = reftable")
            (snap / "config").write_text("\n".join(cfg_lines) + "\n", encoding="utf-8")
        return snap, rel_root
    except (OSError, ValueError) as exc:
        raise _GitUnavailable("anchor_unavailable") from exc


def _run_git(cwd: Path, subcmd: str, *args: str, git_dir: Path | None = None) -> subprocess.CompletedProcess[str] | None:
    if subcmd not in _ALLOWED_GIT_CMDS:
        raise ValueError(f"disallowed git command: {subcmd}")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(_GIT_BASE_ENV)
    if git_dir is not None:
        env.update(GIT_DIR=str(git_dir), GIT_COMMON_DIR=str(git_dir), GIT_OBJECT_DIRECTORY=str(git_dir / "objects"))
        cmd, run_cwd = ["git", *_GIT_SAFE_FLAGS, "--bare", subcmd, *args], str(git_dir)
    else:
        cmd, run_cwd = ["git", *_GIT_SAFE_FLAGS, "-C", str(cwd), subcmd, *args], None
    try:
        return subprocess.run(cmd, cwd=run_cwd, capture_output=True, text=True, encoding="utf-8", errors="surrogateescape", timeout=GIT_TIMEOUT_S, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return None


def _git_history(spec: StoreSpec, now: float, window_days: int) -> dict[str, Any] | None:
    anchored = spec.anchor is not None and spec.anchor_prefix != Path(".")
    with contextlib.ExitStack() as stack:
        top: Path | None = None
        if anchored:
            assert spec.anchor is not None
            try:
                snap_info = _snapshot_anchored_git(spec.anchor, spec.anchor_prefix, stack)
            except _GitUnavailable as exc:
                return {"method": "unavailable", "reason": exc.reason}
            if snap_info is None:
                return None
            snap_dir, rel_root = snap_info
            git_run = lambda sub, *a: _run_git(snap_dir, sub, *a, git_dir=snap_dir)  # noqa: E731
        else:
            rp = _run_git(spec.root, "rev-parse", "--show-toplevel", "--git-common-dir")
            if rp is None:
                return {"method": "unavailable", "reason": "git_discovery_failed"}
            if rp.returncode != 0:
                return None if (rp.returncode == 128 and "not a git repository" in rp.stderr.lower()) else {"method": "unavailable", "reason": "git_discovery_failed"}
            lines = [ln.strip() for ln in rp.stdout.splitlines() if ln.strip()]
            if len(lines) < 2:
                return {"method": "unavailable", "reason": "git_discovery_failed"}
            top = Path(os.path.realpath(lines[0]))
            common = Path(lines[1]) if os.path.isabs(lines[1]) else (spec.root / lines[1]).resolve()
            try:
                rel_root = spec.root.relative_to(top).as_posix()
            except ValueError:
                return {"method": "unavailable", "reason": "git_discovery_failed"}
            if not common.is_dir():
                return {"method": "unavailable", "reason": "git_discovery_failed"}
            git_run = lambda sub, *a: _run_git(top, sub, *a)  # noqa: E731
            try:
                with os.scandir(common / "objects" / "pack") as it:
                    has_pack_promisor = any(e.name.endswith(".promisor") for e in it)
            except OSError as exc:
                has_pack_promisor = exc.errno not in (errno.ENOENT, errno.ENOTDIR)
            cfg = git_run("config", "--get-regexp", r"^remote\..*\.promisor$|^extensions\.partialclone$")
            if cfg is None or cfg.returncode not in (0, 1):
                return {"method": "unavailable", "reason": "git_discovery_failed"}
            if (cfg.returncode == 0 and bool(cfg.stdout.strip())) or has_pack_promisor:
                return {"method": "unavailable", "reason": "partial_clone"}

        hk = git_run("rev-parse", "--verify", "--quiet", "HEAD^{commit}")
        if hk is None:
            return {"method": "unavailable", "reason": "git_objects_unavailable"}
        if hk.returncode != 0:
            return None if (hk.returncode == 1 and not hk.stderr.strip()) else {"method": "unavailable", "reason": "git_objects_unavailable"}
        if not _OID_RE.fullmatch(hk.stdout.strip()):
            return {"method": "unavailable", "reason": "git_objects_unavailable"}

        exp = {(spec.root / rf).relative_to(top).as_posix() for rf in spec.rel_files} if (spec.explicit_subset and top is not None) else None
        pathspecs = sorted(exp) if exp is not None else (["."] if rel_root == "." else [rel_root])
        if not pathspecs:
            return None

        def _in(p: str) -> bool:
            if exp is not None:
                return p in exp
            if not p.lower().endswith(".md"):
                return False
            rel_p = p if rel_root == "." else (p[len(rel_root) + 1:] if p.startswith(rel_root + "/") else "")
            if not rel_p or any(part.startswith(".") for part in rel_p.split("/")):
                return False
            if spec.glob_rx is not None:
                return bool(spec.glob_rx.fullmatch(rel_p))
            return not (spec.top_level_only and "/" in rel_p)

        wargs = [f"--until=@{int(now) + 60}", *([f"--since=@{int(now - window_days * DAY)}"] if window_days > 0 else [])]
        res = git_run("log", *wargs, "-M", *_GIT_LOG_FLAGS, "--raw", "--numstat", "-z", "--format=COMMIT%x09%H", "--", *pathspecs)
        if not (res and res.returncode == 0):
            return {"method": "unavailable", "reason": "git_objects_unavailable"}

        commits, add_commits, la, ld, fa, fd, fm, revs = set(), set(), 0, 0, 0, 0, 0, {}
        it, cur = iter(res.stdout.split("\0")), None
        for raw_tok in it:
            tok = raw_tok.lstrip("\n")
            if tok.startswith("COMMIT\t"):
                cur = tok.split("\t", 1)[1]
            elif cur and tok.startswith(":"):
                code = tok.rsplit(" ", 1)[-1][0]
                if code in ("R", "C"):
                    in_o, in_n = _in(next(it, "")), _in(next(it, ""))
                    if in_o or in_n:
                        commits.add(cur)
                        fm, fa, fd = fm + int(code == "R" and in_o and in_n), fa + int(in_n and not (code == "R" and in_o)), fd + int(code == "R" and in_o and not in_n)
                elif _in(next(it, "")):
                    commits.add(cur)
                    if code == "A":
                        add_commits.add(cur)
                    fa, fd = fa + int(code == "A"), fd + int(code == "D")
            elif cur and "\t" in tok:
                a_s, d_s, rpath = tok.split("\t", 2)
                if rpath == "":
                    old_p, new_p = next(it, ""), next(it, "")
                    rpath = new_p if _in(new_p) else (old_p if _in(old_p) else "")
                if not (rpath and _in(rpath)):
                    continue
                commits.add(cur)
                a_n, d_n = (int(a_s) if a_s.isdigit() else 0), (int(d_s) if d_s.isdigit() else 0)
                if a_n > 0:
                    add_commits.add(cur)
                la, ld = la + a_n, ld + d_n
                revs[rpath] = revs.get(rpath, 0) + 1

        if not commits:
            ls = git_run("ls-tree", "-r", "--name-only", "-z", "HEAD", "--", *pathspecs)
            if not (ls and ls.returncode == 0):
                return {"method": "unavailable", "reason": "git_objects_unavailable"}
            if not any(_in(p) for p in ls.stdout.split("\0") if p):
                hist = git_run("log", "-n", "50", *_GIT_LOG_FLAGS, "--name-only", "-z", "--format=", "--", *pathspecs)
                if not (hist and hist.returncode == 0):
                    return {"method": "unavailable", "reason": "git_objects_unavailable"}
                if not any(_in(p.lstrip("\n")) for p in hist.stdout.split("\0") if p.lstrip("\n")):
                    return None

    total = la + ld
    return {
        "method": "git", "window_days": window_days, "commits": len(commits), "lines_added": la, "lines_deleted": ld,
        "files_added": fa, "files_deleted": fd, "files_moved": fm, "forgetting_ratio": round(ld / total, 4) if total else None,
        "append_only": len(add_commits) >= 2 and la > 0 and ld == 0 and fd == 0, "total_line_churn": total,
        "high_churn_files": sorted([{"path": scrub(p), "revisions": r} for p, r in revs.items() if r >= CHURN_MIN_REVISIONS], key=lambda x: (-x["revisions"], x["path"])),
    }


def evaluate_store(spec: StoreSpec, max_age_days: int, window_days: int, char_limit: int | None, now: float) -> tuple[dict[str, Any], list[str]]:
    errors, today = [], datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).date()
    total_e = dated_e = stale_e = undated_e = readable = tchars = tbytes = tlines = 0
    stale_locs, mtimes, sizes, caps = [], [], [], []
    anchor = spec.anchor or spec.root
    for rel in spec.rel_files:
        full = spec.root / rel
        open_rel = rel if spec.anchor_prefix == Path(".") else spec.anchor_prefix / rel
        try:
            raw, mtime = _read_regular_beneath(anchor, open_rel, MAX_FILE_BYTES)
        except (OSError, ValueError) as exc:
            errors.append(f"{scrub(str(full))}: {exc}")
            continue
        text = raw.decode("utf-8", errors="replace")
        nchars, nbytes, nlines = len(text), len(raw), len(text.splitlines())
        readable, tchars, tbytes, tlines = readable + 1, tchars + nchars, tbytes + nbytes, tlines + nlines
        mtimes.append(mtime)
        sizes.append(nbytes)
        spath = scrub(str(full))
        for line_no, age in parse_markdown_entries(text, today):
            total_e += 1
            if age is None:
                undated_e += 1
            else:
                dated_e += 1
                if age > max_age_days:
                    stale_e += 1
                    stale_locs.append({"path": spath, "line": line_no, "age_days": age})
        if cap_spec := ((char_limit, "chars", "cli") if char_limit is not None else spec.file_caps.get(rel.name)):
            lim, unit, src = cap_spec
            cur = nchars if unit == "chars" else nlines
            status = "exceeded" if cur >= lim else ("pressure" if cur * 10 >= lim * 8 else "ok")
            caps.append({"path": spath, "unit": unit, "current": cur, "limit": lim, "ratio": round(cur / lim, 4), "source": scrub(src), "status": status})

    stale_locs.sort(key=lambda x: (-x["age_days"], x["path"], x["line"]))
    s_rat, u_rat = (round(stale_e / total_e, 4) if total_e else 0.0), (round(undated_e / total_e, 4) if total_e else 0.0)
    gh = _git_history(spec, now, window_days)
    if gh and gh["method"] == "git":
        forgetting = {k: gh[k] for k in ("method", "window_days", "commits", "lines_added", "lines_deleted", "files_added", "files_deleted", "files_moved", "forgetting_ratio", "append_only")}
        churn = {"method": "git", "total_line_churn": gh["total_line_churn"], "high_churn_file_count": len(gh["high_churn_files"]), "high_churn_files": gh["high_churn_files"][:MAX_CHURN_FILES]}
    elif gh:
        forgetting, churn = {"method": "unavailable", "status": "unknown", "reason": gh["reason"], "append_only": False}, {"method": "unavailable", "reason": gh["reason"], "high_churn_file_count": 0, "high_churn_files": []}
    else:
        ages = [max(0.0, (now - mt) / DAY) for mt in mtimes]
        old_mt = sum(1 for a in ages if a > max_age_days)
        forgetting = {"method": "snapshot", "status": "unknown", "file_count": len(ages), "old_mtime_files": old_mt, "fresh_mtime_files": len(ages) - old_mt, "oldest_mtime_days": round(max(ages), 1) if ages else 0.0, "newest_mtime_days": round(min(ages), 1) if ages else 0.0, "median_bytes": int(statistics.median(sizes)) if sizes else 0, "append_only": False}
        churn = {"method": "snapshot", "recently_modified_7d": sum(1 for a in ages if a <= 7.0), "recently_modified_30d": sum(1 for a in ages if a <= 30.0), "high_churn_file_count": 0, "high_churn_files": []}

    warnings = [
        *([{"code": "stale_entries_high", "detail": f"{stale_e}/{total_e} entries ({s_rat * 100:.1f}%) older than {max_age_days}d"}] if stale_e > 0 and stale_e * 4 >= total_e else []),
        *([{"code": "undated_immortal_high", "detail": f"{undated_e}/{total_e} entries ({u_rat * 100:.1f}%) undated/immortal"}] if undated_e > 0 and undated_e * 2 >= total_e else []),
        *([{"code": "append_only", "detail": f"0 lines and 0 files deleted across {forgetting['commits']} commits (+{forgetting['lines_added']} lines)"}] if forgetting["append_only"] else []),
        *([{"code": "high_churn", "detail": f"{churn['high_churn_file_count']} file(s) revised >={CHURN_MIN_REVISIONS} times in {window_days}d"}] if churn["high_churn_file_count"] > 0 else []),
        *({"code": f"cap_{c['status']}", "detail": f"{c['path']}: {c['current']}/{c['limit']} {c['unit']} ({c['ratio'] * 100:.1f}%, {c['source']})"} for c in caps if c["status"] in ("exceeded", "pressure")),
    ]
    return {
        "name": scrub(spec.name), "kind": spec.kind, "root": scrub(str(spec.root)), "file_count": readable,
        "size": {"total_chars": tchars, "total_bytes": tbytes, "total_lines": tlines},
        "staleness": {"max_age_days": max_age_days, "total_entries": total_e, "dated_entries": dated_e, "stale_entries": stale_e, "undated_entries": undated_e, "stale_ratio": s_rat, "undated_ratio": u_rat, "stale_locations": stale_locs[:MAX_LOCATIONS]},
        "forgetting": forgetting, "churn": churn, "caps": caps, "warnings": warnings, "healthy": not warnings,
    }, errors


def format_human(result: dict[str, Any]) -> str:
    lines: list[str] = []
    for st in result["stores"]:
        stal, forg, ch = st["staleness"], st["forgetting"], st["churn"]
        lines.append(f"[{'WARN' if st['warnings'] else 'OK'}] {st['name']} ({st['kind']}, {st['root']}) — {st['file_count']} files, {stal['total_entries']} entries")
        lines.append(f"  staleness: {stal['stale_entries']}/{stal['total_entries']} stale (>{stal['max_age_days']}d, {stal['stale_ratio'] * 100:.1f}%), {stal['undated_entries']}/{stal['total_entries']} undated ({stal['undated_ratio'] * 100:.1f}%)")
        if stal["stale_locations"]:
            lines.append("  oldest stale: " + ", ".join(f"{x['path']}:{x['line']} ({x['age_days']}d)" for x in stal["stale_locations"][:5]))
        if forg["method"] == "git":
            rstr = f"{forg['forgetting_ratio']:.3f}" if forg["forgetting_ratio"] is not None else "n/a"
            lines.append(f"  forgetting (git, {forg['window_days']}d): {forg['commits']} commits, +{forg['lines_added']}/-{forg['lines_deleted']} lines (ratio {rstr}), +{forg['files_added']}/-{forg['files_deleted']} files, {forg['files_moved']} moved{' [APPEND-ONLY]' if forg['append_only'] else ''}")
            lines.append(f"  churn: {ch['total_line_churn']} lines, {ch['high_churn_file_count']} high-churn file(s)")
        elif forg["method"] == "unavailable":
            lines.append(f"  forgetting (unavailable): {forg['reason']}")
        else:
            lines.append(f"  forgetting (snapshot, unknown): {forg['old_mtime_files']} old / {forg['fresh_mtime_files']} fresh mtime, median {forg['median_bytes']}B")
            lines.append(f"  churn (snapshot): {ch['recently_modified_7d']} <=7d, {ch['recently_modified_30d']} <=30d")
        if st["caps"]:
            lines.append("  caps: " + "; ".join(f"{Path(c['path']).name} {c['current']}/{c['limit']} {c['unit']} ({c['ratio'] * 100:.1f}%, {c['source']})" + (f" [{c['status'].upper()}]" if c["status"] != "ok" else "") for c in st["caps"]))
        lines.extend(f"  warning [{w['code']}]: {w['detail']}" for w in st["warnings"])
    lines.extend(f"error: {e}" for e in result["errors"])
    sm = result["summary"]
    lines.append(f"summary: {sm['stores_evaluated']} stores, {sm['stores_with_warnings']} with warnings, {sm['total_warnings']} warnings, {sm['error_count']} errors ({sm['skipped_empty_stores']} empty stores skipped)")
    return "\n".join(lines) + "\n"


def _parse_int(raw: str, flag: str, *, allow_zero: bool) -> int:
    s = raw.strip()
    if not _UINT_RE.fullmatch(s) or (not allow_zero and int(s) <= 0):
        raise UsageOrConfigError(f"invalid {flag} (expected {'non-negative' if allow_zero else 'positive'} integer)")
    return int(s)


def run_eval(paths: list[str], home: Path, *, max_age_days: int = DEFAULT_MAX_AGE_DAYS, window_days: int = DEFAULT_WINDOW_DAYS, char_limit: int | None = None, now: float | None = None) -> dict[str, Any]:
    ts = time.time() if now is None else now
    specs, skipped_empty, errors = discover_stores(paths, home)
    stores = []
    for spec in specs:
        rep, st_errors = evaluate_store(spec, max_age_days, window_days, char_limit, ts)
        stores.append(rep)
        errors.extend(st_errors)
    total_w = sum(len(s["warnings"]) for s in stores)
    return {
        "version": REPORT_VERSION, "exit": EXIT_ERROR if errors else (EXIT_WARN if total_w else EXIT_OK),
        "config": {"max_age_days": max_age_days, "window_days": window_days, "char_limit": char_limit},
        "summary": {"stores_evaluated": len(stores), "stores_with_warnings": sum(1 for s in stores if s["warnings"]), "total_warnings": total_w, "error_count": len(errors), "skipped_empty_stores": skipped_empty},
        "stores": stores, "errors": errors,
    }


def main(argv: list[str] | None = None, *, now: float | None = None) -> int:
    p = _FixedErrorParser(prog="ade-memory-eval", description="Read-only, zero-token health check for Markdown memory stores.")
    p.add_argument("paths", nargs="*", help="Explicit file, directory, or Markdown glob paths (default: discover under --home)")
    p.add_argument("--home", type=Path, default=None, help="Home directory for default store and config discovery")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    p.add_argument("--max-age-days", default=str(DEFAULT_MAX_AGE_DAYS), help=f"Staleness age threshold in days (default {DEFAULT_MAX_AGE_DAYS})")
    p.add_argument("--window-days", default=str(DEFAULT_WINDOW_DAYS), help=f"Git history window in days; 0=all (default {DEFAULT_WINDOW_DAYS})")
    p.add_argument("--char-limit", default=None, help="Optional per-file character cap override")
    try:
        args = p.parse_args(argv)
        result = run_eval(
            args.paths, (args.home if args.home is not None else Path.home()).expanduser(),
            max_age_days=_parse_int(args.max_age_days, "--max-age-days", allow_zero=True),
            window_days=_parse_int(args.window_days, "--window-days", allow_zero=True),
            char_limit=_parse_int(args.char_limit, "--char-limit", allow_zero=False) if args.char_limit is not None else None,
            now=now,
        )
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE
    except UsageOrConfigError as exc:
        sys.stderr.write(f"ade-memory-eval: {exc}\n")
        return EXIT_USAGE
    except OSError as exc:
        sys.stderr.write(f"ade-memory-eval: {type(exc).__name__} (errno {exc.errno})\n")
        return EXIT_ERROR
    sys.stdout.write((json.dumps(result, indent=2) + "\n") if args.as_json else format_human(result))
    sys.stdout.flush()
    return int(result["exit"])


if __name__ == "__main__":
    sys.exit(main())
