"""ade_memory_eval: read-only, zero-token health check for Markdown memory stores.

Evaluates Markdown memory stores across three hand-recomputable dimensions:
  1. Staleness and undated ("immortal") entry share;
  2. Forgetting health (git deletion ratio / append-only detection, or mtime/size trend fallback);
  3. Churn and size-cap pressure (reading configured limits such as Hermes char limits when available).

Read-only on all scanned files, zero model calls, zero network calls, never emits memory contents
(only scrubbed paths, line numbers, dates, counts, sizes, and ratios).
Prior art: gizmax/Sandcastle memory-eval pattern (ideas only, clean-room). See docs/memory-eval.md.
"""
from __future__ import annotations

import argparse
import datetime
import glob
import json
import os
import re
import stat
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPORT_VERSION = 1
EXIT_OK, EXIT_WARN, EXIT_USAGE, EXIT_ERROR = 0, 1, 2, 3

DAY = 86400.0
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_CONFIG_BYTES = 1 * 1024 * 1024
MAX_LOCATIONS = 20
MAX_CHURN_FILES = 10
GIT_TIMEOUT_S = 15

DEFAULT_MAX_AGE_DAYS = 90
DEFAULT_WINDOW_DAYS = 90
DEFAULT_STALE_WARN_RATIO = 0.25
DEFAULT_UNDATED_WARN_RATIO = 0.50
DEFAULT_CHURN_REVISIONS = 5
DEFAULT_CAP_WARN_RATIO = 0.80
DEFAULT_HERMES_CHAR_LIMIT = 5000
DEFAULT_CLAUDE_MEMORY_LINE_LIMIT = 200

_GIT_SAFE = ("-c", "core.fsmonitor=", "-c", "core.fsmonitorHook=", "-c", "core.hooksPath=")
_GIT_LOCATION_VARS = frozenset({
    "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_IMPLICIT_WORK_TREE", "GIT_PREFIX", "GIT_NAMESPACE",
    "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE", "GIT_NO_REPLACE_OBJECTS",
})

# Output hygiene: control characters and credential shapes must never reach output even via filenames.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SCRUBBERS = (
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])S[AOUCNX][A-Z2-7]{56}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+){0,2}"),
    re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE|PUBLIC KEY|SIGNATURE)[A-Z ]*-----"),
)
_REDACTED = "[redacted]"

_ISO_DATE_RE = re.compile(r"(?<![0-9])(\d{4})-(\d{2})-(\d{2})(?![0-9])")
_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_BULLET_RE = re.compile(r"^[-*+]\s+\S")
_HEADING_RE = re.compile(r"^#{2,3}\s+\S")
_YAML_KEY_INT_RE = re.compile(r"^([ \t]+)([A-Za-z0-9_]+)\s*:\s*['\"]?([0-9]+)['\"]?\s*(?:#.*)?$")
_GLOB_CHARS = frozenset("*?[")


class EvalUsageError(Exception):
    """CLI or argument validation error (exit 2)."""


@dataclass(frozen=True)
class EvalConfig:
    home: Path
    max_age_days: int = DEFAULT_MAX_AGE_DAYS
    window_days: int = DEFAULT_WINDOW_DAYS
    stale_warn_ratio: float = DEFAULT_STALE_WARN_RATIO
    undated_warn_ratio: float = DEFAULT_UNDATED_WARN_RATIO
    churn_revisions: int = DEFAULT_CHURN_REVISIONS
    cap_warn_ratio: float = DEFAULT_CAP_WARN_RATIO
    char_limit: int | None = None
    line_limit: int | None = None
    byte_limit: int | None = None


@dataclass
class StoreSpec:
    name: str
    kind: str
    root: Path
    files: list[Path] | None = None
    file_caps: dict[str, tuple[int, str, str]] = field(default_factory=dict)
    top_level_only: bool = False
    explicit_subset: bool = False


@dataclass(frozen=True)
class EntrySpan:
    line: int
    latest_date: datetime.date | None


def scrub(text: str) -> str:
    """Replace control chars and token-shaped substrings so untrusted filenames stay safe."""
    out = _CONTROL_RE.sub("?", text)
    for rx in _SCRUBBERS:
        out = rx.sub(_REDACTED, out)
    return out


def iso_utc(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def expand_for_home(raw: str, home: Path) -> Path:
    if raw == "~":
        return home
    if raw.startswith("~/") or (os.sep != "/" and raw.startswith(f"~{os.sep}")):
        return home / raw[2:]
    return Path(raw)


def _read_regular_text(path: Path, max_bytes: int) -> tuple[str | None, int, float, str | None]:
    """Read a regular file up to max_bytes without opening FIFOs/devices. Returns (text, nbytes, mtime, err)."""
    try:
        st = path.stat()
    except OSError as exc:
        return None, 0, 0.0, f"{scrub(str(path))}: {exc.strerror or type(exc).__name__}"
    if not stat.S_ISREG(st.st_mode):
        return None, 0, 0.0, f"{scrub(str(path))}: not a regular file"
    if st.st_size > max_bytes:
        return None, st.st_size, st.st_mtime, f"{scrub(str(path))}: exceeds {max_bytes} byte limit"
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, 0, 0.0, f"{scrub(str(path))}: {exc.strerror or type(exc).__name__}"
    return raw.decode("utf-8", errors="replace"), len(raw), st.st_mtime, None


# ---------------------------------------------------------------- config readers (non-secret keys only)

def read_hermes_memory_limits(home: Path) -> tuple[dict[str, int], str | None, str | None]:
    """Read memory.memory_char_limit and memory.user_char_limit from <home>/.hermes/config.yaml|yml."""
    cfg_path: Path | None = None
    for name in ("config.yaml", "config.yml"):
        candidate = home / ".hermes" / name
        if candidate.exists() or candidate.is_symlink():
            cfg_path = candidate
            break
    if cfg_path is None:
        return {}, None, None
    text, _, _, err = _read_regular_text(cfg_path, MAX_CONFIG_BYTES)
    if err is not None or text is None:
        return {}, str(cfg_path), err
    limits: dict[str, int] = {}
    in_memory = False
    child_indent: int | None = None
    for line in text.splitlines():
        if re.match(r"^memory\s*:\s*(?:#.*)?$", line):
            in_memory = True
            child_indent = None
            continue
        if not in_memory:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if indent == 0:
            in_memory = False
            continue
        if child_indent is None:
            child_indent = indent
        elif indent != child_indent:
            continue
        m = _YAML_KEY_INT_RE.match(line)
        if not m:
            continue
        key, val = m.group(2), int(m.group(3))
        if val <= 0:
            continue
        if key == "memory_char_limit":
            limits["MEMORY.md"] = val
        elif key == "user_char_limit":
            limits["USER.md"] = val
    return limits, str(cfg_path), None


def read_basic_memory_projects(home: Path) -> tuple[list[tuple[str, Path]], str | None, str | None]:
    """Read project name -> path pairs from <home>/.basic-memory/config.json (ignoring all auth fields)."""
    cfg_path = home / ".basic-memory" / "config.json"
    if not (cfg_path.exists() or cfg_path.is_symlink()):
        return [], None, None
    text, _, _, err = _read_regular_text(cfg_path, MAX_CONFIG_BYTES)
    if err is not None or text is None:
        return [], str(cfg_path), err
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], str(cfg_path), f"{scrub(str(cfg_path))}: invalid JSON"
    if not isinstance(data, dict):
        return [], str(cfg_path), f"{scrub(str(cfg_path))}: expected JSON object"
    raw_projects = data.get("projects")
    if raw_projects is None:
        return [], str(cfg_path), None
    if not isinstance(raw_projects, dict):
        return [], str(cfg_path), f"{scrub(str(cfg_path))}: projects field is not an object"
    projects: list[tuple[str, Path]] = []
    for name in sorted(raw_projects):
        val = raw_projects[name]
        raw_p: str | None = None
        if isinstance(val, str):
            raw_p = val
        elif isinstance(val, dict) and isinstance(val.get("path"), str):
            raw_p = val["path"]
        if raw_p:
            projects.append((str(name), expand_for_home(raw_p, home)))
    return projects, str(cfg_path), None


# ---------------------------------------------------------------- file & store discovery

def _collect_md_files(root: Path, *, recursive: bool = True) -> tuple[list[Path], list[str]]:
    """Return (sorted Markdown files, traversal errors) without following dir symlinks or entering hidden dirs."""
    if not root.is_dir():
        return [], []
    found: list[Path] = []
    errors: list[str] = []
    if not recursive:
        try:
            entries = sorted(root.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            return [], [f"{scrub(str(root))}: {exc.strerror or type(exc).__name__}"]
        for entry in entries:
            if entry.name.startswith("."):
                continue
            if entry.suffix.lower() == ".md" and not entry.is_dir():
                found.append(entry)
        return found, errors

    def _on_walk_error(exc: OSError) -> None:
        bad = getattr(exc, "filename", None) or str(root)
        errors.append(f"{scrub(str(bad))}: {exc.strerror or type(exc).__name__}")

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_on_walk_error):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        base = Path(dirpath)
        for fn in sorted(filenames):
            if fn.startswith(".") or not fn.lower().endswith(".md"):
                continue
            found.append(base / fn)
    return found, errors


def discover_default_stores(home: Path) -> tuple[list[StoreSpec], int, list[str]]:
    """Discover Markdown memory stores from Hermes, Basic Memory, and Claude project memory dirs."""
    stores: list[StoreSpec] = []
    errors: list[str] = []
    seen_real: set[str] = set()
    skipped_empty = 0

    # 1. Hermes curated memory store (<home>/.hermes/memories)
    hermes_limits, hermes_cfg, hermes_err = read_hermes_memory_limits(home)
    if hermes_err:
        errors.append(hermes_err)
    hermes_dir = home / ".hermes" / "memories"
    if hermes_dir.is_dir():
        real = os.path.realpath(hermes_dir)
        seen_real.add(real)
        md_files, walk_errs = _collect_md_files(hermes_dir, recursive=False)
        errors.extend(walk_errs)
        if md_files:
            caps: dict[str, tuple[int, str, str]] = {}
            for fn in ("MEMORY.md", "USER.md"):
                if fn in hermes_limits and hermes_cfg is not None:
                    caps[fn] = (hermes_limits[fn], "chars", hermes_cfg)
                else:
                    caps[fn] = (DEFAULT_HERMES_CHAR_LIMIT, "chars", "hermes-default")
            stores.append(StoreSpec(
                name="hermes",
                kind="hermes",
                root=hermes_dir,
                files=md_files,
                file_caps=caps,
                top_level_only=True,
            ))
        elif not walk_errs:
            skipped_empty += 1

    # 2. Basic Memory configured projects (<home>/.basic-memory/config.json)
    bm_projects, _, bm_err = read_basic_memory_projects(home)
    if bm_err:
        errors.append(bm_err)
    for proj_name, proj_path in bm_projects:
        if not proj_path.is_dir():
            continue
        real = os.path.realpath(proj_path)
        if real in seen_real:
            continue
        seen_real.add(real)
        md_files, walk_errs = _collect_md_files(proj_path, recursive=True)
        errors.extend(walk_errs)
        if not md_files:
            if not walk_errs:
                skipped_empty += 1
            continue
        stores.append(StoreSpec(
            name=f"basic-memory:{proj_name}",
            kind="basic-memory",
            root=proj_path,
            files=md_files,
            file_caps={"MEMORY.md": (DEFAULT_CLAUDE_MEMORY_LINE_LIMIT, "lines", "claude-auto-memory-default")},
        ))

    # 3. Claude Code project memory directories (<home>/.claude/projects/*/memory)
    claude_projects = home / ".claude" / "projects"
    if claude_projects.is_dir():
        try:
            proj_dirs = sorted(claude_projects.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            errors.append(f"{scrub(str(claude_projects))}: {exc.strerror or type(exc).__name__}")
            proj_dirs = []
        for proj_dir in proj_dirs:
            mem_dir = proj_dir / "memory"
            if not mem_dir.is_dir():
                continue
            real = os.path.realpath(mem_dir)
            if real in seen_real:
                continue
            seen_real.add(real)
            md_files, walk_errs = _collect_md_files(mem_dir, recursive=True)
            errors.extend(walk_errs)
            if not md_files:
                if not walk_errs:
                    skipped_empty += 1
                continue
            stores.append(StoreSpec(
                name=f"claude:{proj_dir.name}",
                kind="claude",
                root=mem_dir,
                files=md_files,
                file_caps={"MEMORY.md": (DEFAULT_CLAUDE_MEMORY_LINE_LIMIT, "lines", "claude-auto-memory-default")},
            ))

    return stores, skipped_empty, errors


def _hermes_caps_for(path: Path, home: Path) -> tuple[dict[str, tuple[int, str, str]], str | None]:
    hermes_real = os.path.realpath(home / ".hermes" / "memories")
    target_real = os.path.realpath(path if path.is_dir() else path.parent)
    if target_real == hermes_real:
        hermes_limits, hermes_cfg, hermes_err = read_hermes_memory_limits(home)
        caps: dict[str, tuple[int, str, str]] = {}
        for fn in ("MEMORY.md", "USER.md"):
            if fn in hermes_limits and hermes_cfg is not None:
                caps[fn] = (hermes_limits[fn], "chars", hermes_cfg)
            else:
                caps[fn] = (DEFAULT_HERMES_CHAR_LIMIT, "chars", "hermes-default")
        return caps, hermes_err
    return {"MEMORY.md": (DEFAULT_CLAUDE_MEMORY_LINE_LIMIT, "lines", "claude-auto-memory-default")}, None


def resolve_explicit_stores(raw_inputs: list[str], home: Path) -> tuple[list[StoreSpec], list[str]]:
    """Resolve explicit path or glob arguments into deduplicated StoreSpecs."""
    stores: list[StoreSpec] = []
    errors: list[str] = []
    seen_keys: set[tuple[str, tuple[str, ...]]] = set()

    for raw in raw_inputs:
        expanded = str(expand_for_home(raw, home))
        is_glob = any(ch in expanded for ch in _GLOB_CHARS)
        if is_glob:
            matches = sorted(Path(m) for m in glob.glob(expanded, recursive=True))
            if not matches:
                errors.append(f"{scrub(raw)}: glob matched no files or directories")
                continue
            matched_dirs = [m for m in matches if m.is_dir()]
            matched_files = [m for m in matches if not m.is_dir()]
            for d in matched_dirs:
                files, walk_errs = _collect_md_files(d, recursive=True)
                errors.extend(walk_errs)
                key = (os.path.realpath(d), tuple(os.path.realpath(f) for f in files))
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                caps, cap_err = _hermes_caps_for(d, home)
                if cap_err:
                    errors.append(cap_err)
                stores.append(StoreSpec(
                    name=d.name or str(d),
                    kind="explicit",
                    root=d,
                    files=files,
                    file_caps=caps,
                ))
            if matched_files:
                by_parent: dict[Path, list[Path]] = {}
                for f in matched_files:
                    by_parent.setdefault(f.parent, []).append(f)
                for parent, pfiles in sorted(by_parent.items(), key=lambda kv: str(kv[0])):
                    key = (os.path.realpath(parent), tuple(os.path.realpath(f) for f in pfiles))
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    caps, cap_err = _hermes_caps_for(parent, home)
                    if cap_err:
                        errors.append(cap_err)
                    stores.append(StoreSpec(
                        name=parent.name or str(parent),
                        kind="explicit",
                        root=parent,
                        files=pfiles,
                        file_caps=caps,
                        explicit_subset=True,
                    ))
            continue

        p = Path(expanded)
        if not (p.exists() or p.is_symlink()):
            errors.append(f"{scrub(raw)}: path does not exist")
            continue
        if p.is_dir():
            is_hermes = os.path.realpath(p) == os.path.realpath(home / ".hermes" / "memories")
            files, walk_errs = _collect_md_files(p, recursive=not is_hermes)
            errors.extend(walk_errs)
            key = (os.path.realpath(p), tuple(os.path.realpath(f) for f in files))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            caps, cap_err = _hermes_caps_for(p, home)
            if cap_err:
                errors.append(cap_err)
            stores.append(StoreSpec(
                name=p.name or str(p),
                kind="explicit",
                root=p,
                files=files,
                file_caps=caps,
                top_level_only=is_hermes,
            ))
        else:
            key = (os.path.realpath(p), (os.path.realpath(p),))
            if key in seen_keys:
                continue
            seen_keys.add(key)
            caps, cap_err = _hermes_caps_for(p, home)
            if cap_err:
                errors.append(cap_err)
            stores.append(StoreSpec(
                name=p.name,
                kind="explicit",
                root=p,
                files=[p],
                file_caps=caps,
                explicit_subset=True,
            ))

    return stores, errors


# ---------------------------------------------------------------- entry & date parsing

def _extract_dates(text: str, max_date: datetime.date) -> list[datetime.date]:
    """Return valid non-future ISO dates (YYYY-MM-DD) found in text."""
    out: list[datetime.date] = []
    for m in _ISO_DATE_RE.finditer(text):
        try:
            d = datetime.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        except ValueError:
            continue
        if d <= max_date:
            out.append(d)
    return out


def _blank_fenced_code(lines: list[str]) -> list[str]:
    """Blank lines inside fenced code blocks while preserving exact 1-based line indices."""
    cleaned: list[str] = []
    fence_char: str | None = None
    fence_len = 0
    for line in lines:
        m = _FENCE_RE.match(line)
        if fence_char is None:
            if m:
                token = m.group(1)
                fence_char = token[0]
                fence_len = len(token)
                cleaned.append("")
            else:
                cleaned.append(line)
        else:
            if m and m.group(1)[0] == fence_char and len(m.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            cleaned.append("")
    return cleaned


def parse_markdown_entries(text: str, today: datetime.date) -> list[EntrySpan]:
    """Extract logical entries and their latest valid non-future ISO dates without retaining content."""
    if not text.strip():
        return []
    max_date = today + datetime.timedelta(days=1)
    raw_lines = text.splitlines()

    # 1. Separate YAML frontmatter if present at line 1.
    has_frontmatter = False
    fm_dates: list[datetime.date] = []
    body_start_idx = 0
    if raw_lines and raw_lines[0].strip() == "---":
        for i in range(1, len(raw_lines)):
            if raw_lines[i].strip() in ("---", "..."):
                has_frontmatter = True
                fm_dates = _extract_dates("\n".join(raw_lines[1:i]), max_date)
                body_start_idx = i + 1
                break

    body_lines = _blank_fenced_code(raw_lines[body_start_idx:])
    body_text = "\n".join(body_lines)

    # 2. Hermes-style standalone `§` delimiter lines (avoids splitting prose like `§C9`).
    if any(ln.strip() == "§" for ln in body_lines):
        entries: list[EntrySpan] = []
        seg_lines: list[tuple[int, str]] = []
        for idx, ln in enumerate(body_lines):
            if ln.strip() == "§":
                non_blank = [(ln_no, txt) for ln_no, txt in seg_lines if txt.strip()]
                if non_blank:
                    dates = _extract_dates("\n".join(txt for _, txt in non_blank), max_date) or fm_dates
                    entries.append(EntrySpan(
                        line=non_blank[0][0],
                        latest_date=max(dates) if dates else None,
                    ))
                seg_lines = []
            else:
                seg_lines.append((body_start_idx + idx + 1, ln))
        non_blank = [(ln_no, txt) for ln_no, txt in seg_lines if txt.strip()]
        if non_blank:
            dates = _extract_dates("\n".join(txt for _, txt in non_blank), max_date) or fm_dates
            entries.append(EntrySpan(
                line=non_blank[0][0],
                latest_date=max(dates) if dates else None,
            ))
        return entries

    # 3. Notes with YAML frontmatter (Basic Memory / Claude project memory notes): 1 entry per file.
    if has_frontmatter:
        all_dates = fm_dates + _extract_dates(body_text, max_date)
        return [EntrySpan(line=1, latest_date=max(all_dates) if all_dates else None)]

    # 4. Unstructured flat Markdown without frontmatter: bullets, else ##/### sections, else 1 prose entry.
    bullet_starts = [i for i, ln in enumerate(body_lines) if _BULLET_RE.match(ln)]
    if bullet_starts:
        entries = []
        for idx, start in enumerate(bullet_starts):
            end = bullet_starts[idx + 1] if idx + 1 < len(bullet_starts) else len(body_lines)
            # Stop a bullet's span before an unrelated heading.
            for j in range(start + 1, end):
                if body_lines[j].startswith("#"):
                    end = j
                    break
            seg = "\n".join(body_lines[start:end])
            dates = _extract_dates(seg, max_date)
            entries.append(EntrySpan(
                line=body_start_idx + start + 1,
                latest_date=max(dates) if dates else None,
            ))
        return entries

    heading_starts = [i for i, ln in enumerate(body_lines) if _HEADING_RE.match(ln)]
    if heading_starts:
        entries = []
        for idx, start in enumerate(heading_starts):
            end = heading_starts[idx + 1] if idx + 1 < len(heading_starts) else len(body_lines)
            seg = "\n".join(body_lines[start:end])
            dates = _extract_dates(seg, max_date)
            entries.append(EntrySpan(
                line=body_start_idx + start + 1,
                latest_date=max(dates) if dates else None,
            ))
        return entries

    dates = _extract_dates(body_text, max_date)
    return [EntrySpan(line=1, latest_date=max(dates) if dates else None)]


# ---------------------------------------------------------------- git history (forgetting + churn)

def _clean_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_LOCATION_VARS}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", *_GIT_SAFE, "-C", str(cwd), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=GIT_TIMEOUT_S,
            check=False,
            env=_clean_git_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _git_store_history(
    spec: StoreSpec,
    files: list[Path],
    now: float,
    window_days: int,
) -> dict[str, Any] | None:
    """Inspect git history scoped to this store for forgetting health and file churn."""
    root = spec.root
    probe_dir = root if root.is_dir() else root.parent
    top_res = _run_git(probe_dir, "rev-parse", "--show-toplevel")
    if top_res is None or top_res.returncode != 0 or not top_res.stdout.strip():
        return None
    top_real = Path(os.path.realpath(top_res.stdout.strip()))
    root_real = Path(os.path.realpath(root))
    try:
        rel_root = root_real.relative_to(top_real).as_posix()
    except ValueError:
        return None

    # Scope pathspecs strictly to this store.
    explicit_rel_files: set[str] | None = None
    if not root.is_dir():
        explicit_rel_files = {rel_root}
        pathspecs = [rel_root]
    elif spec.explicit_subset:
        rels: list[str] = []
        for f in files:
            try:
                rels.append(Path(os.path.realpath(f)).relative_to(top_real).as_posix())
            except ValueError:
                pass
        if not rels:
            return None
        explicit_rel_files = set(rels)
        pathspecs = rels
    else:
        # Directory pathspec lets git report deleted .md files inside the store.
        pathspecs = ["."] if rel_root == "." else [rel_root]

    window_args: list[str] = [f"--until=@{int(now) + 60}"]
    if window_days > 0:
        cutoff = int(now - window_days * DAY)
        window_args.append(f"--since=@{cutoff}")

    numstat = _run_git(
        top_real,
        "log",
        *window_args,
        "--no-renames",
        "--numstat",
        "-z",
        "--format=COMMIT%x09%H%x09%ct",
        "--",
        *pathspecs,
    )
    if numstat is None or numstat.returncode != 0:
        return None

    namestatus = _run_git(
        top_real,
        "log",
        *window_args,
        "--no-renames",
        "--name-status",
        "-z",
        "--format=COMMIT%x09%H%x09%ct",
        "--",
        *pathspecs,
    )
    if namestatus is None or namestatus.returncode != 0:
        return None

    def _matches_md(rel_path: str) -> bool:
        if explicit_rel_files is not None:
            return rel_path in explicit_rel_files
        if not rel_path.lower().endswith(".md"):
            return False
        if rel_root == ".":
            if spec.top_level_only and "/" in rel_path:
                return False
            return True
        if rel_path == rel_root:
            return True
        if not rel_path.startswith(rel_root + "/"):
            return False
        if spec.top_level_only and "/" in rel_path[len(rel_root) + 1:]:
            return False
        return True

    # Parse --numstat -z output
    commits_seen: set[str] = set()
    lines_added = 0
    lines_deleted = 0
    file_revs: dict[str, int] = {}
    file_added: dict[str, int] = {}
    file_deleted: dict[str, int] = {}
    cur_sha: str | None = None
    for tok in numstat.stdout.split("\0"):
        if not tok:
            continue
        clean = tok.lstrip("\n")
        if not clean:
            continue
        if clean.startswith("COMMIT\t"):
            parts = clean.split("\t")
            cur_sha = parts[1] if len(parts) >= 2 else None
            continue
        if cur_sha is None or "\t" not in clean:
            continue
        parts = clean.split("\t", 2)
        if len(parts) != 3:
            continue
        a_str, d_str, rel_path = parts
        if not _matches_md(rel_path):
            continue
        commits_seen.add(cur_sha)
        a = int(a_str) if a_str.isdigit() else 0
        d = int(d_str) if d_str.isdigit() else 0
        lines_added += a
        lines_deleted += d
        file_revs[rel_path] = file_revs.get(rel_path, 0) + 1
        file_added[rel_path] = file_added.get(rel_path, 0) + a
        file_deleted[rel_path] = file_deleted.get(rel_path, 0) + d

    # Parse --name-status -z output for file additions/deletions
    files_added = 0
    files_deleted = 0
    tokens = namestatus.stdout.split("\0")
    i = 0
    cur_sha = None
    while i < len(tokens):
        raw_tok = tokens[i]
        i += 1
        if not raw_tok:
            continue
        clean = raw_tok.lstrip("\n")
        if not clean:
            continue
        if clean.startswith("COMMIT\t"):
            parts = clean.split("\t")
            cur_sha = parts[1] if len(parts) >= 2 else None
            continue
        if cur_sha is None:
            continue
        status = clean[0]
        if i >= len(tokens):
            break
        rel_path = tokens[i]
        i += 1
        if status in ("R", "C") and i < len(tokens):
            # Defensive skip if rename/copy ever appears
            rel_path = tokens[i]
            i += 1
        if not _matches_md(rel_path):
            continue
        commits_seen.add(cur_sha)
        if status == "A":
            files_added += 1
        elif status == "D":
            files_deleted += 1

    total_line_churn = lines_added + lines_deleted
    forgetting_ratio = round(lines_deleted / total_line_churn, 4) if total_line_churn > 0 else None
    commits_in_window = len(commits_seen)
    if commits_in_window == 0:
        # Ensure an untracked/gitignored directory inside an enclosing repo falls back to mtime metrics.
        ls_res = _run_git(top_real, "ls-files", "-z", "--", *pathspecs)
        tracked_match = (
            ls_res is not None
            and ls_res.returncode == 0
            and any(_matches_md(p) for p in ls_res.stdout.split("\0") if p)
        )
        if not tracked_match:
            hist_res = _run_git(top_real, "log", "-n", "50", "--no-renames", "--name-only", "-z", "--format=", "--", *pathspecs)
            hist_match = (
                hist_res is not None
                and hist_res.returncode == 0
                and any(_matches_md(p.lstrip("\n")) for p in hist_res.stdout.split("\0") if p.lstrip("\n"))
            )
            if not hist_match:
                return None
    append_only = (
        commits_in_window >= 2
        and lines_added > 0
        and lines_deleted == 0
        and files_deleted == 0
    )

    return {
        "method": "git",
        "window_days": window_days,
        "commits_in_window": commits_in_window,
        "lines_added": lines_added,
        "lines_deleted": lines_deleted,
        "files_added": files_added,
        "files_deleted": files_deleted,
        "forgetting_ratio": forgetting_ratio,
        "append_only": append_only,
        "total_line_churn": total_line_churn,
        "file_revs": file_revs,
        "file_added": file_added,
        "file_deleted": file_deleted,
    }


# ---------------------------------------------------------------- store evaluation

def evaluate_store(spec: StoreSpec, cfg: EvalConfig, now: float) -> tuple[dict[str, Any], list[str]]:
    """Evaluate a single Markdown memory store; returns (store_report, errors)."""
    errors: list[str] = []
    today = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).date()

    if spec.files is not None:
        files = spec.files
    else:
        files, walk_errs = _collect_md_files(spec.root, recursive=not spec.top_level_only)
        errors.extend(walk_errs)

    total_entries = 0
    dated_entries = 0
    stale_entries = 0
    undated_entries = 0
    stale_locs: list[dict[str, Any]] = []
    undated_locs: list[dict[str, Any]] = []

    readable_files = 0
    total_chars = 0
    total_bytes = 0
    total_lines = 0
    largest_file: dict[str, Any] | None = None
    mtimes: list[float] = []
    sizes: list[int] = []
    caps_report: list[dict[str, Any]] = []

    for fpath in files:
        text, nbytes, mtime, err = _read_regular_text(fpath, MAX_FILE_BYTES)
        if err is not None or text is None:
            errors.append(err or f"{scrub(str(fpath))}: unreadable")
            continue
        readable_files += 1
        nchars = len(text)
        nlines = len(text.splitlines())
        total_chars += nchars
        total_bytes += nbytes
        total_lines += nlines
        mtimes.append(mtime)
        sizes.append(nbytes)

        scrub_path = scrub(str(fpath))
        if largest_file is None or nbytes > largest_file["bytes"]:
            largest_file = {"path": scrub_path, "chars": nchars, "bytes": nbytes, "lines": nlines}

        # 1. Staleness & undated ("immortal") facts
        for span in parse_markdown_entries(text, today):
            total_entries += 1
            if span.latest_date is None:
                undated_entries += 1
                undated_locs.append({"path": scrub_path, "line": span.line})
            else:
                dated_entries += 1
                age_days = (today - span.latest_date).days
                if age_days > cfg.max_age_days:
                    stale_entries += 1
                    stale_locs.append({
                        "path": scrub_path,
                        "line": span.line,
                        "date": span.latest_date.isoformat(),
                        "age_days": age_days,
                    })

        # 3b. Size-cap pressure checks (CLI overrides take precedence; else configured file caps)
        applicable_caps: list[tuple[int, str, str]] = []
        if cfg.char_limit is not None:
            applicable_caps.append((cfg.char_limit, "chars", "cli"))
        if cfg.line_limit is not None:
            applicable_caps.append((cfg.line_limit, "lines", "cli"))
        if cfg.byte_limit is not None:
            applicable_caps.append((cfg.byte_limit, "bytes", "cli"))
        if not applicable_caps and fpath.name in spec.file_caps:
            applicable_caps.append(spec.file_caps[fpath.name])

        for limit, unit, source in applicable_caps:
            current = nchars if unit == "chars" else (nlines if unit == "lines" else nbytes)
            ratio = round(current / limit, 4) if limit > 0 else 0.0
            status = "exceeded" if ratio >= 1.0 else ("pressure" if ratio >= cfg.cap_warn_ratio else "ok")
            caps_report.append({
                "path": scrub_path,
                "unit": unit,
                "current": current,
                "limit": limit,
                "ratio": ratio,
                "source": scrub(source),
                "status": status,
            })

    stale_locs.sort(key=lambda item: (-item["age_days"], item["path"], item["line"]))
    undated_locs.sort(key=lambda item: (item["path"], item["line"]))

    stale_ratio = round(stale_entries / total_entries, 4) if total_entries > 0 else 0.0
    stale_of_dated_ratio = round(stale_entries / dated_entries, 4) if dated_entries > 0 else 0.0
    undated_ratio = round(undated_entries / total_entries, 4) if total_entries > 0 else 0.0

    # 2 & 3a. Forgetting health and churn (git history if available, else mtime/size trend)
    git_hist = _git_store_history(spec, files, now, cfg.window_days)
    if git_hist is not None:
        forgetting: dict[str, Any] = {
            "method": "git",
            "window_days": git_hist["window_days"],
            "commits_in_window": git_hist["commits_in_window"],
            "lines_added": git_hist["lines_added"],
            "lines_deleted": git_hist["lines_deleted"],
            "files_added": git_hist["files_added"],
            "files_deleted": git_hist["files_deleted"],
            "forgetting_ratio": git_hist["forgetting_ratio"],
            "append_only": git_hist["append_only"],
            "append_only_suspected": False,
        }
        high_churn_list = [
            {
                "path": scrub(rel_p),
                "revisions": revs,
                "lines_added": git_hist["file_added"].get(rel_p, 0),
                "lines_deleted": git_hist["file_deleted"].get(rel_p, 0),
            }
            for rel_p, revs in git_hist["file_revs"].items()
            if cfg.churn_revisions > 0 and revs >= cfg.churn_revisions
        ]
        high_churn_list.sort(key=lambda item: (-item["revisions"], item["path"]))
        churn: dict[str, Any] = {
            "method": "git",
            "window_days": git_hist["window_days"],
            "commits_in_window": git_hist["commits_in_window"],
            "total_line_churn": git_hist["total_line_churn"],
            "churn_threshold_revisions": cfg.churn_revisions,
            "high_churn_file_count": len(high_churn_list),
            "high_churn_files": high_churn_list[:MAX_CHURN_FILES],
        }
    else:
        ages_days = [max(0.0, (now - mt) / DAY) for mt in mtimes]
        oldest_days = round(max(ages_days), 1) if ages_days else 0.0
        newest_days = round(min(ages_days), 1) if ages_days else 0.0
        span_days = round(oldest_days - newest_days, 1) if ages_days else 0.0
        old_mtime_files = sum(1 for a in ages_days if a > cfg.max_age_days)
        recent_7d = sum(1 for a in ages_days if a <= 7.0)
        recent_30d = sum(1 for a in ages_days if a <= 30.0)
        median_bytes = int(statistics.median(sizes)) if sizes else 0
        append_only_suspected = (
            len(ages_days) >= 5
            and span_days >= 30.0
            and (old_mtime_files / len(ages_days)) >= 0.5
            and newest_days <= 30.0
        )
        forgetting = {
            "method": "mtime_size_trend",
            "file_count": len(ages_days),
            "oldest_mtime_days": oldest_days,
            "newest_mtime_days": newest_days,
            "mtime_span_days": span_days,
            "old_mtime_files": old_mtime_files,
            "median_bytes": median_bytes,
            "append_only": False,
            "append_only_suspected": append_only_suspected,
        }
        churn = {
            "method": "mtime",
            "recently_modified_7d": recent_7d,
            "recently_modified_30d": recent_30d,
            "high_churn_file_count": 0,
            "high_churn_files": [],
        }

    # Assemble warnings (no memory contents ever included).
    warnings: list[dict[str, str]] = []
    if stale_entries > 0 and stale_ratio >= cfg.stale_warn_ratio:
        warnings.append({
            "code": "stale_entries_high",
            "detail": (
                f"{stale_entries}/{total_entries} entries ({stale_ratio * 100:.1f}%) "
                f"older than {cfg.max_age_days}d (threshold {cfg.stale_warn_ratio * 100:.0f}%)"
            ),
        })
    if undated_entries > 0 and undated_ratio >= cfg.undated_warn_ratio:
        warnings.append({
            "code": "undated_immortal_high",
            "detail": (
                f"{undated_entries}/{total_entries} entries ({undated_ratio * 100:.1f}%) "
                f"undated/immortal (threshold {cfg.undated_warn_ratio * 100:.0f}%)"
            ),
        })
    if forgetting["append_only"]:
        warnings.append({
            "code": "append_only",
            "detail": (
                f"0 lines and 0 files deleted across {forgetting['commits_in_window']} commits "
                f"(+{forgetting['lines_added']} lines in {cfg.window_days}d window)"
            ),
        })
    elif forgetting["append_only_suspected"]:
        warnings.append({
            "code": "append_only_suspected",
            "detail": (
                f"{forgetting['old_mtime_files']}/{forgetting['file_count']} files untouched "
                f">{cfg.max_age_days}d across {forgetting['mtime_span_days']}d mtime span with recent additions"
            ),
        })
    if churn["high_churn_file_count"] > 0:
        warnings.append({
            "code": "high_churn",
            "detail": (
                f"{churn['high_churn_file_count']} file(s) revised >={cfg.churn_revisions} times "
                f"in {cfg.window_days}d window"
            ),
        })
    for cap in caps_report:
        if cap["status"] == "exceeded":
            warnings.append({
                "code": "cap_exceeded",
                "detail": f"{cap['path']}: {cap['current']}/{cap['limit']} {cap['unit']} ({cap['ratio'] * 100:.1f}%, {cap['source']})",
            })
        elif cap["status"] == "pressure":
            warnings.append({
                "code": "cap_pressure",
                "detail": f"{cap['path']}: {cap['current']}/{cap['limit']} {cap['unit']} ({cap['ratio'] * 100:.1f}%, {cap['source']})",
            })

    report = {
        "name": scrub(spec.name),
        "kind": spec.kind,
        "root": scrub(str(spec.root)),
        "file_count": readable_files,
        "size": {
            "total_chars": total_chars,
            "total_bytes": total_bytes,
            "total_lines": total_lines,
            "largest_file": largest_file,
        },
        "staleness": {
            "max_age_days": cfg.max_age_days,
            "total_entries": total_entries,
            "dated_entries": dated_entries,
            "stale_entries": stale_entries,
            "undated_entries": undated_entries,
            "stale_ratio": stale_ratio,
            "stale_of_dated_ratio": stale_of_dated_ratio,
            "undated_ratio": undated_ratio,
            "stale_locations": stale_locs[:MAX_LOCATIONS],
            "undated_locations": undated_locs[:MAX_LOCATIONS],
        },
        "forgetting": forgetting,
        "churn": churn,
        "caps": caps_report,
        "warnings": warnings,
        "healthy": len(warnings) == 0,
    }
    return report, errors


# ---------------------------------------------------------------- formatting & CLI

def format_human(result: dict[str, Any]) -> str:
    lines: list[str] = []
    for st in result["stores"]:
        badge = "WARN" if st["warnings"] else "OK"
        stal = st["staleness"]
        forg = st["forgetting"]
        ch = st["churn"]
        lines.append(
            f"[{badge}] {st['name']} ({st['kind']}, {st['root']}) — "
            f"{st['file_count']} files, {stal['total_entries']} entries"
        )
        lines.append(
            f"  staleness: {stal['stale_entries']}/{stal['total_entries']} stale "
            f"(>{stal['max_age_days']}d, {stal['stale_ratio'] * 100:.1f}%), "
            f"{stal['undated_entries']}/{stal['total_entries']} undated/immortal ({stal['undated_ratio'] * 100:.1f}%)"
        )
        if stal["stale_locations"]:
            sample = ", ".join(
                f"{loc['path']}:{loc['line']} ({loc['date']})"
                for loc in stal["stale_locations"][:5]
            )
            lines.append(f"  oldest stale: {sample}")
        if forg["method"] == "git":
            ratio_str = f"{forg['forgetting_ratio']:.3f}" if forg["forgetting_ratio"] is not None else "n/a"
            flag = " [APPEND-ONLY]" if forg["append_only"] else ""
            lines.append(
                f"  forgetting (git, {forg['window_days']}d): {forg['commits_in_window']} commits, "
                f"+{forg['lines_added']}/-{forg['lines_deleted']} lines (ratio {ratio_str}), "
                f"+{forg['files_added']}/-{forg['files_deleted']} files{flag}"
            )
            churn_line = (
                f"  churn: {ch['total_line_churn']} lines, "
                f"{ch['high_churn_file_count']} high-churn file(s) (>={ch['churn_threshold_revisions']} revs)"
            )
            if ch["high_churn_files"]:
                top = ", ".join(f"{c['path']} ({c['revisions']})" for c in ch["high_churn_files"][:5])
                churn_line += f": {top}"
            lines.append(churn_line)
        else:
            flag = " [APPEND-ONLY SUSPECTED]" if forg["append_only_suspected"] else ""
            lines.append(
                f"  forgetting (mtime): {forg['file_count']} files, span {forg['mtime_span_days']}d, "
                f"{forg['old_mtime_files']} older than {stal['max_age_days']}d{flag}"
            )
            lines.append(
                f"  churn (mtime): {ch['recently_modified_7d']} modified <=7d, "
                f"{ch['recently_modified_30d']} modified <=30d"
            )
        if st["caps"]:
            cap_parts = []
            for cap in st["caps"]:
                tag = f" [{cap['status'].upper()}]" if cap["status"] != "ok" else ""
                cap_parts.append(
                    f"{Path(cap['path']).name} {cap['current']}/{cap['limit']} {cap['unit']} "
                    f"({cap['ratio'] * 100:.1f}%, {cap['source']}){tag}"
                )
            lines.append("  caps: " + "; ".join(cap_parts))
        for w in st["warnings"]:
            lines.append(f"  warning [{w['code']}]: {w['detail']}")
    for err in result["errors"]:
        lines.append(f"error: {err}")
    sm = result["summary"]
    lines.append(
        f"summary: {sm['stores_evaluated']} stores, {sm['stores_with_warnings']} with warnings, "
        f"{sm['total_warnings']} warnings, {sm['error_count']} errors "
        f"({sm['skipped_empty_stores']} empty stores skipped)"
    )
    return "\n".join(lines) + "\n"


def _parse_ratio(raw: str, name: str) -> float:
    try:
        val = float(raw)
    except ValueError as exc:
        raise EvalUsageError(f"{name} must be a number between 0 and 1") from exc
    if not (0.0 <= val <= 1.0):
        raise EvalUsageError(f"{name} must be between 0.0 and 1.0")
    return val


def _parse_non_neg_int(raw: str, name: str) -> int:
    try:
        val = int(raw)
    except ValueError as exc:
        raise EvalUsageError(f"{name} must be a non-negative integer") from exc
    if val < 0:
        raise EvalUsageError(f"{name} must be >= 0")
    return val


def _parse_pos_int(raw: str, name: str) -> int:
    try:
        val = int(raw)
    except ValueError as exc:
        raise EvalUsageError(f"{name} must be a positive integer") from exc
    if val <= 0:
        raise EvalUsageError(f"{name} must be > 0")
    return val


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ade-memory-eval",
        description="Read-only, zero-token health check for Markdown memory stores.",
    )
    p.add_argument("paths", nargs="*", help="Explicit file, directory, or glob paths (default: discover stores under --home)")
    p.add_argument("--home", type=Path, default=None, help="Home directory for default store and config discovery")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON report")
    p.add_argument("--max-age-days", default=str(DEFAULT_MAX_AGE_DAYS), help=f"Staleness threshold in days (default {DEFAULT_MAX_AGE_DAYS})")
    p.add_argument("--window-days", default=str(DEFAULT_WINDOW_DAYS), help=f"Git history window in days; 0=all (default {DEFAULT_WINDOW_DAYS})")
    p.add_argument("--stale-warn-ratio", default=str(DEFAULT_STALE_WARN_RATIO), help=f"Warn when stale/total >= R (default {DEFAULT_STALE_WARN_RATIO})")
    p.add_argument("--undated-warn-ratio", default=str(DEFAULT_UNDATED_WARN_RATIO), help=f"Warn when undated/total >= R (default {DEFAULT_UNDATED_WARN_RATIO})")
    p.add_argument("--churn-revisions", default=str(DEFAULT_CHURN_REVISIONS), help=f"Warn when a file has >= N git revisions in window; 0=off (default {DEFAULT_CHURN_REVISIONS})")
    p.add_argument("--cap-warn-ratio", default=str(DEFAULT_CAP_WARN_RATIO), help=f"Warn when capped file usage >= R (default {DEFAULT_CAP_WARN_RATIO})")
    p.add_argument("--char-limit", default=None, help="Override per-file character cap")
    p.add_argument("--line-limit", default=None, help="Override per-file line cap")
    p.add_argument("--byte-limit", default=None, help="Override per-file byte cap")
    return p


def run_eval(
    paths: list[str],
    cfg: EvalConfig,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    ts = time.time() if now is None else now
    skipped_empty = 0
    if paths:
        specs, errors = resolve_explicit_stores(paths, cfg.home)
    else:
        specs, skipped_empty, errors = discover_default_stores(cfg.home)

    store_reports: list[dict[str, Any]] = []
    for spec in specs:
        rep, st_errors = evaluate_store(spec, cfg, ts)
        store_reports.append(rep)
        errors.extend(st_errors)

    total_warnings = sum(len(s["warnings"]) for s in store_reports)
    stores_with_warnings = sum(1 for s in store_reports if s["warnings"])
    if errors:
        exit_code = EXIT_ERROR
    elif total_warnings > 0:
        exit_code = EXIT_WARN
    else:
        exit_code = EXIT_OK

    return {
        "version": REPORT_VERSION,
        "generated_at": iso_utc(ts),
        "exit": exit_code,
        "config": {
            "max_age_days": cfg.max_age_days,
            "window_days": cfg.window_days,
            "stale_warn_ratio": cfg.stale_warn_ratio,
            "undated_warn_ratio": cfg.undated_warn_ratio,
            "churn_revisions": cfg.churn_revisions,
            "cap_warn_ratio": cfg.cap_warn_ratio,
            "char_limit": cfg.char_limit,
            "line_limit": cfg.line_limit,
            "byte_limit": cfg.byte_limit,
        },
        "summary": {
            "stores_evaluated": len(store_reports),
            "stores_with_warnings": stores_with_warnings,
            "total_warnings": total_warnings,
            "error_count": len(errors),
            "skipped_empty_stores": skipped_empty,
        },
        "stores": store_reports,
        "errors": errors,
    }


def main(argv: list[str] | None = None, *, now: float | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_USAGE

    try:
        cfg = EvalConfig(
            home=(args.home if args.home is not None else Path.home()).expanduser(),
            max_age_days=_parse_non_neg_int(args.max_age_days, "--max-age-days"),
            window_days=_parse_non_neg_int(args.window_days, "--window-days"),
            stale_warn_ratio=_parse_ratio(args.stale_warn_ratio, "--stale-warn-ratio"),
            undated_warn_ratio=_parse_ratio(args.undated_warn_ratio, "--undated-warn-ratio"),
            churn_revisions=_parse_non_neg_int(args.churn_revisions, "--churn-revisions"),
            cap_warn_ratio=_parse_ratio(args.cap_warn_ratio, "--cap-warn-ratio"),
            char_limit=_parse_pos_int(args.char_limit, "--char-limit") if args.char_limit is not None else None,
            line_limit=_parse_pos_int(args.line_limit, "--line-limit") if args.line_limit is not None else None,
            byte_limit=_parse_pos_int(args.byte_limit, "--byte-limit") if args.byte_limit is not None else None,
        )
    except EvalUsageError as exc:
        print(f"ade-memory-eval: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        result = run_eval(args.paths, cfg, now=now)
        if args.as_json:
            sys.stdout.write(json.dumps(result, indent=2) + "\n")
        else:
            sys.stdout.write(format_human(result))
        sys.stdout.flush()
    except OSError as exc:
        print(f"ade-memory-eval: {type(exc).__name__} (errno {exc.errno})", file=sys.stderr)
        return EXIT_ERROR
    return int(result["exit"])


if __name__ == "__main__":
    sys.exit(main())
