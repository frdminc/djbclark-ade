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
    fix(...)    -> dict   raise-only atomic edit of the one top-level key
    scan_sessions(...)    recent session logs for the over-budget warnings
CLI: bin/ade-codex-doc-budget (check | fix).
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
BACKUP_KEEP = 3
BACKUP_RE = re.compile(r"^config\.toml\.docbudget-bak-\d{8}T\d{6}Z$")
LOCK_WAIT_S = 30.0

SESSION_FILES = 40             # newest session files examined
SESSION_HEAD_BYTES = 1 << 20   # per file
SESSION_TOTAL_BYTES = 16 << 20
COMBINED_RE = re.compile(
    rb"Combined user instructions use (\d+) bytes, above the (\d+)-byte `project_doc_max_bytes` setting"
)
TRUNC_RE = re.compile(rb"Loaded only (\d+) of (\d+) bytes from `[^`]*`[^\"]{0,200}?under the (\d+)-byte project instruction budget")
EXHAUSTED_RE = re.compile(rb"The (\d+)-byte project instruction budget was exhausted|because the (\d+)-byte budget was exhausted")


class BudgetError(Exception):
    """A usage, parse or I/O problem (CLI exit 2)."""


# --------------------------------------------------------------------------- paths / config

def codex_home(env: dict[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    raw = (e.get("CODEX_HOME") or "").strip()
    return Path(raw).expanduser() if raw else Path.home() / ".codex"


def config_path(home: Path) -> Path:
    return home / "config.toml"


def read_config(path: Path) -> tuple[str, dict[str, Any]]:
    """(raw text, parsed table). A missing file is ('', {}); malformed TOML raises BudgetError."""
    try:
        raw = path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        return "", {}
    except (OSError, UnicodeDecodeError) as exc:
        raise BudgetError(f"cannot read {path}: {exc.__class__.__name__}") from exc
    try:
        return raw, tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise BudgetError(f"{path} is not valid TOML: {exc}") from exc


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
        st = path.stat()  # follows symlinks, like Codex
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > MAX_DOC_READ:
        return st.st_size
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return len(data) if data.decode("utf-8", "replace").strip() else None


def global_doc(home: Path) -> tuple[Path, int] | None:
    """Global user instructions: AGENTS.override.md, else AGENTS.md; Codex trims the text."""
    for name in (LOCAL_NAME, DEFAULT_NAME):
        p = home / name
        try:
            if not p.is_file():
                continue
            text = p.read_bytes().decode("utf-8", "replace").strip()
        except OSError:
            continue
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

def _git_worktrees(repo: Path) -> list[Path]:
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    try:
        r = subprocess.run(
            ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
            capture_output=True, text=True, timeout=GIT_TIMEOUT_S, env=env, check=False,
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


def enumerate_projects(cfg: dict[str, Any]) -> tuple[list[tuple[Path, str]], list[str]]:
    """[(path, source)] for every trusted `[projects."<path>"]` entry that exists, plus each git
    worktree of those repos (bounded). Untrusted projects load no project docs and are skipped."""
    notes: list[str] = []
    projects = cfg.get("projects")
    seen: set[Path] = set()
    rows: list[tuple[Path, str]] = []
    if not isinstance(projects, dict):
        return rows, notes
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
        for wt in _git_worktrees(real):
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


def _newest_session_files(root: Path, limit: int) -> list[Path]:
    """Newest `limit` rollout files by walking the YYYY/MM/DD tree newest-first (bounded)."""
    out: list[tuple[float, Path]] = []
    if not _is_dir(root):
        return []

    def names_desc(d: Path) -> list[os.DirEntry]:
        try:
            return sorted(os.scandir(d), key=lambda e: e.name, reverse=True)
        except OSError:
            return []

    for y in names_desc(root):
        if not y.is_dir(follow_symlinks=False):
            continue
        for m in names_desc(Path(y.path)):
            if not m.is_dir(follow_symlinks=False):
                continue
            for day in names_desc(Path(m.path)):
                if not day.is_dir(follow_symlinks=False):
                    continue
                for f in names_desc(Path(day.path)):
                    if f.is_file(follow_symlinks=False) and f.name.endswith(".jsonl"):
                        try:
                            out.append((f.stat().st_mtime, Path(f.path)))
                        except OSError:
                            continue
                if len(out) >= limit:
                    break
            if len(out) >= limit:
                break
        if len(out) >= limit:
            break
    out.sort(key=lambda t: t[0], reverse=True)
    return [p for _, p in out[:limit]]


def scan_sessions(home: Path, *, max_files: int = SESSION_FILES, head_bytes: int = SESSION_HEAD_BYTES,
                  total_bytes: int = SESSION_TOTAL_BYTES) -> dict[str, Any]:
    """Look for Codex's budget warnings in recent session logs. Ids, paths and numbers only.

    A hit is a JSON string value that *starts with* the warning (an agent quoting it mid-sentence
    does not count). Reads at most `head_bytes` per file and `total_bytes` overall.
    """
    root = home / "sessions"
    hits: list[dict[str, Any]] = []
    scanned = 0
    spent = 0
    for path in _newest_session_files(root, max_files):
        if spent >= total_bytes:
            break
        try:
            with path.open("rb") as fh:
                blob = fh.read(min(head_bytes, total_bytes - spent))
        except OSError:
            continue
        spent += len(blob)
        scanned += 1
        if not (COMBINED_RE.search(blob) or TRUNC_RE.search(blob) or EXHAUSTED_RE.search(blob)):
            continue
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else path.name
        mtime = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for line in blob.split(b"\n"):
            if not (COMBINED_RE.search(line) or TRUNC_RE.search(line) or EXHAUSTED_RE.search(line)):
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            for s in _string_values(rec):
                b = s.encode("utf-8", "replace")
                m = COMBINED_RE.match(b)
                if m:
                    hits.append({"file": rel, "mtime": mtime, "kind": "combined-over-budget",
                                 "bytes": int(m.group(1)), "limit": int(m.group(2))})
                    break
                m = TRUNC_RE.match(b)
                if m:
                    hits.append({"file": rel, "mtime": mtime, "kind": "project-doc-truncated",
                                 "bytes": int(m.group(2)), "loaded": int(m.group(1)), "limit": int(m.group(3))})
                    break
                m = EXHAUSTED_RE.match(b)
                if m:
                    hits.append({"file": rel, "mtime": mtime, "kind": "budget-exhausted",
                                 "limit": int(m.group(1) or m.group(2))})
                    break
    return {"scanned_files": scanned, "scanned_bytes": spent, "hits": hits}


# --------------------------------------------------------------------------- check

def check(home: Path | None = None, *, scan: bool = True) -> dict[str, Any]:
    """Read-only report. Raises BudgetError on unreadable/malformed config."""
    home = home or codex_home()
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
    plist, notes = enumerate_projects(cfg)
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
        report["sessions"] = scan_sessions(home)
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
        lines.append(f"  session logs: {len(s['hits'])} warning(s) in {s['scanned_files']} recent file(s)")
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


def _prune_backups(directory: Path) -> None:
    mine = sorted(p for p in directory.iterdir() if BACKUP_RE.match(p.name))
    for old in mine[:-BACKUP_KEEP]:
        try:
            old.unlink()
        except OSError:
            pass


def _acquire_lock(path: Path):
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.monotonic() + LOCK_WAIT_S
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EACCES):
                os.close(fd)
                raise BudgetError(f"cannot lock {path}: {exc.strerror}") from exc
            if time.monotonic() >= deadline:
                os.close(fd)
                raise BudgetError(f"timed out waiting for the lock {path}") from exc
            time.sleep(0.1)


def fix(home: Path | None = None, *, dry_run: bool = False, target: int | None = None) -> dict[str, Any]:
    """Raise `project_doc_max_bytes` to the target; never lower, never touch another key."""
    home = home or codex_home()
    if not _is_dir(home):
        return {"action": "skipped", "reason": "no Codex home", "codex_home": str(home)}
    cfg_path = config_path(home)
    real = Path(os.path.realpath(cfg_path))  # edit through a symlink, atomically, on the real file
    # A dry run changes nothing, so it takes no lock and leaves no lock file behind.
    lock_fd = None if dry_run else _acquire_lock(real.parent / (real.name + ".ade-lock"))
    try:
        raw, cfg = read_config(real)           # malformed -> BudgetError before any write
        limit, present = effective_limit(cfg)
        if limit == 0:
            return {"action": "noop", "limit": 0, "key_present": present, "reason": "0 disables project docs; left alone"}
        wanted = target if target is not None else check(home, scan=False)["target"]
        if limit >= wanted:
            return {"action": "noop", "limit": limit, "target": wanted, "key_present": present}
        new_raw = edit_text(raw, wanted)
        try:
            new_cfg = tomllib.loads(new_raw)
        except tomllib.TOMLDecodeError as exc:
            raise BudgetError(f"refusing to write: edited TOML does not parse: {exc}") from exc
        expect = dict(cfg)
        expect[KEY] = wanted
        if new_cfg != expect:
            raise BudgetError("refusing to write: edit would change more than the one key")
        result = {"action": "would-raise" if dry_run else "raised", "from": limit, "limit": wanted,
                  "target": wanted, "key_present": present, "config": str(real)}
        if dry_run:
            return result
        mode = 0o600
        backup = None
        if _exists(real):
            mode = real.stat().st_mode & 0o777
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = real.parent / f"config.toml.docbudget-bak-{stamp}"
            bfd = os.open(str(backup), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(bfd, "wb") as fh:
                fh.write(raw.encode("utf-8"))
        fd, tmp = tempfile.mkstemp(prefix=".config.toml.", dir=str(real.parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(new_raw.encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, mode)
            _, back = read_config(Path(tmp))   # verify the bytes on disk, not the string in memory
            if back != expect:
                raise BudgetError("verification failed on the temp file; nothing replaced")
            os.replace(tmp, real)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        if backup is not None:
            result["backup"] = str(backup)
            _prune_backups(real.parent)
        return result
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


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
    args = ap.parse_args(argv)
    try:
        if args.cmd == "check":
            report = check(scan=not args.no_sessions)
            print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_text(report))
            return exit_code(report)
        result = fix(dry_run=args.dry_run)
        print(json.dumps(result, sort_keys=True) if args.json else
              " ".join(f"{k}={v}" for k, v in result.items()))
        return 0
    except BudgetError as exc:
        print(f"ade-codex-doc-budget: {exc}", file=sys.stderr)
        return 2
