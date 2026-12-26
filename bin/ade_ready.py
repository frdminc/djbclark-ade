"""ade_ready: read-only ready queue over docs/queue.d/carried/*.md and ade_claims (docs/parallel-dev.md section VI).

Answers "which carried queue item can an agent start now, with nothing it would collide with?"
without mutating queue fragments, claims, git state, or bytecode caches.

Classifies each carried item into one of four states:
  - ready:    status open, all deps satisfied, files overlap no active same-repo claim
              (or no files, no deps, and `kind: docs` with no shared overlap).
  - blocked:  has files, and at least one `deps` entry is unsatisfied.
  - claimed:  all deps satisfied, and `files`/`shared` overlap an active same-repo claim.
  - unscoped: has no `files` (and is not a dep-free `kind: docs` item); listed apart.

Exit codes:
  0  report generated (whether or not any item is ready)
  2  usage error, missing/unreadable/invalid queue fragment, invalid glob pattern,
     or unreadable/corrupt claim registry (`list_claims("active", strict=True)`)

Stdlib only; Python 3.9 compatible.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional, Sequence

EXIT_OK = 0
EXIT_ERROR = 2

STATES = ("ready", "claimed", "blocked", "unscoped")
STATE_ORDER = {"ready": 0, "claimed": 1, "blocked": 2, "unscoped": 3}
ALLOWED_KEYS = ("id", "status", "order", "files", "deps", "shared", "kind")

FILENAME_RE = re.compile(r"^([0-9]+[a-z]?)-([a-z0-9][a-z0-9-]*)\.md$")
KIND_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
TITLE_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

GIT_TIMEOUT = 60
GH_TIMEOUT = 30

# Clear repository-location variables so parent hooks or linked worktrees never redirect `-C DIR`.
_GIT_LOCATION_VARS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_PREFIX",
    "GIT_NAMESPACE",
    "GIT_GRAFT_FILE",
    "GIT_SHALLOW_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_CEILING_DIRECTORIES",
)

# Empty overrides neutralize attacker-controlled fsmonitor hooks when inspecting untrusted repos.
_GIT_SAFE = ("-c", "core.fsmonitor=", "-c", "core.fsmonitorHook=")


class ReadyError(Exception):
    """Usage, queue fragment, pattern, or claim registry failure (CLI exit 2)."""

    def __init__(self, problems: Sequence[str]):
        cleaned = [str(p) for p in problems if p]
        super().__init__("; ".join(cleaned))
        self.problems = cleaned


@dataclass(frozen=True)
class QueueItem:
    section: str
    id: str
    status: str
    order: int
    files: tuple[str, ...]
    shared: tuple[str, ...]
    deps: tuple[str, ...]
    kind: str
    title: str
    body: str
    path: str

    def sort_key(self) -> tuple[int, str]:
        m = re.match(r"^([0-9]+)([a-z]?)$", self.id)
        return (int(m.group(1)), m.group(2)) if m else (0, self.id)


# --------------------------------------------------------------------------------------------
# sibling loaders and safe subprocess / file helpers
# --------------------------------------------------------------------------------------------


def _load_sibling(name: str) -> Any:
    """Load our trusted sibling module from the same bin/ directory."""
    path = Path(__file__).resolve().with_name(name + ".py")
    found = sys.modules.get(name)
    if found is not None and getattr(found, "__file__", None):
        if Path(found.__file__).resolve() == path:
            return found
    key = name if found is None else "_ade_ready_sibling_" + name
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    if spec is None or spec.loader is None:
        raise ReadyError([f"cannot load sibling module {path}"])
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(key, None)
        raise
    return module


def _claims_mod() -> Any:
    return _load_sibling("ade_claims")


def _queue_mod() -> Any:
    return _load_sibling("ade_queue")


def _clean_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_LOCATION_VARS}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run_git(repo: Path, *args: str, timeout: int = GIT_TIMEOUT) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["git", *_GIT_SAFE, "-C", str(repo), *args],
            check=False,
            capture_output=True,
            timeout=timeout,
            env=_clean_git_env(),
        )
    except OSError as exc:
        raise ReadyError([f"could not execute git: {exc}"]) from exc
    except subprocess.TimeoutExpired as exc:
        raise ReadyError([f"git command timed out after {timeout}s"]) from exc


def _read_regular_text(path: Path) -> str:
    """Open a regular file without following symlinks and decode UTF-8."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{path} is not a regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return fh.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _escape_cell(text: str) -> str:
    """Sanitize untrusted text for terminal table output."""
    return CONTROL_RE.sub(" ", text).replace("|", "\\|").strip()


def _extract_title(body: str) -> str:
    m = TITLE_BOLD_RE.search(body)
    raw = m.group(1) if m else body.split("\n", 1)[0]
    return " ".join(raw.split()).strip()


def _default_reports_dir() -> Path:
    return Path(os.environ.get("ADE_REPORTS_DIR") or (Path.home() / ".local/state/agent-reports"))


@contextlib.contextmanager
def _scoped_state_dir(state_dir: Optional[Path]) -> Iterator[None]:
    if state_dir is None:
        yield
        return
    prev = os.environ.get("ADE_STATE_DIR")
    os.environ["ADE_STATE_DIR"] = str(state_dir)
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop("ADE_STATE_DIR", None)
        else:
            os.environ["ADE_STATE_DIR"] = prev


# --------------------------------------------------------------------------------------------
# queue fragment parsing (docs/queue.d/carried/*.md)
# --------------------------------------------------------------------------------------------


def _parse_frontmatter(text: str, where: str) -> tuple[dict[str, str], str]:
    """Parse `---` front matter using `ade_queue.parse_fragment` so both tools enforce identical keys."""
    aq = _queue_mod()
    try:
        return aq.parse_fragment(text, where)
    except aq.QueueError as exc:
        raise ReadyError(exc.problems) from None


def _check_queue_dir_chain(repo: Path, section: str) -> Path:
    docs_dir = repo / "docs"
    qd = docs_dir / "queue.d"
    sdir = qd / section
    for p, label in ((docs_dir, "docs"), (qd, "docs/queue.d"), (sdir, f"docs/queue.d/{section}")):
        if p.is_symlink():
            raise ReadyError([f"{label}: is a symlink (not followed)"])
    if not qd.is_dir():
        raise ReadyError([f"docs/queue.d: no such directory in {repo}"])
    if not sdir.is_dir():
        raise ReadyError([f"docs/queue.d/{section}: no such directory in {repo}"])
    return sdir


def load_carried_items(repo: Path) -> list[QueueItem]:
    """Read and validate all carried queue fragments under `docs/queue.d/carried/`.
    Raises ReadyError (fail-closed) on any symlink, unreadable file, invalid front matter,
    duplicate id, or malformed `deps` ref."""
    aq = _queue_mod()
    sdir = _check_queue_dir_chain(repo, "carried")
    try:
        entries = sorted(sdir.iterdir())
    except OSError as exc:
        raise ReadyError([f"docs/queue.d/carried: cannot list directory: {exc}"]) from exc

    problems: list[str] = []
    items: list[QueueItem] = []
    seen: dict[str, str] = {}

    for fp in entries:
        if fp.name == "_section.md" or (fp.name.startswith(".") and not fp.name.endswith(".md")):
            continue
        rel = f"docs/queue.d/carried/{fp.name}"
        if fp.is_symlink() or not fp.is_file() or not fp.name.endswith(".md"):
            problems.append(f"{rel}: not a fragment (must be a regular .md file; symlinks are not followed)")
            continue
        try:
            text = _read_regular_text(fp)
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"{rel}: unreadable ({exc})")
            continue
        try:
            meta, body = _parse_frontmatter(text, rel)
        except ReadyError as exc:
            problems.extend(exc.problems)
            continue

        before = len(problems)
        id_ = meta.get("id", "")
        if not aq.ID_RE.match(id_):
            problems.append(f"{rel}: id {id_!r} must be digits with an optional lowercase letter")
        fm = FILENAME_RE.match(fp.name)
        if not fm:
            problems.append(f"{rel}: file name must be <id>-<slug>.md")
        elif fm.group(1) != id_:
            problems.append(f"{rel}: file name starts with {fm.group(1)} but id is {id_!r}")

        status = meta.get("status", "")
        if status != "open":
            problems.append(f"{rel}: status {status!r} must be 'open' in section carried")

        order = 0
        if "order" in meta:
            if re.match(r"^-?[0-9]+$", meta["order"]):
                order = int(meta["order"])
            else:
                problems.append(f"{rel}: order {meta['order']!r} must be an integer")

        kind = ""
        if "kind" in meta:
            if aq.KIND_RE.match(meta["kind"]):
                kind = meta["kind"]
            else:
                problems.append(f"{rel}: kind {meta['kind']!r} must match {aq.KIND_RE.pattern}")

        lists: dict[str, list[str]] = {"files": [], "shared": [], "deps": []}
        for k in ("files", "shared", "deps"):
            if k in meta:
                try:
                    lists[k] = aq.parse_list(meta[k])
                except ValueError as exc:
                    problems.append(f"{rel}: {k}: {exc}")

        for dep in lists["deps"]:
            if not dep or dep != dep.strip():
                problems.append(f"{rel}: deps entry {dep!r} is empty or padded")
            elif not (aq.DEP_ITEM_RE.match(dep) or aq.DEP_SLICE_RE.match(dep)):
                problems.append(f"{rel}: deps entry {dep!r} must be `<section>:<id>` or `slice:<manifest>/<name>`")

        problems.extend(aq.check_body(body, rel))

        if id_ in seen:
            problems.append(f"{rel}: duplicate id {id_} in section carried (also {seen[id_]})")
        seen[id_] = fp.name

        if len(problems) == before:
            items.append(
                QueueItem(
                    section="carried",
                    id=id_,
                    status=status,
                    order=order,
                    files=tuple(lists["files"]),
                    shared=tuple(lists["shared"]),
                    deps=tuple(lists["deps"]),
                    kind=kind,
                    title=_extract_title(body),
                    body=body,
                    path=rel,
                )
            )

    if problems:
        raise ReadyError(problems)

    items.sort(key=QueueItem.sort_key, reverse=True)
    items.sort(key=lambda it: it.order)
    return items


def _section_present_ids(repo: Path, section: str) -> set[str]:
    """Return ids currently present under `docs/queue.d/<section>/`."""
    aq = _queue_mod()
    if section not in aq.SECTIONS:
        raise ReadyError([f"invalid queue section {section!r}"])
    sdir = repo / "docs" / "queue.d" / section
    if sdir.is_symlink():
        raise ReadyError([f"docs/queue.d/{section}: is a symlink (not followed)"])
    if not sdir.exists():
        return set()
    if not sdir.is_dir():
        raise ReadyError([f"docs/queue.d/{section}: is not a directory"])
    try:
        entries = sorted(sdir.iterdir())
    except OSError as exc:
        raise ReadyError([f"docs/queue.d/{section}: cannot list directory: {exc}"]) from exc
    ids: set[str] = set()
    for fp in entries:
        if fp.name == "_section.md" or (fp.name.startswith(".") and not fp.name.endswith(".md")):
            continue
        if fp.is_symlink():
            raise ReadyError([f"docs/queue.d/{section}/{fp.name}: is a symlink (not followed)"])
        m = FILENAME_RE.match(fp.name)
        if m:
            ids.add(m.group(1))
    return ids


# --------------------------------------------------------------------------------------------
# git history probe for dependency typos (docs/parallel-dev.md VIII.2.d)
# --------------------------------------------------------------------------------------------


def _git_history_ids(repo: Path, section: str) -> tuple[Optional[set[str]], bool]:
    """Return `(historical_ids, is_shallow)` for `docs/queue.d/<section>/` from `git log`.
    Returns `(None, False)` when `repo` is not a git work tree or `git log` cannot be read."""
    aq = _queue_mod()
    if section not in aq.SECTIONS:
        raise ReadyError([f"invalid queue section {section!r}"])
    inside = _run_git(repo, "rev-parse", "--is-inside-work-tree")
    if inside.returncode != 0 or inside.stdout.decode("utf-8", "replace").strip() != "true":
        return None, False

    shallow_res = _run_git(repo, "rev-parse", "--is-shallow-repository")
    is_shallow = (
        shallow_res.returncode == 0
        and shallow_res.stdout.decode("utf-8", "replace").strip().lower() == "true"
    )

    rel_dir = f"docs/queue.d/{section}/"
    res = _run_git(repo, "log", "--format=", "--name-only", "--no-renames", "-z", "--", rel_dir)
    if res.returncode != 0:
        err_text = res.stderr.decode("utf-8", "replace").lower()
        if "does not have any commits yet" in err_text or "bad default revision" in err_text:
            return set(), is_shallow
        return None, is_shallow

    ids: set[str] = set()
    for chunk in res.stdout.split(b"\0"):
        if not chunk:
            continue
        path_str = chunk.decode("utf-8", "replace").strip("\n\r")
        if not path_str or not path_str.startswith(rel_dir):
            continue
        base = path_str[len(rel_dir) :]
        if "/" in base:
            continue
        m = FILENAME_RE.match(base)
        if m:
            ids.add(m.group(1))
    return ids, is_shallow


# --------------------------------------------------------------------------------------------
# repo context, claims join, and overlap detection (reusing bin/ade_claims.py)
# --------------------------------------------------------------------------------------------


def _resolve_repo_context(repo: Path, repo_origin: str = "") -> dict[str, Any]:
    """Resolve repository workspace metadata and tracked symlinks using `ade_claims` helpers."""
    ac = _claims_mod()
    ws_root: Optional[Path] = None
    ws_common: Optional[Path] = None
    ws_urls: set[str] = set()
    ws_remoteless = False

    if repo_origin:
        norm_o = ac.normalize_origin(repo_origin)
        if norm_o:
            ws_urls.add(norm_o)

    if repo.exists():
        ws = ac.find_workspace(repo)
        if ws is not None:
            ws_root = ws.root
            ws_common = ac._verified_common_dir(ws)
            rstate, rurls = ac._workspace_remote_urls(ws)
            if rstate == "set":
                for u in rurls:
                    nu = ac.normalize_origin(u)
                    if nu:
                        ws_urls.add(nu)
            elif rstate == "remoteless" and not ws_urls:
                ws_remoteless = True
        elif repo.is_dir():
            ws_root = repo.resolve()

    repo_name = ""
    for u in sorted(ws_urls):
        parts = [p for p in u.split("/") if p]
        if parts:
            repo_name = parts[-1]
            break
    if not repo_name and ws_root is not None:
        repo_name = ws_root.name

    return {
        "ws_root": ws_root,
        "ws_common": ws_common,
        "ws_urls": ws_urls,
        "ws_remoteless": ws_remoteless,
        "repo_name": repo_name,
        "tracked_cache": None,
    }


def _ensure_tracked_cache(ctx: dict[str, Any]) -> Any:
    if ctx["tracked_cache"] is None and ctx["ws_root"] is not None:
        ctx["tracked_cache"] = _claims_mod()._git_tracked_symlinks(ctx["ws_root"])
    return ctx["tracked_cache"]


def _load_active_claims(state_dir: Optional[Path]) -> list[dict[str, Any]]:
    ac = _claims_mod()
    with _scoped_state_dir(state_dir):
        try:
            return list(ac.list_claims("active", strict=True))
        except ac.ClaimsUnreadableError as exc:
            raise ReadyError([f"claim registry unreadable: {exc}"]) from exc


def _validate_item_patterns(
    items: Sequence[QueueItem], ctx: dict[str, Any]
) -> dict[str, tuple[list[str], list[str]]]:
    """Validate and normalize every item's `files` and `shared` patterns fail-closed via `ade_claims`."""
    ac = _claims_mod()
    problems: list[str] = []
    normalized: dict[str, tuple[list[str], list[str]]] = {}
    has_any_patterns = any(it.files or it.shared for it in items)
    tracked_cache = _ensure_tracked_cache(ctx) if has_any_patterns else None

    for it in items:
        norm_files: list[str] = []
        norm_shared: list[str] = []
        for field_name, raw_list, target in (("files", it.files, norm_files), ("shared", it.shared, norm_shared)):
            for pat in raw_list:
                try:
                    disp, _ = ac.expand_file_pattern(
                        pat,
                        repo_root=ctx["ws_root"],
                        strict_fs=True,
                        _tracked_cache=tracked_cache,
                    )
                except ValueError as exc:
                    problems.append(f"{it.path}: invalid {field_name} pattern {pat!r}: {exc}")
                else:
                    target.append(disp)
        normalized[it.id] = (norm_files, norm_shared)

    if problems:
        raise ReadyError(problems)
    return normalized


def _filter_same_repo_claims(
    active_claims: Sequence[dict[str, Any]], ctx: dict[str, Any]
) -> list[dict[str, Any]]:
    ac = _claims_mod()
    out: list[dict[str, Any]] = []
    for c in active_claims:
        has_f = ac._has_stored_file_field(c, "files")
        has_s = ac._has_stored_file_field(c, "shared")
        if not has_f and not has_s:
            continue
        if not ac._claim_same_repo_for_files(
            c, ctx["ws_urls"], ctx["ws_common"], ws_remoteless=ctx["ws_remoteless"]
        ):
            continue
        out.append(c)
    return out


def _item_claim_overlaps(
    norm_files: Sequence[str],
    norm_shared: Sequence[str],
    same_repo_claims: Sequence[dict[str, Any]],
    ctx: dict[str, Any],
) -> list[dict[str, Any]]:
    if not norm_files and not norm_shared:
        return []
    ac = _claims_mod()
    tracked_cache = _ensure_tracked_cache(ctx)
    blockers: list[dict[str, Any]] = []
    for c in same_repo_claims:
        has_f = ac._has_stored_file_field(c, "files")
        has_s = ac._has_stored_file_field(c, "shared")
        c_files = c["files"] if has_f else []
        c_shared = c["shared"] if has_s else []
        hit = ac.find_file_overlap(
            norm_files,
            norm_shared,
            c_files,
            c_shared,
            repo_root=ctx["ws_root"],
            _tracked_cache=tracked_cache,
        )
        if hit is not None:
            entry: dict[str, Any] = {
                "kind": "files",
                "claim": str(c.get("id") or ""),
                "owner": ac.owner_label(c),
                "pair": [hit[0], hit[1]],
            }
            slice_name = str(c.get("slice") or "")
            if slice_name:
                entry["slice"] = slice_name
            blockers.append(entry)
    return blockers


def _find_ready_overlaps(
    ready_entries: Sequence[tuple[str, list[str], list[str]]], ctx: dict[str, Any]
) -> list[dict[str, Any]]:
    """Report pairwise overlaps among `ready` items (informational; does not change item state)."""
    ac = _claims_mod()
    scoped = [(item_id, files, shared) for item_id, files, shared in ready_entries if files or shared]
    if len(scoped) < 2:
        return []
    tracked_cache = _ensure_tracked_cache(ctx)
    overlaps: list[dict[str, Any]] = []
    for i in range(len(scoped)):
        id_a, files_a, shared_a = scoped[i]
        for j in range(i + 1, len(scoped)):
            id_b, files_b, shared_b = scoped[j]
            hit = ac.find_file_overlap(
                files_a,
                shared_a,
                files_b,
                shared_b,
                repo_root=ctx["ws_root"],
                _tracked_cache=tracked_cache,
            )
            if hit is not None:
                overlaps.append(
                    {
                        "items": [id_a, id_b],
                        "kinds": [hit[2], hit[3]],
                        "pair": [hit[0], hit[1]],
                    }
                )
    return overlaps


# --------------------------------------------------------------------------------------------
# slice manifest lookup (docs/parallel-dev.md IV.5.c, VI.2.c, IX #8/#9)
# --------------------------------------------------------------------------------------------


def _lookup_slice_manifest(
    reports_dir: Path, manifest_id: str, slice_name: str, repo_name: str
) -> dict[str, Any]:
    """Merge matching `*/slices.json` entries for `(manifest_id, slice_name)`.
    Returns `{"status": "done" | "pr" | "unrecorded" | "conflict", "pr": int | None, "branch": str}`."""
    if not reports_dir.is_dir() or reports_dir.is_symlink():
        return {"status": "unrecorded", "pr": None, "branch": ""}
    try:
        lead_dirs = sorted(reports_dir.iterdir())
    except OSError:
        return {"status": "unrecorded", "pr": None, "branch": ""}

    found_done = False
    prs: set[int] = set()
    branch = ""
    found_any = False

    for lead_dir in lead_dirs:
        if lead_dir.is_symlink() or not lead_dir.is_dir():
            continue
        mf = lead_dir / "slices.json"
        if mf.is_symlink() or not mf.is_file():
            continue
        try:
            data = json.loads(_read_regular_text(mf))
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(data, dict) or data.get("manifest") != manifest_id:
            continue
        m_repo = data.get("repo")
        if isinstance(m_repo, str) and m_repo and repo_name and m_repo.casefold() != repo_name.casefold():
            continue
        slices = data.get("slices")
        if not isinstance(slices, list):
            continue
        for entry in slices:
            if not isinstance(entry, dict) or entry.get("name") != slice_name:
                continue
            found_any = True
            if entry.get("status") == "done":
                found_done = True
            pr_val = entry.get("pr")
            if isinstance(pr_val, int) and not isinstance(pr_val, bool) and pr_val > 0:
                prs.add(pr_val)
            b_val = entry.get("branch")
            if isinstance(b_val, str) and b_val and not branch:
                branch = b_val

    if not found_any:
        return {"status": "unrecorded", "pr": None, "branch": ""}
    if found_done:
        return {"status": "done", "pr": min(prs) if prs else None, "branch": branch}
    if len(prs) > 1:
        return {"status": "conflict", "pr": None, "branch": branch}
    if len(prs) == 1:
        return {"status": "pr", "pr": next(iter(prs)), "branch": branch}
    return {"status": "unrecorded", "pr": None, "branch": branch}


# --------------------------------------------------------------------------------------------
# optional GitHub PR lookup (--prs; offline by default per docs/parallel-dev.md VIII.4)
# --------------------------------------------------------------------------------------------


def _default_branch(repo: Path) -> str:
    res = _run_git(repo, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
    if res.returncode == 0:
        val = res.stdout.decode("utf-8", "replace").strip()
        if val.startswith("origin/"):
            return val[len("origin/") :]
        if val:
            return val
    return ""


def _repo_owner_name(ctx: dict[str, Any]) -> tuple[str, str]:
    for u in sorted(ctx["ws_urls"]):
        if u.startswith("/"):
            continue
        parts = [p for p in u.split("/") if p]
        if len(parts) >= 2:
            return parts[-2], parts[-1]
    return "", ctx["repo_name"]


def _run_gh(repo: Path, gh_bin: str, args: Sequence[str]) -> Optional[str]:
    try:
        res = subprocess.run(
            [gh_bin, *args],
            cwd=str(repo),
            check=False,
            capture_output=True,
            timeout=GH_TIMEOUT,
            env=_clean_git_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    return res.stdout.decode("utf-8", "replace")


def _fetch_open_prs(repo: Path, gh_bin: str) -> Optional[list[dict[str, Any]]]:
    raw = _run_gh(repo, gh_bin, ["pr", "list", "--state", "open", "--limit", "100", "--json", "number,title,headRefName,body"])
    if raw is None:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else None


def _match_open_pr(item_id: str, open_prs: Sequence[dict[str, Any]]) -> Optional[int]:
    esc = re.escape(item_id)
    pat = re.compile(rf"(?:carried:{esc}(?![0-9a-z])|docs/queue\.d/carried/{esc}-)", re.IGNORECASE)
    matches: list[int] = []
    for pr in open_prs:
        num = pr.get("number")
        if not isinstance(num, int) or isinstance(num, bool) or num <= 0:
            continue
        blob = f"{pr.get('title') or ''}\n{pr.get('body') or ''}"
        if pat.search(blob):
            matches.append(num)
    return min(matches) if matches else None


def _check_slice_pr_merged(
    repo: Path,
    gh_bin: str,
    pr_num: int,
    default_branch: str,
    repo_owner: str,
    repo_name: str,
    cache: dict[int, tuple[bool, str]],
) -> tuple[bool, str]:
    """Verify `gh pr view N` satisfies IV.5.c: MERGED, base == default branch, headRepository == this repo."""
    if pr_num in cache:
        return cache[pr_num]
    if not default_branch:
        result = (False, "default_branch_unknown")
        cache[pr_num] = result
        return result
    raw = _run_gh(
        repo,
        gh_bin,
        ["pr", "view", str(pr_num), "--json", "state,baseRefName,headRepository,headRepositoryOwner"],
    )
    if raw is None:
        result = (False, "pr_check_failed")
        cache[pr_num] = result
        return result
    try:
        data = json.loads(raw)
    except ValueError:
        result = (False, "pr_check_failed")
        cache[pr_num] = result
        return result
    if not isinstance(data, dict):
        result = (False, "pr_check_failed")
        cache[pr_num] = result
        return result
    if data.get("state") != "MERGED":
        result = (False, "pr_not_merged")
        cache[pr_num] = result
        return result
    if data.get("baseRefName") != default_branch:
        result = (False, "pr_non_default_base")
        cache[pr_num] = result
        return result
    head_repo = data.get("headRepository") if isinstance(data.get("headRepository"), dict) else {}
    head_owner = data.get("headRepositoryOwner") if isinstance(data.get("headRepositoryOwner"), dict) else {}
    nested_owner = head_repo.get("owner") if isinstance(head_repo.get("owner"), dict) else {}
    h_name = str(head_repo.get("name") or "")
    h_owner = str(head_owner.get("login") or nested_owner.get("login") or "")
    if not h_name or (repo_name and h_name.casefold() != repo_name.casefold()):
        result = (False, "pr_fork_head")
        cache[pr_num] = result
        return result
    if repo_owner and (not h_owner or h_owner.casefold() != repo_owner.casefold()):
        result = (False, "pr_fork_head")
        cache[pr_num] = result
        return result
    result = (True, "merged")
    cache[pr_num] = result
    return result


# --------------------------------------------------------------------------------------------
# main evaluation
# --------------------------------------------------------------------------------------------


def evaluate_ready(
    repo: Path,
    *,
    state_dir: Optional[Path] = None,
    reports_dir: Optional[Path] = None,
    repo_origin: str = "",
    state_filter: Optional[str] = None,
    check_prs: bool = False,
    gh_bin: str = "gh",
) -> dict[str, Any]:
    """Compute the read-only ready queue report for `repo`."""
    if state_filter is not None and state_filter not in STATES:
        raise ReadyError([f"invalid state filter {state_filter!r}; expected one of {', '.join(STATES)}"])

    repo = repo.resolve()
    if not repo.is_dir():
        raise ReadyError([f"--repo {repo} is not a directory"])

    items = load_carried_items(repo)
    active_claims = _load_active_claims(state_dir)
    ctx = _resolve_repo_context(repo, repo_origin=repo_origin)
    norm_patterns = _validate_item_patterns(items, ctx)
    same_repo_claims = _filter_same_repo_claims(active_claims, ctx)

    open_by_section: dict[str, set[str]] = {"carried": {it.id for it in items}}
    history_cache: dict[str, tuple[Optional[set[str]], bool]] = {}
    warnings: list[dict[str, Any]] = []

    eff_reports_dir = reports_dir if reports_dir is not None else _default_reports_dir()
    open_prs: list[dict[str, Any]] = []
    def_branch = ""
    repo_owner, repo_name = _repo_owner_name(ctx)
    slice_pr_cache: dict[int, tuple[bool, str]] = {}

    if check_prs:
        def_branch = _default_branch(repo)
        fetched = _fetch_open_prs(repo, gh_bin)
        if fetched is None:
            warnings.append(
                {
                    "code": "pr_lookup_failed",
                    "item": None,
                    "ref": None,
                    "message": "could not list open PRs via gh; `pr` fields left null",
                }
            )
        else:
            open_prs = fetched

    all_records: list[dict[str, Any]] = []
    ready_for_pairwise: list[tuple[str, list[str], list[str]]] = []

    for it in items:
        norm_files, norm_shared = norm_patterns[it.id]
        dep_blockers: list[dict[str, Any]] = []
        item_warnings: list[dict[str, Any]] = []

        for dep in it.deps:
            if dep.startswith("slice:"):
                manifest_id, slice_name = dep[len("slice:") :].split("/", 1)
                lookup = _lookup_slice_manifest(eff_reports_dir, manifest_id, slice_name, repo_name)
                if lookup["status"] == "done":
                    continue
                if lookup["status"] == "conflict":
                    blocker: dict[str, Any] = {"kind": "dep", "ref": dep, "reason": "manifest_conflict"}
                    dep_blockers.append(blocker)
                    w = {
                        "code": "manifest_conflict",
                        "item": it.id,
                        "ref": dep,
                        "message": f"item carried:{it.id}: conflicting PR numbers across manifest copies for {dep}",
                    }
                    item_warnings.append(w)
                    warnings.append(w)
                    continue
                if lookup["status"] == "unrecorded":
                    blocker = {"kind": "dep", "ref": dep, "reason": "unrecorded"}
                    if lookup["branch"]:
                        blocker["branch"] = lookup["branch"]
                    dep_blockers.append(blocker)
                    continue
                pr_num = lookup["pr"]
                assert isinstance(pr_num, int)
                if not check_prs:
                    blocker = {"kind": "dep", "ref": dep, "pr": pr_num, "reason": "pr_unchecked"}
                    if lookup["branch"]:
                        blocker["branch"] = lookup["branch"]
                    dep_blockers.append(blocker)
                    continue
                ok, reason = _check_slice_pr_merged(
                    repo, gh_bin, pr_num, def_branch, repo_owner, repo_name, slice_pr_cache
                )
                if not ok:
                    blocker = {"kind": "dep", "ref": dep, "pr": pr_num, "reason": reason}
                    if lookup["branch"]:
                        blocker["branch"] = lookup["branch"]
                    dep_blockers.append(blocker)
                continue

            dep_sec, dep_id = dep.split(":", 1)
            if dep_sec not in open_by_section:
                open_by_section[dep_sec] = _section_present_ids(repo, dep_sec)
            if dep_id in open_by_section[dep_sec]:
                dep_blockers.append({"kind": "dep", "ref": dep})
                continue

            # Absent from current tree: satisfied, but probe git log to warn on probable typos.
            if dep_sec not in history_cache:
                history_cache[dep_sec] = _git_history_ids(repo, dep_sec)
            hist_ids, is_shallow = history_cache[dep_sec]
            if hist_ids is None:
                w = {
                    "code": "git_history_unavailable",
                    "item": it.id,
                    "ref": dep,
                    "message": (
                        f"item carried:{it.id}: dependency {dep!r} is absent from docs/queue.d/{dep_sec}/ "
                        "and git log could not be inspected"
                    ),
                }
                item_warnings.append(w)
                warnings.append(w)
            elif dep_id not in hist_ids:
                shallow_note = " (shallow clone; history may be truncated)" if is_shallow else ""
                w = {
                    "code": "dep_typo",
                    "item": it.id,
                    "ref": dep,
                    "message": (
                        f"item carried:{it.id}: dependency {dep!r} is absent from docs/queue.d/{dep_sec}/ "
                        f"and git history (possible typo){shallow_note}"
                    ),
                }
                item_warnings.append(w)
                warnings.append(w)

        file_blockers = _item_claim_overlaps(norm_files, norm_shared, same_repo_claims, ctx)
        blocked_by = dep_blockers + file_blockers

        if not norm_files:
            if it.kind == "docs" and not it.deps:
                state = "claimed" if file_blockers else "ready"
            else:
                state = "unscoped"
        else:
            if dep_blockers:
                state = "blocked"
            elif file_blockers:
                state = "claimed"
            else:
                state = "ready"

        if state == "ready":
            ready_for_pairwise.append((it.id, norm_files, norm_shared))

        pr_match = _match_open_pr(it.id, open_prs) if open_prs else None

        rec: dict[str, Any] = {
            "id": it.id,
            "section": it.section,
            "title": it.title,
            "state": state,
            "blocked_by": blocked_by,
            "files": norm_files,
            "shared": norm_shared,
            "deps": list(it.deps),
            "kind": it.kind,
            "path": it.path,
            "pr": pr_match,
            "warnings": item_warnings,
        }
        all_records.append(rec)

    ready_overlaps = _find_ready_overlaps(ready_for_pairwise, ctx)

    if state_filter is not None:
        visible = [r for r in all_records if r["state"] == state_filter]
        visible_ids = {r["id"] for r in visible}
        filtered_warnings = [w for w in warnings if w["item"] is None or w["item"] in visible_ids]
        filtered_overlaps = [ov for ov in ready_overlaps if all(i in visible_ids for i in ov["items"])]
    else:
        visible = all_records
        filtered_warnings = warnings
        filtered_overlaps = ready_overlaps

    counts = {s: 0 for s in STATES}
    for r in visible:
        counts[r["state"]] += 1
    counts["total"] = len(visible)

    return {
        "counts": counts,
        "items": visible,
        "ready_overlaps": filtered_overlaps,
        "warnings": filtered_warnings,
    }


# --------------------------------------------------------------------------------------------
# human-readable table formatting
# --------------------------------------------------------------------------------------------


def _format_blocker(b: dict[str, Any]) -> str:
    if b.get("kind") == "dep":
        ref = _escape_cell(str(b.get("ref") or ""))
        reason = _escape_cell(str(b.get("reason") or ""))
        pr = b.get("pr")
        extra_parts: list[str] = []
        if pr is not None:
            extra_parts.append(f"PR #{pr}")
        if reason:
            extra_parts.append(reason)
        return f"dep:{ref} ({', '.join(extra_parts)})" if extra_parts else f"dep:{ref}"
    claim = _escape_cell(str(b.get("claim") or ""))
    owner = _escape_cell(str(b.get("owner") or ""))
    pair = b.get("pair") or []
    pair_txt = ""
    if isinstance(pair, list) and len(pair) == 2:
        pair_txt = f" [{_escape_cell(str(pair[0]))} <-> {_escape_cell(str(pair[1]))}]"
    return f"claim:{claim} ({owner}){pair_txt}"


def _render_md_table(rows: Sequence[dict[str, Any]]) -> list[str]:
    lines = [
        "| ID | State | Title | Blocked By | PR |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        title = _escape_cell(str(r.get("title") or ""))
        if len(title) > 72:
            title = title[:69] + "..."
        blockers = "; ".join(_format_blocker(b) for b in r.get("blocked_by", [])) or "-"
        pr_str = f"#{r['pr']}" if r.get("pr") is not None else "-"
        lines.append(f"| {r['id']} | {r['state']} | {title} | {blockers} | {pr_str} |")
    return lines


def format_table(report: dict[str, Any]) -> str:
    """Format the report as a deterministic, readable Markdown table with `unscoped` listed apart."""
    counts = report["counts"]
    lines = [
        (
            f"ade-ready: {counts['total']} carried items "
            f"({counts['ready']} ready, {counts['claimed']} claimed, "
            f"{counts['blocked']} blocked, {counts['unscoped']} unscoped)"
        )
    ]

    scoped = [r for r in report["items"] if r["state"] != "unscoped"]
    scoped.sort(key=lambda r: STATE_ORDER.get(r["state"], 99))
    unscoped = [r for r in report["items"] if r["state"] == "unscoped"]

    if scoped:
        lines.append("")
        lines.extend(_render_md_table(scoped))
    elif not unscoped:
        lines.append("")
        lines.append("(no matching carried items)")

    overlaps = report.get("ready_overlaps") or []
    if overlaps:
        lines.append("")
        lines.append(f"Ready-set overlaps ({len(overlaps)}; cannot run concurrently):")
        for ov in overlaps:
            ids = ov["items"]
            pair = ov["pair"]
            lines.append(
                f"  - carried:{ids[0]} <-> carried:{ids[1]}: "
                f"{_escape_cell(str(pair[0]))} vs {_escape_cell(str(pair[1]))}"
            )

    if unscoped:
        lines.append("")
        lines.append(f"Unscoped ({len(unscoped)} without files:):")
        lines.extend(_render_md_table(unscoped))

    warnings = report.get("warnings") or []
    if warnings:
        lines.append("")
        lines.append(f"Warnings ({len(warnings)}):")
        for w in warnings:
            lines.append(f"  - [{_escape_cell(str(w.get('code') or 'warning'))}] {_escape_cell(str(w.get('message') or ''))}")

    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------------


def default_repo() -> str:
    """Return the current git worktree root when inside a git repo, else this script's checkout."""
    try:
        r = subprocess.run(
            ["git", *_GIT_SAFE, "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            env=_clean_git_env(),
        )
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return str(Path(__file__).resolve().parent.parent)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ade-ready",
        description="Read-only ready queue over docs/queue.d/carried/*.md and ade_claims active claims.",
    )
    ap.add_argument(
        "--repo",
        default=None,
        help="Repository root (default: current git worktree, else this script's checkout).",
    )
    ap.add_argument(
        "--state-dir",
        default=None,
        help="Override ADE_STATE_DIR for reading claims (read-only).",
    )
    ap.add_argument(
        "--reports-dir",
        default=None,
        help="Override ADE_REPORTS_DIR for reading */slices.json manifests (read-only).",
    )
    ap.add_argument(
        "--state",
        "--filter",
        dest="state_filter",
        choices=("all", *STATES),
        default="all",
        help="Filter output to a single state (default: all).",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic JSON report on stdout.",
    )
    ap.add_argument(
        "--prs",
        action="store_true",
        help="Opt-in: query GitHub via gh for open PR links and slice PR merge checks (offline by default).",
    )
    ap.add_argument(
        "--gh-bin",
        default="gh",
        help="Path to the gh executable when --prs is enabled (default: gh).",
    )
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_parser()
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return EXIT_ERROR if exc.code not in (0, None) else EXIT_OK

    for flag, val in (
        ("--repo", args.repo),
        ("--state-dir", args.state_dir),
        ("--reports-dir", args.reports_dir),
    ):
        if val is not None and not val.strip():
            print(f"ade-ready: {flag} must not be empty", file=sys.stderr)
            return EXIT_ERROR
    if not args.gh_bin or not args.gh_bin.strip() or args.gh_bin.startswith("-"):
        print(f"ade-ready: invalid --gh-bin {args.gh_bin!r}", file=sys.stderr)
        return EXIT_ERROR

    repo = Path(args.repo if args.repo is not None else default_repo())
    state_dir = Path(args.state_dir) if args.state_dir is not None else None
    reports_dir = Path(args.reports_dir) if args.reports_dir is not None else None
    state_filter = None if args.state_filter == "all" else args.state_filter

    try:
        report = evaluate_ready(
            repo,
            state_dir=state_dir,
            reports_dir=reports_dir,
            state_filter=state_filter,
            check_prs=args.prs,
            gh_bin=args.gh_bin,
        )
    except ReadyError as exc:
        for problem in exc.problems:
            print(f"ade-ready: {problem}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        sys.stdout.write(format_table(report))
    return EXIT_OK
