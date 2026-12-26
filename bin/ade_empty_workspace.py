"""Shared fail-closed empty-workspace check, archive, and audit helper (Part C, 2026-12-21).

Used by both:
- `bin/ade-tidy` (opportunistic `sweep-empty` + immediate post-archive trigger in `apply()`)
- `bin/ade_request_archive.py` (immediate post-archive trigger in `sweep(apply=True)`)

Safety invariants (AGENTS.md order 15, skills/tidy §G):
- Re-check live inside `claim_lock()` immediately before archiving: 0 unarchived agents,
  0 open terminals, 0 pending permission/question cards.
- `local_checkout` / `directory` workspaces keep their files on disk -> eligible.
- Managed `worktree` workspaces remove their directory on archive -> eligible ONLY when:
  - linked git worktree (never primary checkout), no git operation in progress;
  - no staged, unstaged, or untracked changes, and no non-regenerable ignored files;
  - branch HEAD is merged into a default branch or pushed to a remote-tracking ref;
  - no active or enrolled claim covers its cwd.
- Never archive a LEAD workspace, pinned workspace, standing watcher workspace, home
  workspace, or workspace in the middle of a self-handoff.
- Append one atomic JSONL audit line (`0o600`, `O_APPEND`) per archive attempt.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, Callable, Mapping
import unicodedata

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
WKS_RE = re.compile(r"wks_[A-Za-z0-9]+")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

EMPTY_ARCHIVE_LOG_DEFAULT = Path.home() / ".local/state/djbclark-ade/empty-workspace-archives.jsonl"
SELF_HANDOFF_TERMINAL = frozenset({"archived", "abandoned", "failed", "superseded", "successor-archived"})
MAX_RECORD_BYTES = 2 * 1024 * 1024

REGENERABLE_IGNORED_PARTS = frozenset({
    "graft", ".graft", ".trail", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".cache", "node_modules", ".venv", "venv", "target", "dist", "build", ".next", ".turbo",
    ".parcel-cache", ".coverage", "coverage", ".tox", ".nox", ".eggs", ".gradle", ".idea", ".vscode",
})
REGENERABLE_IGNORED_FILES = frozenset({".DS_Store", "Thumbs.db"})
REGENERABLE_IGNORED_SUFFIXES = (".pyc", ".pyo", ".egg-info")
GIT_IN_PROGRESS_FILES = ("MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "BISECT_LOG", "rebase-merge", "rebase-apply")
BOX_LABELS = {"LEAD": "LEAD", "MAIN": "LEAD", "WORKER": "WORKER", "WORKERS": "WORKER", "OTHER": "OTHER"}


def clean(text: Any, limit: int = 120) -> str:
    """Sanitize untrusted text to one bounded printable line."""
    s = "".join(" " if unicodedata.category(c) in ("Cf", "Cc", "Cs", "Co") else c for c in str(text))
    s = CTRL_RE.sub(" ", s)
    s = " ".join(s.split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def real(path: str) -> str:
    try:
        return os.path.realpath(path)
    except OSError:
        return path


def _names_mod():
    bin_dir = str(Path(os.path.realpath(__file__)).parent)
    if bin_dir not in sys.path:
        sys.path.insert(0, bin_dir)
    try:
        import ade_ws_names
    except ImportError:
        return None
    return ade_ws_names


def _is_truthy_label(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return isinstance(val, str) and val.strip().lower() in ("1", "true", "yes")


def _box_from_labels(labels: Any) -> str | None:
    if not isinstance(labels, dict):
        return None
    for key in ("ade.box", "ade.placement"):
        raw = labels.get(key)
        if isinstance(raw, str):
            mapped = BOX_LABELS.get(raw.strip().upper())
            if mapped:
                return mapped
    return None


def empty_archive_log_path(override: str | None = None, env: Mapping[str, str] | None = None) -> Path:
    from_env = (env.get("ADE_EMPTY_ARCHIVE_LOG") or "") if env is not None else ""
    raw = (override or from_env or os.environ.get("ADE_EMPTY_ARCHIVE_LOG") or "").strip()
    return Path(raw) if raw else EMPTY_ARCHIVE_LOG_DEFAULT


def log_empty_workspace_archive(
    entry: dict[str, Any],
    path: Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> None:
    """Append one atomic JSON audit line (`0o600`, `O_APPEND`) per archive attempt."""
    target = path or empty_archive_log_path(env=env)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def read_regular_json_obj(path: Path, max_bytes: int = MAX_RECORD_BYTES) -> dict[str, Any]:
    """Read a bounded regular JSON object without following symlinks."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{path} exceeds {max_bytes} bytes")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise ValueError(f"{path} exceeds {max_bytes} bytes")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def workspace_kind(window: dict[str, Any]) -> str:
    """Normalize Paseo workspace kind/isolation to 'local', 'worktree', or 'unknown'."""
    for key in ("workspaceKind", "kind"):
        val = window.get(key)
        if isinstance(val, str):
            low = val.strip().lower()
            if low in ("local_checkout", "directory", "local"):
                return "local"
            if low == "worktree":
                return "worktree"
    iso = window.get("isolation")
    if isinstance(iso, str):
        low = iso.strip().lower()
        if low in ("local", "local_checkout", "directory"):
            return "local"
        if low == "worktree":
            return "worktree"
    return "unknown"


def workspace_cwd(window: dict[str, Any]) -> str | None:
    for key in ("workspaceDirectory", "cwd"):
        val = window.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def workspace_name(window: dict[str, Any]) -> str:
    for key in ("title", "name"):
        val = window.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def workspace_record_for(window: dict[str, Any], paseo_home: Path) -> dict[str, Any]:
    """Merge fields omitted by older workspace-list CLI builds from Paseo's projects/workspaces.json."""
    path = paseo_home / "projects/workspaces.json"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Paseo workspace registry is not a regular file")
            raw = os.read(fd, 8 * 1024 * 1024)
        finally:
            os.close(fd)
        data = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        return window
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("Paseo workspace registry unreadable") from exc
    if not isinstance(data, list) or any(not isinstance(row, dict) for row in data):
        raise ValueError("Paseo workspace registry malformed")
    wks = window.get("workspaceId") or window.get("id")
    matches = [row for row in data if (row.get("workspaceId") or row.get("id")) == wks]
    if len(matches) != 1 or matches[0].get("cwd") != window.get("cwd"):
        raise ValueError("Paseo workspace record unavailable or changed")
    saved = matches[0]
    combined = {**saved, **window}
    if saved.get("pinnedAt"):
        combined["pinnedAt"] = saved["pinnedAt"]
    if saved.get("titleSource") == "user":
        combined["titleSource"] = "user"
    return combined


def read_agent_state_files(paseo_home: Path) -> list[dict[str, Any]]:
    """Read every agent record under `$PASEO_HOME/agents/*/*.json` (unreadable -> `{"_bad": True}`)."""
    agents_root = paseo_home / "agents"
    if not agents_root.exists():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(agents_root.glob("*/*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            out.append({"_bad": True})
            continue
        out.append(data if isinstance(data, dict) else {"_bad": True})
    return out


def read_registered_windows(worker_run_state: Path) -> dict[str, list[dict[str, Any]]]:
    """Load all `<lead>.windows.json` registries under `worker_run_state`, failing closed on corrupt files."""
    registered: dict[str, list[dict[str, Any]]] = {}
    if not worker_run_state.exists():
        return registered
    if worker_run_state.is_symlink() or not worker_run_state.is_dir():
        raise ValueError(f"worker-run state dir invalid: {worker_run_state}")
    for path in sorted(worker_run_state.glob("*.windows.json")):
        owner = path.name.removesuffix(".windows.json")
        if not UUID_RE.fullmatch(owner):
            continue
        data = read_regular_json_obj(path)
        raw_ids = data.get("windows")
        if not isinstance(raw_ids, list):
            raise ValueError(f"window registry malformed: {path.name}")
        raw_entries = data.get("entries")
        entries = raw_entries if isinstance(raw_entries, dict) else {}
        for wks in raw_ids:
            if isinstance(wks, str) and WKS_RE.fullmatch(wks):
                ent = entries.get(wks)
                registered.setdefault(wks, []).append({**(ent if isinstance(ent, dict) else {}), "owner": owner})
    return registered


def unregister_window_owner(worker_run_state: Path, owner: str, wks: str) -> None:
    """Atomically remove `wks` from `<owner>.windows.json` if present."""
    path = worker_run_state / f"{owner}.windows.json"
    if not path.exists():
        return
    try:
        data = read_regular_json_obj(path)
    except (OSError, ValueError, UnicodeDecodeError):
        return
    raw_ids = data.get("windows")
    if not isinstance(raw_ids, list) or wks not in raw_ids:
        return
    ids = {w for w in raw_ids if isinstance(w, str) and WKS_RE.fullmatch(w) and w != wks}
    raw_entries = data.get("entries")
    entries = {k: v for k, v in (raw_entries.items() if isinstance(raw_entries, dict) else ()) if k in ids}
    names = _names_mod()
    if names is not None and hasattr(names, "write_window_registry"):
        names.write_window_registry(path, ids, entries)
        return
    payload: dict[str, Any] = {"windows": sorted(ids)}
    if entries:
        payload["entries"] = entries
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def self_handoff_active_workspaces(
    records: list[dict[str, Any]],
    self_session_state: Path,
) -> tuple[set[str], str | None]:
    """Return `(protected_workspace_ids, error)` for workspaces mid-self-handoff (fail closed)."""
    protected: set[str] = set()
    agent_ws: dict[str, str] = {}
    for rec in records:
        if rec.get("_bad"):
            continue
        aid = rec.get("id")
        wid = rec.get("workspaceId")
        if isinstance(aid, str) and isinstance(wid, str) and WKS_RE.fullmatch(wid):
            agent_ws[aid] = wid
        labels = rec.get("labels") if isinstance(rec.get("labels"), dict) else {}
        if (isinstance(wid, str) and WKS_RE.fullmatch(wid)
                and str(labels.get("ade.handed_off_to") or "").strip()
                and not _is_truthy_label(labels.get("ade.retired"))
                and not rec.get("archivedAt")):
            protected.add(wid)

    if not self_session_state.exists():
        return protected, None
    if self_session_state.is_symlink() or not self_session_state.is_dir():
        return set(), f"self-handoff state dir invalid: {self_session_state}"
    try:
        files = sorted(self_session_state.glob("handoff-*.json"))
    except OSError as exc:
        return set(), f"self-handoff state unreadable: {clean(exc, 120)}"
    for path in files:
        try:
            data = read_regular_json_obj(path)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return set(), f"self-handoff record unreadable ({path.name}): {clean(exc, 120)}"
        status = data.get("status")
        if isinstance(status, str) and status in SELF_HANDOFF_TERMINAL:
            continue
        found_wks: set[str] = set()
        for key in ("workspace", "successor_workspace"):
            val = data.get(key)
            if isinstance(val, str) and WKS_RE.fullmatch(val):
                found_wks.add(val)
        loc = data.get("successor_location")
        if isinstance(loc, dict):
            val = loc.get("workspace_id")
            if isinstance(val, str) and WKS_RE.fullmatch(val):
                found_wks.add(val)
        for key in ("predecessor", "successor"):
            aid = data.get(key)
            if isinstance(aid, str) and aid in agent_ws:
                found_wks.add(agent_ws[aid])
        if not found_wks:
            return set(), f"in-flight self-handoff ({path.name}) has no resolvable workspace"
        protected.update(found_wks)
    return protected, None


def _git_clean_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def _run_git(cwd: str, *argv: str, timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", cwd, *argv],
            capture_output=True, text=True, timeout=timeout,
            stdin=subprocess.DEVNULL, env=_git_clean_env(), check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


def _is_regenerable_ignored(relpath: str) -> bool:
    norm = relpath.strip().rstrip("/")
    if not norm:
        return False
    parts = [p for p in Path(norm).parts if p not in ("", ".")]
    if not parts:
        return False
    if any(p in REGENERABLE_IGNORED_PARTS for p in parts):
        return True
    name = parts[-1]
    if name in REGENERABLE_IGNORED_FILES:
        return True
    return any(name.endswith(sfx) for sfx in REGENERABLE_IGNORED_SUFFIXES)


def worktree_archive_reason(cwd: str | None) -> str | None:
    """Return a non-empty refusal reason if archiving a managed worktree at `cwd` could lose work, else None."""
    if not isinstance(cwd, str) or not cwd.strip():
        return "worktree path missing"
    if not os.path.isdir(cwd):
        return "worktree directory missing"
    names = _names_mod()
    if names is None:
        return "bin/ade_ws_names.py unavailable for worktree verification"
    if not names.linked_worktree(cwd):
        return "not a linked git worktree"
    if os.path.realpath(cwd) == names.primary_checkout_of(cwd):
        return "primary git checkout (never removed)"
    rc, gd_out, _ = _run_git(cwd, "rev-parse", "--path-format=absolute", "--git-dir")
    if rc != 0 or not gd_out.strip():
        return "git dir unreadable"
    git_dir = Path(gd_out.strip())
    for marker in GIT_IN_PROGRESS_FILES:
        if (git_dir / marker).exists():
            return f"git operation in progress ({marker})"
    rc, status_out, _ = _run_git(cwd, "status", "--porcelain=v1", "--untracked-files=all")
    if rc != 0:
        return "git status failed"
    if status_out.strip():
        return "worktree has staged, unstaged, or untracked changes"
    rc, ign_out, _ = _run_git(cwd, "status", "--porcelain=v1", "--ignored=matching", "--untracked-files=all")
    if rc != 0:
        return "git ignored-files check failed"
    important_ignored: list[str] = []
    for line in ign_out.splitlines():
        if line.startswith("!! "):
            rel = line[3:].strip().strip('"')
            if not _is_regenerable_ignored(rel):
                important_ignored.append(rel)
    if important_ignored:
        sample = ", ".join(important_ignored[:3])
        return f"worktree has ignored files that may matter ({clean(sample, 80)})"
    rc, head_out, _ = _run_git(cwd, "rev-parse", "--verify", "HEAD")
    head_sha = head_out.strip()
    if rc != 0 or not head_sha:
        return "worktree HEAD unreadable"
    # Pushed check: any remote-tracking ref contains HEAD.
    rc, rem_out, _ = _run_git(cwd, "for-each-ref", "--contains", head_sha, "--format=%(refname)", "refs/remotes/")
    if rc == 0 and rem_out.strip():
        return None
    # Merged check: HEAD is an ancestor of a default branch (never matching its own branch).
    _, sym_out, _ = _run_git(cwd, "symbolic-ref", "-q", "HEAD")
    cur_ref = sym_out.strip()
    base_refs: list[str] = []
    rc_oh, oh_out, _ = _run_git(cwd, "symbolic-ref", "-q", "refs/remotes/origin/HEAD")
    if rc_oh == 0 and oh_out.strip():
        base_refs.append(oh_out.strip())
    base_refs.extend(["refs/remotes/origin/main", "refs/remotes/origin/master", "refs/heads/main", "refs/heads/master"])
    seen_refs: set[str] = set()
    for ref in base_refs:
        if not ref or ref == cur_ref or ref in seen_refs:
            continue
        seen_refs.add(ref)
        rc_v, _, _ = _run_git(cwd, "rev-parse", "--verify", "-q", ref)
        if rc_v != 0:
            continue
        rc_m, _, _ = _run_git(cwd, "merge-base", "--is-ancestor", head_sha, ref)
        if rc_m == 0:
            return None
    return "worktree branch is neither merged nor pushed"


def is_any_lead_workspace(
    window: dict[str, Any],
    records: list[dict[str, Any]],
    registered_all: dict[str, list[dict[str, Any]]],
    names=None,
) -> bool:
    wks = window.get("workspaceId") or window.get("id") or ""
    ws_name = workspace_name(window)
    nm = names if names is not None else _names_mod()
    if nm is not None and (nm.has_lead_word(ws_name) or ws_name.startswith("MAIN ")):
        return True
    if any(entry.get("box") == "LEAD" for entry in registered_all.get(wks, [])):
        return True
    lead_targets = {
        str((d.get("labels") or {}).get("ade.lead") or "").strip()
        for d in records
        if not d.get("_bad") and isinstance(d.get("labels"), dict) and d["labels"].get("ade.lead")
    }
    for rec in records:
        if rec.get("_bad") or rec.get("workspaceId") != wks:
            continue
        if rec.get("id") in lead_targets:
            return True
        labels = rec.get("labels") if isinstance(rec.get("labels"), dict) else {}
        is_worker_rec = bool(
            str(labels.get("ade.lead") or "").strip()
            or str(labels.get("slice") or "").strip()
            or str(labels.get("paseo.parent-agent-id") or "").strip()
            or rec.get("parentAgentId")
        )
        if not is_worker_rec and (labels.get("ade.role") or labels.get("ade.chain")):
            return True
        if _box_from_labels(labels) == "LEAD":
            return True
    return False


def is_standing_watcher_record(rec: dict[str, Any], watcher_ids: set[str], names=None) -> bool:
    aid = rec.get("id")
    if isinstance(aid, str) and aid in watcher_ids:
        return True
    labels = rec.get("labels") if isinstance(rec.get("labels"), dict) else {}
    if str(labels.get("ade.role") or "").strip().lower() in ("load-watcher", "watcher", "watch"):
        return True
    nm = names if names is not None else _names_mod()
    watch_name = nm.WATCH_NAME if nm is not None else "WATCH"
    title = str(rec.get("name") or rec.get("title") or "").strip()
    return title == watch_name or title.startswith(watch_name + " ")


def parse_permits_json(raw: str) -> dict[str, str] | None:
    try:
        rows = json.loads(raw or "")
    except ValueError:
        return None
    if not isinstance(rows, list):
        return None
    found: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        agent = row.get("agentId") or row.get("agent_id")
        if isinstance(agent, str) and UUID_RE.fullmatch(agent):
            found[agent] = clean(str(row.get("name") or row.get("tool") or "request"), 40)
    return found


def pending_permission_reason(
    wks: str,
    permits: dict[str, str] | None,
    records: list[dict[str, Any]],
    live_rows: list[dict[str, Any]] | None = None,
) -> str | None:
    if permits is None:
        return "pending permissions unreadable"
    if not permits:
        return None
    ws_by_agent: dict[str, str] = {}
    for rec in records:
        if not rec.get("_bad") and isinstance(rec.get("id"), str):
            wid = rec.get("workspaceId")
            if isinstance(wid, str) and WKS_RE.fullmatch(wid):
                ws_by_agent[rec["id"]] = wid
    for row in live_rows or ():
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            wid = row.get("workspaceId")
            if isinstance(wid, str) and WKS_RE.fullmatch(wid):
                ws_by_agent.setdefault(row["id"], wid)
    for aid, tool in permits.items():
        ws_of = ws_by_agent.get(aid)
        if ws_of == wks:
            return f"pending permission/question card ({clean(tool, 40)})"
        if not isinstance(ws_of, str) or not WKS_RE.fullmatch(ws_of):
            return "pending permission/question card on agent with unknown workspace"
    return None


def try_archive_empty_workspace(
    wks: str,
    *,
    trigger: str,
    paseo_home: Path,
    self_session_state: Path,
    worker_run_state: Path,
    run_paseo: Callable[[list[str]], tuple[int, str, str]],
    watcher_ids: set[str],
    watcher_error: str | None,
    claim_lock: Callable[[], Any],
    claim_reason: Callable[[str | None], str | None],
    unregister_fn: Callable[[str, str], None] | None = None,
    audit_path: Path | None = None,
    host_label: str = "local",
    server_id: str | None = None,
    dry_run: bool = False,
    env: Mapping[str, str] | None = None,
    clock: Callable[[], str] | None = None,
    known_lead_workspaces: set[str] | None = None,
) -> dict[str, Any]:
    """Live re-check one workspace under all Part C guards and archive it if empty & safe."""
    if not isinstance(wks, str) or not WKS_RE.fullmatch(wks):
        return {"workspaceId": str(wks), "status": "skipped", "reason": "malformed workspace id", "trigger": trigger}
    if watcher_error:
        return {
            "workspaceId": wks, "status": "skipped",
            "reason": f"standing watcher registry unreadable: {watcher_error}", "trigger": trigger,
        }

    names = _names_mod()
    now_iso = clock or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def _skip(reason: str, *, name: str = "", kind: str = "", cwd: str | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {"workspaceId": wks, "status": "skipped", "reason": reason, "trigger": trigger}
        if name:
            out["name"] = name
        if kind:
            out["workspaceKind"] = kind
        if cwd:
            out["cwd"] = cwd
        return out

    with claim_lock():
        # 1. Live workspace lookup.
        rc_ws, out_ws, _ = run_paseo(["workspace", "ls", "--json"])
        if rc_ws != 0:
            return _skip("workspace list unreadable")
        try:
            ws_rows = json.loads(out_ws or "")
        except ValueError:
            return _skip("workspace list unreadable")
        if not isinstance(ws_rows, list):
            return _skip("workspace list unreadable")
        cur = next(
            (w for w in ws_rows if isinstance(w, dict) and (w.get("workspaceId") or w.get("id")) == wks),
            None,
        )
        if not cur or cur.get("background") or cur.get("archivingAt") or cur.get("archivedAt"):
            return _skip("workspace gone or inactive")

        ws_name = workspace_name(cur)
        kind = workspace_kind(cur)
        cwd = workspace_cwd(cur)

        # 2. Merge saved workspace registry & check pin state.
        try:
            saved = workspace_record_for(cur, paseo_home)
        except ValueError as exc:
            return _skip(clean(exc, 120), name=ws_name, kind=kind, cwd=cwd)
        ws_name = workspace_name(saved) or ws_name
        kind = workspace_kind(saved)
        cwd = workspace_cwd(saved) or cwd
        if not ({"pinnedAt", "pinned", "isPinned"} & saved.keys()):
            return _skip("pin state unknown", name=ws_name, kind=kind, cwd=cwd)
        if saved.get("pinnedAt") or saved.get("pinned") or saved.get("isPinned"):
            return _skip("pinned workspace", name=ws_name, kind=kind, cwd=cwd)

        # 3. Live agents & disk state records re-check.
        rc_ls, out_ls, _ = run_paseo(["ls", "-g", "--json"])
        if rc_ls != 0:
            return _skip("live agent list unreadable", name=ws_name, kind=kind, cwd=cwd)
        try:
            live_rows = json.loads(out_ls or "")
        except ValueError:
            return _skip("live agent list unreadable", name=ws_name, kind=kind, cwd=cwd)
        if not isinstance(live_rows, list) or any(
            not isinstance(r, dict) or not isinstance(r.get("id"), str) for r in live_rows
        ):
            return _skip("live agent list malformed", name=ws_name, kind=kind, cwd=cwd)

        records = read_agent_state_files(paseo_home)
        if any(rec.get("_bad") for rec in records):
            return _skip("agent records unreadable", name=ws_name, kind=kind, cwd=cwd)

        ws_by_agent: dict[str, str] = {}
        for rec in records:
            aid = rec.get("id")
            wid = rec.get("workspaceId")
            if isinstance(aid, str) and isinstance(wid, str) and WKS_RE.fullmatch(wid):
                ws_by_agent[aid] = wid
        for row in live_rows:
            aid = row["id"]
            wid = row.get("workspaceId")
            if isinstance(wid, str) and WKS_RE.fullmatch(wid):
                ws_by_agent.setdefault(aid, wid)
            if aid not in ws_by_agent:
                return _skip("a live agent has no known workspace", name=ws_name, kind=kind, cwd=cwd)
            if ws_by_agent[aid] == wks:
                return _skip("workspace still has open agent", name=ws_name, kind=kind, cwd=cwd)
        for rec in records:
            if rec.get("workspaceId") == wks and not rec.get("archivedAt") and isinstance(rec.get("id"), str):
                return _skip("workspace still has unarchived agent record", name=ws_name, kind=kind, cwd=cwd)

        # 4. Live open terminals re-check.
        rc_t, out_t, _ = run_paseo(["terminal", "ls", "--workspace", wks, "--json"])
        if rc_t != 0:
            return _skip("terminal list unreadable", name=ws_name, kind=kind, cwd=cwd)
        try:
            terms = json.loads(out_t or "")
        except ValueError:
            return _skip("terminal list unreadable", name=ws_name, kind=kind, cwd=cwd)
        if not isinstance(terms, list):
            return _skip("terminal list unreadable", name=ws_name, kind=kind, cwd=cwd)
        if terms:
            return _skip("has open terminal", name=ws_name, kind=kind, cwd=cwd)

        # 5. Live pending permissions / question cards re-check.
        rc_p, out_p, _ = run_paseo(["permit", "ls", "--json"])
        permits = parse_permits_json(out_p) if rc_p == 0 else None
        perm_why = pending_permission_reason(wks, permits, records, live_rows)
        if perm_why:
            return _skip(perm_why, name=ws_name, kind=kind, cwd=cwd)

        # 6. Protected workspaces: LEAD, standing watcher, home dir, mid-self-handoff.
        try:
            registered = read_registered_windows(worker_run_state)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            return _skip(f"window registry unreadable: {clean(exc, 100)}", name=ws_name, kind=kind, cwd=cwd)
        if (known_lead_workspaces and wks in known_lead_workspaces) or is_any_lead_workspace(saved, records, registered, names):
            return _skip("LEAD workspace", name=ws_name, kind=kind, cwd=cwd)
        watch_name = names.WATCH_NAME if names is not None else "WATCH"
        if ws_name == watch_name or ws_name.startswith(watch_name + " "):
            return _skip("standing watcher workspace", name=ws_name, kind=kind, cwd=cwd)
        if isinstance(cwd, str) and real(cwd) == str(Path.home().resolve()):
            return _skip("home workspace reserved for standing roles", name=ws_name, kind=kind, cwd=cwd)
        for rec in records:
            if rec.get("workspaceId") == wks and is_standing_watcher_record(rec, watcher_ids, names):
                return _skip("standing watcher workspace", name=ws_name, kind=kind, cwd=cwd)
        handoff_wks, handoff_err = self_handoff_active_workspaces(records, self_session_state)
        if handoff_err:
            return _skip(handoff_err, name=ws_name, kind=kind, cwd=cwd)
        if wks in handoff_wks:
            return _skip("workspace in middle of self-handoff", name=ws_name, kind=kind, cwd=cwd)

        # 7. Active or enrolled claim guard.
        claim_err = claim_reason(cwd)
        if claim_err:
            return _skip(claim_err, name=ws_name, kind=kind, cwd=cwd)

        # 8. Workspace kind & managed worktree safety guard.
        if kind == "worktree":
            wt_err = worktree_archive_reason(cwd)
            if wt_err:
                return _skip(wt_err, name=ws_name, kind=kind, cwd=cwd)
        elif kind != "local":
            return _skip("not a local or managed worktree workspace", name=ws_name, kind=kind, cwd=cwd)

        if dry_run:
            return {
                "workspaceId": wks, "name": ws_name, "workspaceKind": kind, "cwd": cwd,
                "status": "would-archive", "trigger": trigger,
            }

        # 9. Archive workspace and append one atomic audit line.
        rc_a, out_a, err_a = run_paseo(["workspace", "archive", wks])
        audit_entry: dict[str, Any] = {
            "ts": now_iso(),
            "host": host_label,
            "serverId": server_id,
            "workspaceId": wks,
            "name": clean(ws_name, 120),
            "workspaceKind": kind,
            "cwd": cwd,
            "trigger": trigger,
            "ok": rc_a == 0,
            "rc": rc_a,
        }
        if rc_a != 0:
            audit_entry["error"] = clean(err_a or out_a, 160)
            log_empty_workspace_archive(audit_entry, audit_path, env=env)
            return {
                "workspaceId": wks, "name": ws_name, "workspaceKind": kind, "cwd": cwd,
                "status": "error", "error": audit_entry["error"], "trigger": trigger,
            }
        log_empty_workspace_archive(audit_entry, audit_path, env=env)
        for entry in registered.get(wks, []):
            owner = entry.get("owner")
            if isinstance(owner, str) and UUID_RE.fullmatch(owner):
                if unregister_fn is not None:
                    unregister_fn(owner, wks)
                else:
                    unregister_window_owner(worker_run_state, owner, wks)
        return {
            "workspaceId": wks, "name": ws_name, "workspaceKind": kind, "cwd": cwd,
            "status": "archived", "trigger": trigger,
        }
