#!/usr/bin/env python3
"""precompact_handoff.py — PreCompact safety net + workspace resolver.

Hook mode (default): read Claude Code hook JSON on stdin, write a Tier 1
sidecar checkpoint (precompact-<utc-ts>.md). MUST always exit 0 — never
fail or delay a compaction, no matter what.

Resolve mode: `--resolve <dir>` prints "<repo>/<task>".

Spec: site-private docs/session-handoff-compaction-spec.md §6.
Python 3 stdlib only. No third-party imports.
"""
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

STATE_ROOT = Path.home() / ".local" / "state" / "handoffs"
NUDGE_STATE_PATH = Path.home() / ".claude" / "state" / "context-nudges.json"
NUDGE_STATE_MAX_BYTES = 1024 * 1024


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _read_pending_hard_handoff(session_id):
    """Best-effort check whether *session_id* already hit hard tier or carries handoff_due.

    Reads NUDGE_STATE_PATH without following symlinks (where O_NOFOLLOW exists) and caps
    read size to NUDGE_STATE_MAX_BYTES. Always fails silent so PreCompact never blocks.
    """
    if not isinstance(session_id, str) or not session_id or session_id == "unknown":
        return False, None
    fd = None
    try:
        fd = os.open(NUDGE_STATE_PATH, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > NUDGE_STATE_MAX_BYTES:
            return False, None
        with os.fdopen(fd, "rb") as stream:
            fd = None
            raw = stream.read(NUDGE_STATE_MAX_BYTES + 1)
        if len(raw) > NUDGE_STATE_MAX_BYTES:
            return False, None
        state = json.loads(raw.decode("utf-8"))
        if not isinstance(state, dict):
            return False, None
        entry = state.get(session_id)
        if not isinstance(entry, dict):
            return False, None
        level = entry.get("level")
        has_hard_level = _is_int(level) and level >= 2
        handoff_due = entry.get("handoff_due")
        has_handoff_due = isinstance(handoff_due, dict)
        if not (has_hard_level or has_handoff_due):
            return False, None
        candidates = [
            v for v in (
                entry.get("peak"),
                entry.get("last"),
                handoff_due.get("peak") if has_handoff_due else None,
            )
            if _is_int(v) and v >= 0
        ]
        return True, (max(candidates) if candidates else 0)
    except Exception:  # noqa: BLE001 - hook fails open: unreadable nudge state means no nudge
        return False, None
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:  # noqa: BLE001 - best-effort close inside a hook
                pass


def _safe_slug(value):
    """Return a bounded filesystem-safe path component for *value*."""
    try:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(value))
        slug = re.sub(r"-+", "-", slug).strip("-") or "root"
        if len(slug) > 120:
            digest = hashlib.sha1(slug.encode("utf-8")).hexdigest()[:8]
            slug = f"{slug[:80]}-{digest}"
        return slug
    except Exception:  # noqa: BLE001 - a value that cannot be slugged falls back to 'root'
        return "root"


def _git_root(directory):
    """Best-effort upward search for normal, worktree, or bare git roots."""
    current = directory
    for _ in range(64):
        try:
            dot_git = current / ".git"
            if dot_git.is_dir() or dot_git.is_file():
                return current
            if (current / "HEAD").is_file() and (current / "objects").is_dir():
                return current
            parent = current.parent
            if parent == current:
                break
            current = parent
        except Exception:  # noqa: BLE001 - the repo-root walk stops at any filesystem error
            break
    return None


def _load_ops_paths():
    """Best-effort import of bin/ade_ops_paths.py (PreCompact must never fail on import)."""
    try:
        for cand in (Path(__file__).resolve().parents[2] / "bin", Path.home() / "src" / "djbclark-ade" / "bin"):
            if (cand / "ade_ops_paths.py").is_file():
                if str(cand) not in sys.path:
                    sys.path.insert(0, str(cand))
                import ade_ops_paths  # noqa: PLC0415
                return ade_ops_paths
    except Exception:  # noqa: BLE001 - optional helper import: any failure means the default paths
        return None
    return None


def resolve_workspace(directory):
    """Return a safe ``(repo, task)`` tuple for every directory."""
    try:
        d = Path(directory).expanduser().resolve()
        home = Path.home()
        try:
            parts = d.relative_to(home / "src" / "ops-worktrees").parts
            if len(parts) >= 2 and parts[0] != ".store":
                return parts[1], parts[0]  # repo, task
        except ValueError:
            pass
        ops_paths = _load_ops_paths()
        if ops_paths is not None:
            checkout = ops_paths.resolve_ops_checkout_name(d, home=home)
            if checkout:
                return checkout, "ops"
        else:
            try:
                parts = d.relative_to(home / "ops").parts
                if parts:
                    return parts[0], "ops"
            except ValueError:
                pass

        root = _git_root(d)
        if root is not None:
            task_path = "root" if d == root else str(d.relative_to(root))
            return _safe_slug(root.name), _safe_slug(task_path)
        return "no-git", _safe_slug(str(d))
    except Exception:  # noqa: BLE001 - an unresolvable directory falls back to no-git/root
        return "no-git", "root"


def run_git(args, cwd):
    try:
        out = subprocess.run(["git", *args], cwd=cwd,
                             capture_output=True, text=True, timeout=10, check=False)
        return out.stdout.strip() if out.returncode == 0 else ""
    except Exception:  # noqa: BLE001 - a git probe that fails for any reason reads as empty output
        return ""


_YAML_SPECIAL_START = "-?:,[]{}#&*!|>'\"%@`"


def _yaml_scalar(value, default=""):
    """Return a single-line YAML frontmatter scalar with control and surrogate chars stripped."""
    if not isinstance(value, str):
        return default
    cleaned = value.translate({0x0D: " ", 0x0A: " ", 0x85: " ", 0x2028: " ", 0x2029: " "})
    cleaned = "".join(
        ch for ch in cleaned
        if 0x20 <= ord(ch) != 0x7F
        and not (0x80 <= ord(ch) <= 0x9F)
        and not (0xD800 <= ord(ch) <= 0xDFFF)
    )
    if not cleaned.strip():
        return default
    if (
        ": " in cleaned
        or cleaned.endswith(":")
        or " #" in cleaned
        or cleaned[0] in _YAML_SPECIAL_START
        or cleaned != cleaned.strip()
    ):
        return json.dumps(cleaned, ensure_ascii=False)
    return cleaned


def hook_main():
    try:
        raw = sys.stdin.read()
    except Exception:  # noqa: BLE001 - unreadable stdin reads as empty
        raw = ""
    try:
        data = json.loads(raw) if raw.strip() else {}
    except Exception:  # noqa: BLE001 - unparsable hook input reads as empty
        data = {}
    if not isinstance(data, dict):
        data = {}

    try:
        cwd = os.getcwd()
    except OSError:
        cwd = None

    if cwd is None:
        repo, task = ("no-git", "root")
        branch = "(not a git tree)"
        head_sha = ""
        dirty = ""
    else:
        repo, task = resolve_workspace(cwd)
        branch = run_git(["branch", "--show-current"], cwd) or "(not a git tree)"
        head_sha = run_git(["rev-parse", "HEAD"], cwd)
        dirty_lines = run_git(["status", "--porcelain"], cwd).splitlines()[:40]
        dirty = "\n".join(dirty_lines)

    state_dir = STATE_ROOT / repo / task
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
    except Exception:  # noqa: BLE001 - state dir unavailable: skip the sidecar; a hook must never block compaction
        return

    session_id = data.get("session_id", "unknown")
    pending_hard, pending_peak = _read_pending_hard_handoff(session_id)

    now = datetime.now().astimezone()
    ts_file = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    frontmatter = [
        "---",
        "schema_version: 1",
        "compacted: true",
        f"trigger: {_yaml_scalar(data.get('trigger'), 'unknown')}",
        f"updated_at: {now.strftime('%Y-%m-%dT%H:%M:%S%z')}",
        f"session_id: {_yaml_scalar(session_id, 'unknown')}",
        f"transcript_path: {_yaml_scalar(data.get('transcript_path'), '')}",
        f"repo: {_yaml_scalar(repo, 'no-git')}",
        f"workspace: {_yaml_scalar(task, 'root')}",
        f"branch: {_yaml_scalar(branch, '(not a git tree)')}",
        f"head_sha: {_yaml_scalar(head_sha, '')}",
    ]
    if pending_hard:
        frontmatter.append("pending_hard_handoff: true")
        frontmatter.append(f"pending_hard_peak: {pending_peak}")
    frontmatter.append("---")

    body_lines = [
        *frontmatter,
        "",
        "## Dirty files at compaction",
        "",
        f"```\n{dirty}\n```" if dirty else "clean",
        "",
        "Unplanned checkpoint written by precompact_handoff.py. Fold into",
        "SESSION_LOG.md Recent History on next owned write, then delete me.",
    ]
    if pending_hard:
        body_lines.append("")
        body_lines.append(
            f"Hard handoff was already pending before compaction (peak {pending_peak:,} tokens); "
            "run `/self-handoff` now instead of continuing in compacted context."
        )
    body_lines.append("")
    body = "\n".join(body_lines)
    sidecar = state_dir / f"precompact-{ts_file}.md"
    fd = None
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=state_dir,
                                   prefix=".precompact.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
            fd = None
            f.write(body)
        os.replace(tmp, sidecar)
    except Exception:  # noqa: BLE001 - sidecar write failed: drop the temp file; a hook must never block compaction
        if tmp:
            try:
                os.unlink(tmp)
            except Exception:  # noqa: BLE001 - best-effort temp-file cleanup
                pass
        return
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:  # noqa: BLE001 - best-effort close inside a hook
                pass

    # Best-effort detached enrichment (Agent SDK + Haiku mines the
    # transcript). Single-shot detach; never blocks or fails compaction.
    if os.environ.get("HANDOFF_ENRICH", "1") == "0":
        return
    tools = Path.home() / ".claude" / "hooks" / "handoff-tools"
    venv_py = tools / ".venv" / "bin" / "python"
    enricher = tools / "enrich_checkpoint.py"
    transcript = data.get("transcript_path", "")
    if (
        venv_py.exists()
        and enricher.exists()
        and isinstance(transcript, str)
        and bool(transcript.strip())
        and "\x00" not in transcript
    ):
        log_fd = None
        try:
            log_fd = os.open(
                state_dir / "enrich.log",
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            with os.fdopen(log_fd, "a") as log:
                log_fd = None
                subprocess.Popen(
                    [str(venv_py), str(enricher), str(sidecar), transcript],
                    stdout=log, stderr=log, start_new_session=True)
        except Exception:  # noqa: BLE001 - the enricher launch is best effort; a hook must never block compaction
            pass
        finally:
            if log_fd is not None:
                try:
                    os.close(log_fd)
                except Exception:  # noqa: BLE001 - best-effort close inside a hook
                    pass


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--resolve":
        repo, task = resolve_workspace(sys.argv[2])
        print(f"{repo}/{task}")
        return
    hook_main()


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - top-level guard: a precompact hook failure must never block compaction
        pass
    sys.exit(0)
