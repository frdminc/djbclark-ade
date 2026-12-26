#!/usr/bin/env python3
"""PreToolUse (Grep|Glob|Bash): once per session, in a graft-indexed repo, remind the
model to try graft first. Non-blocking (additionalContext only); silent no-op
when the repo has no graft/INDEX.md or the nudge already fired this session."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import sys
import tempfile
from typing import Any, Dict, List, Optional, Union

sys.dont_write_bytecode = True

_SAFE_SESSION_RE = re.compile(r"[A-Za-z0-9._-]{1,128}", re.ASCII)
_HEREDOC_RE = re.compile(r"(?<!<)<<(?!<)-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
_SEARCH_RE = re.compile(r"(?:^|[|;&(]\s*|\s)(?:grep|egrep|rg|ag|ack|find|fd)\s")

_NUDGE_TEXT = (
    "This repo is indexed by graft. Before grepping/globbing for code, try "
    "`graft ask` (how/where), `graft grep` (every occurrence), "
    "`graft callers` (callers/blast radius) or `graft skeleton` (a file's API). "
    "Fall back to Grep/Glob for non-code text or when graft misses."
)


def _safe_session_token(raw: Any) -> str:
    """Return a single safe filename token for session_id."""
    if raw is None or raw == "":
        return "default"
    if isinstance(raw, str):
        raw_str = raw
    else:
        if not raw:
            return "default"
        try:
            raw_str = str(raw)
        except Exception:  # noqa: BLE001 - hook fails open: untrusted session_id falls back to default
            return "default"
    if not raw_str or not raw_str.strip():
        return "default"
    if raw_str not in (".", "..") and _SAFE_SESSION_RE.fullmatch(raw_str):
        return raw_str
    digest = hashlib.sha256(raw_str.encode("utf-8", "surrogatepass")).hexdigest()[:32]
    return f"h-{digest}"


def _marker_path(session_id: Any, marker_dir: Optional[Union[str, os.PathLike[str]]] = None) -> str:
    """Join a sanitized session marker filename inside marker_dir without escaping it."""
    base_dir = tempfile.gettempdir() if marker_dir is None else os.fspath(marker_dir)
    base_real = os.path.realpath(base_dir)
    token = _safe_session_token(session_id)
    name = f"graft-nudge-{token}"
    candidate = os.path.normpath(os.path.join(base_real, name))
    if (
        os.path.dirname(candidate) != base_real
        or os.path.basename(candidate) != name
        or os.path.commonpath([base_real, candidate]) != base_real
    ):
        raise ValueError(f"marker path escapes marker_dir: {candidate!r}")
    return candidate


def _claim_marker(marker_path: str) -> bool:
    """Atomically create the once-per-session marker without following symlinks.

    Returns True when this call should emit the nudge, and False when the marker
    (or a pre-existing symlink/entry at that path) already exists.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(marker_path, flags, 0o600)
    except FileExistsError:
        return False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return False
        return True
    try:
        return True
    finally:
        os.close(fd)


def _strip_literals(cmd: str) -> str:
    """Drop heredoc bodies and quoted strings so search words inside text
    (commit messages, file contents, echo args) don't count as a search."""
    out: List[str] = []
    lines = cmd.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        m = _HEREDOC_RE.search(line)
        if m and not line.lstrip().startswith("#"):
            delim = m.group(2)
            j = i + 1
            while j < len(lines) and lines[j].strip() != delim:
                j += 1
            if j < len(lines):
                i = j
        i += 1
    s = "\n".join(out)
    # Single-pass O(N) quote scanner avoids quadratic regex backtracking on unclosed \" runs.
    stripped: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\":
            stripped.append(s[i : i + 2])
            i += 2
        elif ch == "'":
            end = s.find("'", i + 1)
            if end == -1:
                stripped.append(s[i:])
                break
            stripped.append("''")
            i = end + 1
        elif ch == '"':
            j = i + 1
            while j < n:
                cur = s[j]
                if cur == "\\":
                    j += 2
                elif cur == '"':
                    break
                else:
                    j += 1
            if j >= n:
                stripped.append(s[i:])
                break
            stripped.append('""')
            i = j + 1
        else:
            stripped.append(ch)
            i += 1
    return "".join(stripped)


def run_hook(
    data: Any,
    *,
    marker_dir: Optional[Union[str, os.PathLike[str]]] = None,
    fallback_cwd: Optional[Union[str, os.PathLike[str]]] = None,
) -> Optional[Dict[str, Any]]:
    """Evaluate a PreToolUse event payload and return hookSpecificOutput JSON or None."""
    if not isinstance(data, dict):
        return None

    cwd = data.get("cwd")
    if isinstance(cwd, str) and cwd:
        root = cwd
    else:
        env_dir = os.environ.get("CLAUDE_PROJECT_DIR")
        if env_dir:
            root = env_dir
        elif fallback_cwd:
            root = os.fspath(fallback_cwd)
        else:
            try:
                root = os.getcwd()
            except OSError:
                return None

    try:
        if not os.path.isfile(os.path.join(root, "graft", "INDEX.md")):
            return None
    except (OSError, ValueError):
        return None

    # Bash only counts when it is a code search (grep/rg/ag/find/fd), not any command.
    if data.get("tool_name") == "Bash":
        tool_input = data.get("tool_input")
        if not isinstance(tool_input, dict):
            return None
        raw_cmd = tool_input.get("command")
        if not isinstance(raw_cmd, str):
            return None
        cmd = _strip_literals(raw_cmd)
        if not _SEARCH_RE.search(cmd):
            return None

    try:
        marker = _marker_path(data.get("session_id"), marker_dir=marker_dir)
    except (OSError, ValueError):
        should_nudge = True
    else:
        should_nudge = _claim_marker(marker)
    if not should_nudge:
        return None

    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": _NUDGE_TEXT,
        }
    }


def main() -> int:
    try:
        data = json.load(sys.stdin)
    except Exception:  # noqa: BLE001 - hook fails open: unreadable or malformed stdin means no nudge
        return 0
    payload = run_hook(data)
    if payload is not None:
        print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
