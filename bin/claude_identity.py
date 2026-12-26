#!/usr/bin/env python3
"""Which Claude Code session is this process in? ONE shared answer for ade_claims.py and the Wave 6 transitional
dispatch path (in bin/ since 2026-11-06, docs/slim E3; fleet.py and autorename, its other callers, were removed the
same day). Prefer callers via claims / Paseo (acp-dispatch was deleted 2026-11-14).

`CLAUDE_CODE_SESSION_ID` in a tool shell is not reliable (2026-11-02, PR 259; upstream issue 81304): a session started from another session's
environment (a /baton or /self-handoff successor, a Paseo agent launched from a shell inside the predecessor, `--fork-session`) keeps the PREDECESSOR's
id there, and a non-Claude agent started from a Claude shell inherits that shell's CLAUDE_PID. Taking the env var at its word resolves a successor to
its predecessor: its relays go out under the predecessor's label, and every reply goes to the wrong session.

The registry is the authority: a running Claude Code writes `<config>/sessions/<pid>.json` with its current `sessionId`. The anchor is
`CLAUDE_PID`, which Claude Code sets in every child shell next to `CLAUDE_CODE_SESSION_ID` to its OWN pid, so a nested Claude (a `claude -p` or ACP
child) names itself. It counts only when it is an ancestor of this process, has a registry file whose `pid` and `procStart` match the live process,
and holds a uuid `sessionId`. Never "the nearest ancestor with a file": that skips an unregistered nested Claude and names its parent's session
(adversary, PR 259). The env var is only the fallback when no registry entry matches.

Moved here from skills/autorename/autorename.py (PR 259) so there is one copy; autorename imports it.
"""
from __future__ import annotations

import calendar
import json
import os
import re
import stat
import subprocess
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

SID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_MAX_SESSION_BYTES = 1024 * 1024
_MAX_PID = 0x7FFFFFFF


def _parse_pid(raw: Any) -> int | None:
    if not (isinstance(raw, str) and raw.isascii() and raw.isdigit() and len(raw) <= 10):
        return None
    pid = int(raw)
    return pid if 1 < pid <= _MAX_PID else None


def _read_session_json(path: Path) -> Any:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SESSION_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        limit = _MAX_SESSION_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_SESSION_BYTES:
            return None
        return json.loads(b"".join(chunks).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    finally:
        os.close(fd)


def config_dir() -> Path:
    raw = (os.environ.get("CLAUDE_CONFIG_DIR") or "").strip()
    if raw and "\x00" not in raw:
        return Path(raw)
    return Path.home() / ".claude"


def proc_start_matches(pid: int, recorded: Any) -> bool:
    """False only when the registry's `procStart` provably names another process than the live `pid`: a crashed Claude leaves its file behind and
    the pid can be reused. Claude Code writes `procStart` as `ps -o lstart= -p PID` under `LC_ALL=C TZ=UTC`; this runs the same command, so both
    stamps are UTC and no local-time conversion (DST's repeated hour) is involved. A missing or unparsable stamp, or a failing `ps`, proves nothing,
    so the pid alone stands."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid > _MAX_PID:
        return True
    if not isinstance(recorded, str) or len(recorded) > 128 or not recorded.strip():
        return True
    fmt = "%a %b %d %H:%M:%S %Y"
    try:
        res = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            env={**os.environ, "LC_ALL": "C", "TZ": "UTC"},
            check=False,
        )
        if res.returncode != 0:
            return True
        out = res.stdout.strip()
        if not out:
            return True
        live = calendar.timegm(time.strptime(" ".join(out.split()), fmt))
        was = calendar.timegm(time.strptime(" ".join(recorded.split()), fmt))
    except (OSError, ValueError, OverflowError, subprocess.TimeoutExpired):
        return True
    return abs(live - was) <= 5


def ancestor_pids() -> list[int]:
    """Pids above this process, nearest first (one `ps` call). Empty when the process table cannot be read."""
    try:
        res = subprocess.run(
            ["ps", "-axo", "pid=,ppid="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if res.returncode != 0:
        return []
    parent: dict[int, int] = {}
    for line in res.stdout.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        p0, p1 = parts
        if not (len(p0) <= 10 and p0.isascii() and p0.isdigit() and len(p1) <= 10 and p1.isascii() and p1.isdigit()):
            continue
        pid_val, ppid_val = int(p0), int(p1)
        if 1 <= pid_val <= _MAX_PID and 0 <= ppid_val <= _MAX_PID:
            parent[pid_val] = ppid_val
    chain: list[int] = []
    seen: set[int] = set()
    pid = os.getppid()
    for _ in range(64):
        if pid <= 1 or pid in seen or pid not in parent:
            break
        seen.add(pid)
        chain.append(pid)
        pid = parent[pid]
    return chain


def pid_alive(pid: int) -> bool:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid > _MAX_PID:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OverflowError:
        return False
    except OSError:
        return True    # EPERM: it exists
    return True


def registered_session_id(ancestors: Callable[[], Iterable[int]] | None = None, require_ancestor: bool = True) -> str | None:
    """The registry's session id for the Claude Code that owns this process, or None (then the env var is the fallback). ANCESTORS returns the pids
    above this process (default: a `ps` walk); a caller that hides its ancestry (a notice sender) passes one that returns nothing."""
    pid = _parse_pid(os.environ.get("CLAUDE_PID", ""))
    if pid is None:
        return None
    if require_ancestor:
        if pid not in set((ancestors or ancestor_pids)()):
            return None
    elif not pid_alive(pid):    # no ancestry to prove it, so the Claude process itself must still be alive (and, below, the same one)
        return None
    data = _read_session_json(config_dir() / "sessions" / f"{pid}.json")
    if not isinstance(data, dict) or type(data.get("pid")) is not int or data.get("pid") != pid:
        return None
    sid = data.get("sessionId")
    if not (isinstance(sid, str) and SID_RE.fullmatch(sid)):
        return None
    return sid if proc_start_matches(pid, data.get("procStart")) else None


def own_session_id(ancestors: Callable[[], Iterable[int]] | None = None) -> str | None:
    """This process's Claude Code session id, or None. The registry's id first. Else CLAUDE_CODE_SESSION_ID, unless CLAUDE_PID names a process that is
    provably NOT above this one: Claude Code exports both to every child shell, so a non-Claude agent (omp, codex) started from a Claude shell, or a
    /baton successor, carries a pair that names another session. With CLAUDE_PID unset, or an ancestor table that cannot be read, the env var stands
    alone (an older Claude, a failing `ps`)."""
    anc = set((ancestors or ancestor_pids)())
    pid = _parse_pid(os.environ.get("CLAUDE_PID", ""))
    if pid is not None and anc and pid not in anc:
        return None
    return registered_session_id(lambda: anc) or (os.environ.get("CLAUDE_CODE_SESSION_ID") or "").strip() or None


def owner_session_id(ancestors: Callable[[], Iterable[int]] | None = None) -> str:
    """The session id to record or compare as an OWNER (claims, job records, handoff listings): the registry's id of the live Claude CLAUDE_PID names (an
    ancestor, or a detached job's still-living Claude), else CLAUDE_CODE_SESSION_ID as is, else "". Unlike own_session_id it never vetoes the env var: an orphaned background job (`nohup`, `setsid`, a tmux server
    started from a Claude shell) is reparented to launchd, so its CLAUDE_PID is no ancestor, yet its env pair is correct and its work belongs to that
    session. Only a /baton successor's inherited stale id is corrected (adversary, PR 248 r1b A1). One writer and one reader of an owner use this, so
    they agree (A2).

    The registry is read WITHOUT the ancestor proof here: Claude Code sets CLAUDE_PID next to CLAUDE_CODE_SESSION_ID, so the Claude process it names (live,
    same procStart, same pid in its file) is the session that exported this environment even after the job was detached. A successor's orphaned `nohup`
    job therefore still resolves to the successor's own id, not the stale env id its detached environment carries (PR 223's local Codex review, round 2). If that process is
    gone, or its file does not match, the env var stands. (This is also why an owner read keeps treating an agent started from a Claude shell as that
    Claude: owners are not identity labels, and dispatched agents carry ADE_CLAIM_ID first.)

    Known limit (PR 223's local Codex review, round 3, A4/A5): once that Claude has exited, a successor's detached job can only read the stale id its environment carries, and a
    registry whose sessionId changes in place (a /clear) moves a living orphan to the new id; a failing `ps` lets a reused pid pass the procStart check. A
    job that must outlive its Claude under the successor's id gets it from `claude_identity.py` at launch."""
    return (registered_session_id(ancestors, require_ancestor=False) or (os.environ.get("CLAUDE_CODE_SESSION_ID") or "").strip())


if __name__ == "__main__":
    # `python3 claude_identity.py`: the owner id for a shell script (skills/baton, skills/self-handoff), "" and exit 1 when there is none.
    _sid = owner_session_id()
    print(_sid)
    raise SystemExit(0 if _sid else 1)
