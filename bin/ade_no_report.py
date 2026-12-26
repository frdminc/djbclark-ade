#!/usr/bin/env -S python3 -I
"""ade_no_report: launch receipts and the NO-REPORT watcher (issue #1287; docs/no-report-detector.md).

A worker launched by `bin/ade-worker-run` that ends its first turn without ever touching its reserved report stub (a text-only
"BLOCKED" answer with no tool call, observed 2026-12-04) leaves the lead's `wait-file` on the done marker with nothing to see. This module
closes that gap in two halves:

* `write_receipt` (called by ade-worker-run right after the launch): one JSON file per launch holding the worker id, lead, cwd,
  report and done-marker paths and the identity of the reserved stub.
* `scan` (the `bin/ade-no-report-watch` command, a one-shot pass run on an interval): joins every pending receipt to the worker's
  live state. When the worker is idle, has ended a turn, has no pending permission or question, and for the whole grace period
  its stub stayed untouched with no done marker, it rechecks all of that once more and then (1) writes the done marker
  exclusively with a first line `NO-REPORT: ...` so a waiter on the marker wakes and reads the outcome, and (2) sends the lead
  exactly one machine-generated notice. It never retries the worker, never archives it, never touches or deletes the stub.

State lives in the receipt, so a restart, or a watcher that attaches after the turn ended, replays the same decision from disk.
At-most-once notice: the receipt records `sending` before the send and a later run never repeats an unconfirmed one."""
from __future__ import annotations

import argparse
import fcntl
import json
import math
import os
import re
import stat
import sys
import tempfile
import time
import unicodedata
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_BIN_DIR = str(Path(__file__).resolve().parent)
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

SCHEMA = 1
MAX_RECEIPT_BYTES = 64 * 1024
STUB_TEXT = "STATUS: working\n"           # ade-worker-run's reservation, byte for byte
SLICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
AGENT_ID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
DEFAULT_GRACE_S = 90.0
DEFAULT_MAX_AGE_H = 48.0
DEFAULT_UNACKED_DONE_S = 1800.0           # 30 minutes: report `.done` with no `.done.ack` (issue #1836)
TURN_ITEM_TYPES = frozenset({"assistant_message", "reasoning", "error", "todo", "compaction"})   # what a zero-tool turn can leave

# receipt states: `pending` is the only one that is judged again; the rest are outcomes.
PENDING = "pending"
MARKED = "marked"                # done marker written, the lead's notice still owed (lead busy, archived or handed off)
SENDING = "sending"              # a send was started and not confirmed: never repeated (at-most-once)
NOTIFIED = "notified"
REPORTED = "reported"            # the worker wrote the stub or the marker itself: nothing to say
RACED = "raced"                  # a report appeared while the marker was being written: marker emptied, no notice
ARCHIVED = "archived"            # somebody archived the worker: the lead already handled it
EXPIRED = "expired"
TERMINAL = frozenset({NOTIFIED, REPORTED, RACED, ARCHIVED, EXPIRED})


class NoReportError(Exception):
    """A usage or environment error (exit 2)."""


class ProbeError(Exception):
    """The daemon could not say; the receipt is left as it was."""


def default_state_dir(home: Path | None = None) -> Path:
    env = os.environ.get("ADE_NO_REPORT_DIR")
    if env:
        return Path(env)
    return (home or Path.home()) / ".local/state/djbclark-ade/no-report"


def _bad_path(p: Any) -> bool:
    return (not isinstance(p, str) or not p.startswith("/") or any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in p))


def _write_atomic(path: Path, data: dict) -> None:
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=1, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _ensure_dir(d: Path) -> None:
    created = not d.exists()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = d.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise NoReportError(f"{d} is not a directory of yours (a symlink or another user's)")
    if created and st.st_mode & 0o077:
        d.chmod(0o700)                                # only a directory this call made: never re-mode one the operator pointed at


def receipts_dir(state_dir: Path) -> Path:
    return state_dir / "receipts"


def receipt_path(state_dir: Path, agent_id: str) -> Path:
    if not AGENT_ID_RE.fullmatch(agent_id):
        raise NoReportError(f"unusable agent id {agent_id!r}")
    return receipts_dir(state_dir) / f"{agent_id}.json"


def stub_identity(report: str) -> dict | None:
    """The identity of the report file as it is now when it is exactly the reserved stub, else None (no stub: absent or not ours)."""
    try:
        st = os.lstat(report)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(report, "rb") as f:
            if f.read(len(STUB_TEXT) + 1) != STUB_TEXT.encode():
                return None
        return {"dev": st.st_dev, "ino": st.st_ino, "size": st.st_size}
    except OSError:
        return None


def write_receipt(*, agent_id: str, lead: str, cwd: str, report: str, done: str, slice_name: str = "", workspace_id: str = "",
                  stub: dict | None, state_dir: Path | None = None, now: float | None = None) -> Path:
    """Record one launch. `stub` is the reserved stub's identity (dev, ino, size) or None when the report did not exist at launch
    (a brief-labelled path): then "untouched" means the report is still absent. Raises NoReportError/OSError; the caller treats a failure
    as a warning, never as a failed launch (the worker already exists)."""
    if not AGENT_ID_RE.fullmatch(agent_id) or not AGENT_ID_RE.fullmatch(lead):
        raise NoReportError("agent and lead must be Paseo UUIDs")
    for label, p in (("cwd", cwd), ("report", report), ("done", done)):
        if _bad_path(p):
            raise NoReportError(f"{label} path {p!r} is not absolute or holds a control character")
    if os.path.dirname(done) != os.path.dirname(report):
        raise NoReportError("the done marker is not beside the report")
    if slice_name and not SLICE_RE.fullmatch(slice_name):
        raise NoReportError(f"unusable slice name {slice_name!r}")
    sd = Path(state_dir) if state_dir else default_state_dir()
    _ensure_dir(sd)
    _ensure_dir(receipts_dir(sd))
    rec = {"version": SCHEMA, "launch_id": str(uuid.uuid4()), "agent_id": agent_id, "lead": lead, "cwd": cwd, "slice": slice_name,
           "workspace_id": workspace_id, "report": report, "done": done, "stub": stub, "created_at": now if now is not None else time.time(),
           "state": PENDING, "idle_since": None, "idle_updated_at": None}
    path = receipt_path(sd, agent_id)
    _write_atomic(path, rec)
    return path


def load_receipt(path: Path) -> dict | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            data = stream.read(MAX_RECEIPT_BYTES + 1)
        if len(data) > MAX_RECEIPT_BYTES:
            return None
        rec = json.loads(data)
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(rec, dict) or rec.get("version") != SCHEMA:
        return None
    if not (isinstance(rec.get("agent_id"), str) and AGENT_ID_RE.fullmatch(rec["agent_id"])
            and isinstance(rec.get("lead"), str) and AGENT_ID_RE.fullmatch(rec["lead"])):
        return None
    if _bad_path(rec.get("report")) or _bad_path(rec.get("done")):
        return None
    if os.path.dirname(rec["done"]) != os.path.dirname(rec["report"]):
        return None                                   # the marker sits beside its report, never elsewhere
    if not isinstance(rec.get("slice", ""), str) or (rec.get("slice") and not SLICE_RE.fullmatch(rec["slice"])):
        return None
    if path.name != rec["agent_id"] + ".json":       # a receipt only ever speaks for its own file name
        return None
    stub = rec.get("stub")
    if stub is not None and not (isinstance(stub, dict) and all(type(stub.get(k)) is int for k in ("dev", "ino", "size"))):
        return None
    return rec


# ---------------------------------------------------------------- the worker's live state

@dataclass
class Snapshot:
    status: str
    archived: bool
    pending_permissions: int
    turn_ended: bool                 # eligible: the whole timeline is the launch brief, no tool call, and at least one answer or error
    updated_at: str


class DaemonProbe:
    """Reads one worker through the loopback daemon API (read only): `inspect` for status, archive flag, pending permission/question
    cards and `updatedAt`; the timeline for 'a turn has ended'."""

    def __init__(self, client: Any = None, url: str | None = None):
        if client is None:
            import ade_paseo_client as pc
            client = pc.PaseoClient(url=url, timeout=20.0)
        self.client = client

    def snapshot(self, agent_id: str) -> Snapshot | None:
        import ade_paseo_client as pc
        try:
            info = self.client.inspect_agent(agent_id, cli_shape=True)
        except pc.AgentNotFoundError:
            return None
        except pc.DaemonError as exc:
            raise ProbeError(str(exc)) from exc
        if not isinstance(info, dict):
            raise ProbeError("inspect returned no object")
        status = str(info.get("Status") or "").lower()
        perms = info.get("PendingPermissions")
        snap = Snapshot(status=status, archived=bool(info.get("Archived")),
                        pending_permissions=len(perms) if isinstance(perms, list) else 0, turn_ended=False,
                        updated_at=str(info.get("UpdatedAt") or ""))
        if status == "idle" and not snap.archived:
            snap.turn_ended = self._turn_ended(agent_id)
        return snap

    def _turn_ended(self, agent_id: str) -> bool:
        """True only for the case a footer cannot cover: the whole timeline is the launch brief (exactly one user message), no tool call
        at all, and the worker answered (assistant text, an error ...). A turn that called a tool, a second user message (a re-task, a
        lead's message), or a history longer than one page is not this case and is never flagged: such a worker may be waiting on a
        background job or on its lead, and the stalls and deadline tools judge it."""
        import ade_paseo_client as pc
        try:
            for entries, _mode, has_older in self.client.iter_agent_timeline_pages(agent_id, limit=200):
                if has_older:
                    return False
                kinds = []
                for e in entries:
                    item = e.get("item") if isinstance(e.get("item"), dict) else e
                    kinds.append(item.get("type") if isinstance(item, dict) else None)
                return (kinds.count("user_message") == 1 and "tool_call" not in kinds and kinds[0:1] == ["user_message"]
                        and any(k in TURN_ITEM_TYPES for k in kinds[1:]))
        except pc.DaemonError as exc:
            raise ProbeError(str(exc)) from exc
        return False


# ---------------------------------------------------------------- the decision

@dataclass
class Config:
    state_dir: Path
    grace_s: float = DEFAULT_GRACE_S
    max_age_h: float = DEFAULT_MAX_AGE_H
    unacked_done_s: float = DEFAULT_UNACKED_DONE_S
    now: Callable[[], float] = time.time
    dry_run: bool = False
    prune_days: float = 14.0
    probe: Any = None                                  # .snapshot(agent_id) -> Snapshot | None; default DaemonProbe
    sender: Callable[[str, str], str] | None = None    # (lead, text) -> "sent" | "later" | "unknown" | "refused"; default: the stalls helpers
    warnings: list[str] = field(default_factory=list)
    events: list[str] = field(default_factory=list)


def report_state(rec: dict, *, check_done: bool = True) -> str:
    """`untouched` | `written` | `done`: what the worker has done with its report since the launch. `check_done=False` judges the stub
    alone (after the watcher wrote the marker itself)."""
    if check_done and os.path.lexists(rec["done"]):
        return "done"
    stub = rec.get("stub")
    try:
        st = os.lstat(rec["report"])
    except FileNotFoundError:
        return "untouched" if stub is None else "written"      # a stub that is gone was removed by someone: not ours to judge
    except OSError:
        return "written"
    if stub is None:
        return "written"                                       # a report appeared where there was none
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (stub["dev"], stub["ino"]):
        return "written"
    try:
        with open(rec["report"], "rb") as f:
            body = f.read(len(STUB_TEXT) + 1)
    except OSError:
        return "written"
    return "untouched" if body == STUB_TEXT.encode() else "written"


def _settled(snap: Snapshot | None) -> bool:
    return snap is not None and snap.status == "idle" and not snap.archived and snap.pending_permissions == 0 and snap.turn_ended


def marker_text(rec: dict, now: float) -> str:
    when = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (f"NO-REPORT: worker {rec['agent_id']} ended its first turn without calling any tool, with its report untouched and no done marker "
            f"(machine-generated by ade-no-report-watch at {when}; launch {rec.get('launch_id', '?')}). "
            + (f"The stub {rec['report']} is kept as it was.\n" if rec.get("stub") else f"No report file {rec['report']} exists.\n"))


def notice_text(rec: dict, now: float) -> str:
    sl = f" ({rec['slice']})" if rec.get("slice") else ""
    return (f"NO-REPORT (machine-generated by ade-no-report-watch, one per launch): worker {rec['agent_id']}{sl} ended its first turn "
            f"without calling any tool and no done marker existed. "
            + (f"Report {rec['report']} still reads `STATUS: working` (the stub is untouched); " if rec.get("stub")
               else f"Report {rec['report']} does not exist; ")
            + (f"the done marker {rec['done']} now starts with `NO-REPORT:` so a wait on it wakes. "
                                       if rec.get("marker") != "failed" else f"the done marker could not be written ({rec.get('marker_error', '?')}). ")
            + "Nothing was retried or archived: re-task the worker with `paseo send`, relaunch the slice, or archive it yourself.")


def _create_marker(rec: dict, text: str) -> list | None:
    """Exclusive create of the done marker (never follows a symlink). None when it already exists: the worker or someone else won.
    Otherwise [inode, mtime_ns] as written, so a later `touch` by the worker is told apart from our own file. Any other OSError
    propagates (the caller records it)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(rec["done"], flags, 0o600)
    except FileExistsError:
        return None
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
        st = os.fstat(f.fileno())
    return [st.st_ino, st.st_mtime_ns]


def _neutralize_marker(rec: dict, text: str, ident: list) -> None:
    """A report appeared while the marker was written. Our marker is removed when the worker has not touched it (same inode, same
    mtime, same text): no `.done` may exist while its report is half-written. When the worker's own `touch` already claimed it (the
    mtime moved), it is emptied instead, an ordinary done marker. A marker with other text is never touched."""
    try:
        with open(rec["done"], "r+") as f:
            st = os.fstat(f.fileno())
            if f.read() != text or st.st_ino != ident[0]:
                return
            if st.st_mtime_ns == ident[1]:
                os.unlink(rec["done"])
            else:
                f.seek(0)
                f.truncate()
    except OSError:
        pass


def _save(cfg: Config, path: Path, rec: dict) -> None:
    if not cfg.dry_run:
        _write_atomic(path, rec)


def _done_identity(done_path: str) -> list[int] | None:
    """Return `[dev, ino, mtime_ns]` for a worker's regular `.done` marker, or None if absent, symlink, or NO-REPORT."""
    try:
        st = os.lstat(done_path)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(done_path, "rb") as fh:
            if fh.read(16).startswith(b"NO-REPORT:"):
                return None
        return [st.st_dev, st.st_ino, st.st_mtime_ns]
    except OSError:
        return None


def unacked_done_notice_text(rec: dict, now: float, age_s: float) -> str:
    sl = f" ({rec['slice']})" if rec.get("slice") else ""
    mins = max(1, int(age_s // 60))
    return (
        f"UNACKED-DONE (machine-generated by ade-no-report-watch, one per .done): worker {rec['agent_id']}{sl} "
        f"has {rec['done']} present with no {rec['done']}.ack for {mins}m. "
        f"Report: {rec['report']}. Inspect the report and acknowledge it (`bin/completion-notice --lead-ack`) "
        "or archive the worker."
    )


def _record_initial_done(rec: dict, now: float) -> None:
    if os.path.lexists(rec["done"] + ".ack"):
        return
    key = _done_identity(rec["done"])
    if key is not None:
        rec["unacked_done_key"] = key
        rec["unacked_done_since"] = now
        rec["unacked_done_state"] = PENDING


def _judge_unacked_done(cfg: Config, path: Path, rec: dict, now: float) -> str:
    """Report a finished `.done` with no `.done.ack` for more than `cfg.unacked_done_s` (at most once per `.done`)."""
    created = rec.get("created_at")
    if type(created) not in (int, float) or not math.isfinite(created):
        return REPORTED
    if now - float(created) > cfg.max_age_h * 3600.0:
        return REPORTED
    if os.path.lexists(rec["done"] + ".ack"):
        return REPORTED
    key = _done_identity(rec["done"])
    if key is None:
        return REPORTED
    if rec.get("unacked_done_notified_key") == key:
        return REPORTED
    if rec.get("unacked_done_state") == SENDING and rec.get("unacked_done_key") == key:
        rec["unacked_done_notified_key"] = key
        rec["unacked_done_state"] = NOTIFIED
        rec["unacked_done_notice"] = "unconfirmed"
        _save(cfg, path, rec)
        cfg.events.append(f"{rec['agent_id']}: an earlier unacked-done notice send was never confirmed; not repeated")
        return "unacked-done-notified"
    if rec.get("unacked_done_key") != key or rec.get("unacked_done_since") is None:
        rec["unacked_done_key"] = key
        rec["unacked_done_since"] = now
        rec["unacked_done_state"] = PENDING
        _save(cfg, path, rec)
        return REPORTED
    age_s = now - float(rec["unacked_done_since"])
    if age_s < cfg.unacked_done_s:
        return REPORTED
    try:
        snap = cfg.probe.snapshot(rec["agent_id"])
    except ProbeError as exc:
        cfg.warnings.append(f"{rec['agent_id']}: daemon unreadable during unacked-done check ({exc}); judged again next run")
        return "probe-error"
    if snap is not None and snap.archived:
        rec["unacked_done_notified_key"] = key
        rec["unacked_done_state"] = ARCHIVED
        _save(cfg, path, rec)
        return REPORTED
    if os.path.lexists(rec["done"] + ".ack"):
        return REPORTED
    if cfg.dry_run:
        cfg.events.append(f"dry-run: would notify {rec['lead']} for unacked {rec['done']} (worker {rec['agent_id']})")
        return "would-notify-unacked-done"
    rec["unacked_done_state"] = SENDING
    rec["unacked_done_send_started_at"] = now
    _save(cfg, path, rec)
    try:
        outcome = cfg.sender(rec["lead"], unacked_done_notice_text(rec, now, age_s))
    except Exception as exc:  # noqa: BLE001
        cfg.warnings.append(f"{rec['agent_id']}: unacked-done notice send failed: {type(exc).__name__}: {exc}")
        outcome = "later"
    if outcome in ("sent", "unknown", "refused"):
        rec["unacked_done_notified_key"] = key
        rec["unacked_done_state"] = NOTIFIED
        rec["unacked_done_notified_at"] = now
        rec["unacked_done_notice"] = {"sent": "sent", "unknown": "unconfirmed", "refused": "refused-by-guard"}[outcome]
        _save(cfg, path, rec)
        return "unacked-done-notified"
    rec["unacked_done_state"] = PENDING
    rec.pop("unacked_done_send_started_at", None)
    _save(cfg, path, rec)
    return "unacked-done-later"


def judge(cfg: Config, path: Path, rec: dict) -> str:
    """One pass over one receipt; returns an event word. Mutates and saves `rec`."""
    now = cfg.now()
    state = rec.get("state", PENDING)
    if state == REPORTED:
        return _judge_unacked_done(cfg, path, rec, now)
    if state in TERMINAL:
        return state
    if state in (MARKED, SENDING):
        return _notify(cfg, path, rec, now)
    if now - float(rec.get("created_at", now)) > cfg.max_age_h * 3600.0:
        rec["state"] = EXPIRED
        _save(cfg, path, rec)
        return EXPIRED
    rs = report_state(rec)
    if rs != "untouched":
        rec["state"] = REPORTED
        rec["reported_at"] = now
        _record_initial_done(rec, now)
        _save(cfg, path, rec)
        return REPORTED
    try:
        snap = cfg.probe.snapshot(rec["agent_id"])
    except ProbeError as exc:
        cfg.warnings.append(f"{rec['agent_id']}: daemon unreadable ({exc}); judged again next run")
        return "probe-error"
    if snap is None or (snap.archived):
        # gone (not found) is left pending until expiry: a daemon that lost the agent is not proof the lead handled it;
        # an archive is the lead's own act
        if snap is not None and snap.archived:
            rec["state"] = ARCHIVED
            _save(cfg, path, rec)
            return ARCHIVED
        return "not-found"
    if not _settled(snap):
        if rec.get("idle_since") is not None:
            rec["idle_since"] = None
            rec["idle_updated_at"] = None
            _save(cfg, path, rec)
        return "busy"
    if rec.get("idle_since") is None or rec.get("idle_updated_at") != snap.updated_at:
        rec["idle_since"] = now
        rec["idle_updated_at"] = snap.updated_at
        _save(cfg, path, rec)
        return "grace-started"
    if now - float(rec["idle_since"]) < cfg.grace_s:
        return "grace-waiting"
    # grace over: look at everything once more, fresh, before saying anything
    if report_state(rec) != "untouched":
        rec["state"] = REPORTED
        rec["reported_at"] = now
        _save(cfg, path, rec)
        return REPORTED
    try:
        again = cfg.probe.snapshot(rec["agent_id"])
    except ProbeError as exc:
        cfg.warnings.append(f"{rec['agent_id']}: recheck failed ({exc}); judged again next run")
        return "probe-error"
    if not _settled(again) or again.updated_at != snap.updated_at:
        rec["idle_since"] = None
        rec["idle_updated_at"] = None
        _save(cfg, path, rec)
        return "busy"
    if cfg.dry_run:
        cfg.events.append(f"dry-run: would write {rec['done']} and notify {rec['lead']} for worker {rec['agent_id']}")
        return "would-notify"
    text = marker_text(rec, now)
    try:
        ident = _create_marker(rec, text)
    except OSError as exc:                  # a missing or unwritable directory: the lead still hears of it, in the notice
        rec["marker"] = "failed"
        rec["marker_error"] = f"{type(exc).__name__}: {exc.strerror or exc}"[:120]
        cfg.warnings.append(f"{rec['agent_id']}: done marker not written: {rec['marker_error']}")
        ident = "failed"
    if ident is None:
        rec["state"] = REPORTED
        rec["reported_at"] = now
        _save(cfg, path, rec)
        return REPORTED
    if ident != "failed":
        rec["marker"] = "written"
        rec["marker_text"] = text
        rec["marker_stat"] = ident
        if report_state(rec, check_done=False) != "untouched":   # the marker is ours: look at the stub alone
            _neutralize_marker(rec, text, ident)
            rec["state"] = RACED
            _save(cfg, path, rec)
            return RACED
    rec["state"] = MARKED
    rec["marked_at"] = now
    _save(cfg, path, rec)
    return _notify(cfg, path, rec, now)


def _marker_changed(rec: dict) -> bool:
    try:
        with open(rec["done"]) as f:
            return f.read() != rec.get("marker_text")
    except OSError:
        return True


def _notify(cfg: Config, path: Path, rec: dict, now: float) -> str:
    if rec.get("state") == SENDING:
        # a send was begun and never confirmed: at-most-once, so it is not repeated; the marker already woke any waiter
        rec["state"] = NOTIFIED
        rec["notice"] = "unconfirmed"
        _save(cfg, path, rec)
        cfg.events.append(f"{rec['agent_id']}: an earlier notice send was never confirmed; not repeated")
        return NOTIFIED
    if now - float(rec.get("created_at", now)) > cfg.max_age_h * 3600.0:
        rec["state"] = EXPIRED
        rec["notice"] = "never-sent"
        _save(cfg, path, rec)
        return EXPIRED
    if report_state(rec, check_done=False) != "untouched" or (rec.get("marker") == "written" and _marker_changed(rec)):
        rec["state"] = REPORTED                  # the worker reported while the notice waited: it would now be false
        rec["notice"] = "skipped-late-report"
        if not cfg.dry_run and rec.get("marker") == "written" and rec.get("marker_text") and rec.get("marker_stat"):
            _neutralize_marker(rec, rec["marker_text"], rec["marker_stat"])   # our NO-REPORT text must not outlive the report
        _save(cfg, path, rec)
        return REPORTED
    if cfg.dry_run:
        cfg.events.append(f"dry-run: would notify {rec['lead']} for worker {rec['agent_id']}")
        return "would-notify"
    rec["state"] = SENDING
    rec["send_started_at"] = now
    _save(cfg, path, rec)
    try:
        outcome = cfg.sender(rec["lead"], notice_text(rec, now))
    except Exception as exc:  # noqa: BLE001 - a failed send is retried by the next run, never a traceback
        cfg.warnings.append(f"{rec['agent_id']}: notice send failed: {type(exc).__name__}: {exc}")
        outcome = "later"
    if outcome in ("sent", "unknown", "refused"):
        # "unknown": a send was attempted and its result is not known (a timeout): at most once, so it is not repeated.
        # "refused": the guard will never let this send through: stop probing every run.
        rec["state"] = NOTIFIED
        rec["notified_at"] = now
        rec["notice"] = {"sent": "sent", "unknown": "unconfirmed", "refused": "refused-by-guard"}[outcome]
        _save(cfg, path, rec)
        return NOTIFIED
    rec["state"] = MARKED                  # nothing went out: the lead was busy, archived or handed off; try again next run
    rec.pop("send_started_at", None)
    _save(cfg, path, rec)
    return "notice-later"


# ---------------------------------------------------------------- the real sender (reuses the stalls notifier's guarded send)

def _has_open_card(st: Any, scfg: Any, agent_id: str, warnings: list[str]) -> bool:
    """True when `agent_id` has a pending permission or question card, or Paseo cannot say (fail closed): a sourceless
    `paseo send` answers an open card with its text."""
    try:
        daemon = st._daemon_client(scfg)
        if daemon is not None:
            info = daemon.inspect_agent(agent_id, cli_shape=True)
        else:
            proc = st._run([str(scfg.paseo), "agent", "inspect", "--json", "--", agent_id], warnings)
            if proc is None or proc.returncode != 0:
                return True
            info = json.loads(proc.stdout)
    except Exception as exc:  # noqa: BLE001 - unreadable means "do not send"
        warnings.append(f"cannot read {agent_id}'s pending cards ({type(exc).__name__}); notice waits")
        return True
    perms = info.get("PendingPermissions") if isinstance(info, dict) else None
    return not isinstance(perms, list) or bool(perms)


def make_sender(home: Path, *, paseo: Path | None, paseo_guard: Path | None, daemon_url: str | None, warnings: list[str]):
    import ade_subagent_stalls as st
    over: dict[str, Any] = {"paseo": paseo or home / ".local/bin/paseo", "paseo_guard": paseo_guard or st.GUARD_SHIM}
    if daemon_url:
        over.update(paseo_url=daemon_url, use_daemon=True)
    elif paseo is None and st.paseo_client.transport_mode() == "daemon":
        over["use_daemon"] = True
    scfg = st.make_config(home, **over)

    def send(lead: str, text: str) -> str:
        run_state: dict = {"down": False, "inspects": 0}
        target = st.handed_off_to(scfg, lead, warnings, run_state)
        if run_state["down"]:
            return "later"
        if target == lead:
            warnings.append(f"send guard refuses a send to {lead}: no notice; the done marker is the outcome")
            return "refused"
        if not st.parent_idle(scfg, target or lead, warnings, run_state):
            return "later"                    # a busy lead is never interrupted, an archived one never woken
        for who in {lead, target or lead}:
            if _has_open_card(st, scfg, who, warnings):
                return "later"                # a sourceless send would answer an open permission or question card
        argv, env = st._send_argv_env(scfg, lead, text)
        proc = st._run_env(argv, env, warnings)
        if proc is None:
            return "unknown"                  # a timeout or exec failure after the send began: it may have been delivered
        if proc.returncode in (0, 5):         # 5: queued agent-to-agent message (AGENTS.md order 10)
            return "sent"
        warnings.append(f"send to {lead} rc={proc.returncode}: {(proc.stderr or '').strip()[:200]}")
        return "later" if proc.returncode == 2 else "unknown"      # 2: not delivered (order 10); anything else may have been
    return send


# ---------------------------------------------------------------- the scan

def _prune(cfg: Config, rd: Path) -> None:
    """Receipts in a terminal state and created more than cfg.prune_days ago are removed (a pending one is never pruned here: it expires first)."""
    cutoff = cfg.now() - cfg.prune_days * 86400.0
    for p in rd.glob("*.json"):
        rec = load_receipt(p)
        try:
            if rec and rec.get("state") in TERMINAL and float(rec.get("created_at", cutoff)) < cutoff:
                p.unlink()
        except Exception:  # noqa: BLE001 - a corrupt terminal receipt must not stop the pass
            pass


def _latch_worker_cap(cfg: Config, path: Path, rec: dict, snapshot: dict) -> None:
    created = rec.get("created_at")
    if (rec.get("pi_cap_handled") or snapshot.get("provider") != "pi"
            or snapshot.get("status") != "error"
            or type(created) not in (int, float) or not math.isfinite(created)
            or cfg.now() - created > cfg.max_age_h * 3600):
        return
    from pi_defaults import latch_from_snapshot

    result = latch_from_snapshot(snapshot, rec["agent_id"], dry_run=cfg.dry_run)
    if result.get("outcome") in ("latched", "would_latch"):
        rec["pi_cap_handled"] = True
        _save(cfg, path, rec)
        cfg.events.append(f"{result['outcome']} {result['service']} ({result['reason']})")


def scan(cfg: Config, *, list_agents: Callable[[], list[dict]] | None = None,
         latch_only: bool = False) -> dict[str, str]:
    """One pass over every receipt under cfg.state_dir; returns {agent_id: event word}. One run at a time (an advisory lock)."""
    rd = receipts_dir(cfg.state_dir)
    if not rd.is_dir():
        return {}
    _ensure_dir(cfg.state_dir)
    _ensure_dir(rd)
    lock = os.fdopen(os.open(cfg.state_dir / "watch.lock", os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600), "w")
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            cfg.events.append("another scan holds the lock; skipped")
            return {}
        out: dict[str, str] = {}
        if not cfg.dry_run and not latch_only:
            _prune(cfg, rd)
        paths = sorted(rd.glob("*.json"))
        agents = {}
        if paths and list_agents is not None:
            from ade_paseo_client import DaemonError

            try:
                agents = {a["id"]: a for a in list_agents()
                          if isinstance(a, dict) and isinstance(a.get("id"), str)}
            except (DaemonError, OSError, ValueError):
                cfg.warnings.append("could not read agent snapshots for Pi cap detection")
        cutoff = cfg.now() - cfg.max_age_h * 3600
        for p in paths:
            if latch_only:
                snapshot = agents.get(p.stem)
                if snapshot is None or snapshot.get("provider") != "pi" or snapshot.get("status") != "error":
                    continue
                try:
                    if p.lstat().st_mtime < cutoff:
                        continue
                except OSError:
                    continue
            rec = load_receipt(p)
            if rec is None:
                cfg.warnings.append(f"{p.name}: unreadable or malformed receipt; ignored")
                continue
            snapshot = agents.get(rec["agent_id"])
            if snapshot is not None:
                try:
                    _latch_worker_cap(cfg, p, rec, snapshot)
                except Exception:  # noqa: BLE001 - latch failures cannot prevent report judgment
                    cfg.warnings.append("could not record confirmed Pi cap")
            if latch_only:
                continue
            try:
                res = judge(cfg, p, rec)
            except Exception as exc:  # noqa: BLE001 - one bad receipt must never stop the pass over the others
                cfg.warnings.append(f"{p.name}: judging failed: {type(exc).__name__}: {exc}")
                continue
            out[rec["agent_id"]] = res
            if res in (NOTIFIED, MARKED, "notice-later", RACED, "unacked-done-notified", "unacked-done-later"):
                cfg.events.append(f"{rec['agent_id']}: {res}")
        return out
    finally:
        lock.close()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="ade-no-report-watch", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="one pass over every pending receipt (the default when only options are given)")
    sc.add_argument("--state-dir", type=Path, help="default: $ADE_NO_REPORT_DIR or ~/.local/state/djbclark-ade/no-report")
    sc.add_argument("--grace-s", type=float, default=DEFAULT_GRACE_S,
                    help="the worker must stay settled and untouched this long before the recheck (default 90)")
    sc.add_argument("--max-age-h", type=float, default=DEFAULT_MAX_AGE_H, help="stop judging a receipt this old (default 48)")
    sc.add_argument("--unacked-done-s", type=float, default=DEFAULT_UNACKED_DONE_S,
                    help="notify the lead once when a worker .done has no .done.ack for this many seconds (default 1800)")
    sc.add_argument("--prune-days", type=float, default=14.0, help="remove receipts in a final state this old (default 14)")
    sc.add_argument("--dry-run", action="store_true", help="judge and print; write no marker, no notice, no receipt change")
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--verbose", action="store_true", help="also print a line per receipt that is not in a final state")
    sc.add_argument("--daemon-url")
    sc.add_argument("--paseo", type=Path)
    sc.add_argument("--paseo-guard", type=Path)
    sc.add_argument("--home", type=Path, help=argparse.SUPPRESS)
    ls = sub.add_parser("list", help="show every receipt and its state")
    ls.add_argument("--state-dir", type=Path)
    ls.add_argument("--json", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0].startswith("-") and argv[0] not in ("-h", "--help"):
        argv = ["scan", *argv]                         # `ade-no-report-watch --dry-run`: options alone mean a scan
    elif not argv:
        argv = ["scan"]
    args = build_parser().parse_args(argv)
    home = getattr(args, "home", None) or Path.home()
    sd = args.state_dir or default_state_dir(home)
    if args.cmd == "list":
        rows = []
        rd = receipts_dir(sd)
        for p in sorted(rd.glob("*.json")) if rd.is_dir() else []:
            rec = load_receipt(p)
            if rec:
                rows.append({k: rec.get(k) for k in ("agent_id", "lead", "slice", "state", "report", "done", "created_at", "notice")})
        if args.json:
            print(json.dumps(rows, indent=1))
        else:
            for r in rows:
                print(f"{r['state']:9} {r['agent_id']} lead {r['lead']} {r['report']}")
        return 0
    for opt in ("grace_s", "max_age_h", "unacked_done_s"):
        if getattr(args, opt) < 0:
            print(f"ade-no-report-watch: --{opt.replace('_', '-')} must not be negative", file=sys.stderr)
            return 2
    for tool in (args.paseo, args.paseo_guard):
        if tool is not None and not tool.is_absolute():
            print(f"ade-no-report-watch: {tool}: tool paths must be absolute", file=sys.stderr)
            return 2
    cfg = Config(
        state_dir=sd,
        grace_s=args.grace_s,
        max_age_h=args.max_age_h,
        unacked_done_s=args.unacked_done_s,
        dry_run=args.dry_run,
        prune_days=args.prune_days,
    )
    try:
        cfg.probe = DaemonProbe(url=args.daemon_url)
        cfg.sender = make_sender(home, paseo=args.paseo, paseo_guard=args.paseo_guard, daemon_url=args.daemon_url, warnings=cfg.warnings)
        results = scan(cfg, list_agents=cfg.probe.client.list_agents)
    except (NoReportError, OSError) as exc:
        print(f"ade-no-report-watch: {exc}", file=sys.stderr)
        return 2
    for line in cfg.warnings + cfg.events:
        print(f"ade-no-report-watch: {line}", file=sys.stderr)
    if args.json:
        print(json.dumps(results, indent=1))
    else:
        for aid, res in results.items():
            if args.verbose and res not in TERMINAL:
                print(f"{res:14} {aid}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
