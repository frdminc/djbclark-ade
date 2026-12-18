"""ade-selfeval: find recurring problems across local operational records; report only causes that are new or have grown.

Read-only on everything it scans, zero model tokens, no network, no GitHub writes (docs/selfeval.md, issue #1297 Step B).
The only thing it writes is its own cause state `<home>/.local/state/djbclark-ade/selfeval/causes.json` (never under --dry-run).

Shape: sources -> detectors `(records, now) -> list[Evidence]` -> cause state (dedup by evidence id, newest 50 kept) -> report.
Evidence lines carry ids and paths only, never free text from a report, title or any untrusted field, and every emitted line is
scrubbed for token shapes anyway (a cause names a recurring cause, never an item).
"""
from __future__ import annotations

import argparse
import calendar
import contextlib
import errno
import fcntl
import hashlib
import json
import math
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

STATE_VERSION = 1
KEEP_EVIDENCE = 50                 # newest evidence entries kept per cause
GROW_AFTER_S = 24 * 3600.0         # a cause is reported again only after this long since it was last reported
PRUNE_AFTER_S = 30 * 86400.0       # causes quiet for this long (with no unreported growth) are pruned from state
TAIL_BYTES = 8 * 1024 * 1024       # a JSONL source is read from its last 8 MiB only (bounded memory)
DAY = 86400.0
FLEET_STATE_FILE = ".local/state/djbclark-ade/fleet-doctor/causes.json"
FLEET_MAX_GAP = 45 * 60  # three scheduled observations

# detector thresholds (docs/selfeval.md "Detectors")
STALL_MIN = 3                      # same class, within the window
BLOCKED_MIN = 3                    # same normalized reason, within the window
DONE_MIN_AGE_S = 2 * 3600.0        # a `.done` with no `.done.ack` for at least this long
INCIDENT_MIN_AGE_S = 3600.0        # a load-watch incident unacknowledged for at least this long
INCIDENT_MAX_AGE_S = 7 * DAY       # older ones are history, not a live problem
PERMIT_MIN = 5                     # same kept-pending kind, within the window
PERMIT_ERROR_MIN = 3               # same approval-window error rule, within the window
SILENT_SUCCESS_GRACE_S = 900
COMPLETION_MTIME_SKEW_NS = 2 * 10**9  # coarse timestamps and a last report edit just after touch
GHFAIL_MIN = 3                     # same `sub verb` failed, within the window
CLOUD_UNACKED_MIN_AGE_S = 2 * 3600.0   # an unacked S9 cloud inbox message aged at least this long
CLOUD_UNACKED_MAX_AGE_S = 7 * DAY      # older unacked cloud inbox rows are history, not a live wait
SIGN_FAIL_MIN = 3                  # same item-24 verification/approval op failed (`ok=false`), within the window
CLOUD_INBOX_MAX_ITEMS = 5000       # cap eligible unacked cloud-inbox rows retained per scan (bounded memory)
CLOUD_META_MAX_BYTES = 4 * 1024 * 1024  # cap payload-free unacked-meta.json read size
CLOUD_INBOX_ID_RE = re.compile(r"^[0-9a-f]{24}$")
ALLOWED_CLOUD_TRANSPORTS = frozenset({"nats-wss", "github-relay", "peer-link"})
ALLOWED_SIGN_OPS = frozenset({"verify-message", "check-approval"})

EXIT_OK, EXIT_REPORTED, EXIT_USAGE, EXIT_SOURCE = 0, 1, 2, 3

SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9:_.-]+")
SAFE_ID_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z_-]{0,63}")

# Token-shape scrub (docs/selfeval.md "Evidence hygiene"): applied to every line and cause key that is stored or emitted.
SCRUBBERS = (
    re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])S[AOUCNX][A-Z2-7]{56}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+){0,2}"),
    re.compile(r"-----BEGIN [A-Z ]*(?:PRIVATE KEY|CERTIFICATE|PUBLIC KEY|SIGNATURE)[A-Z ]*-----"),
)
REDACTED = "[redacted]"
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")      # a file name must not forge a report line or an escape sequence
SKEW_S = 60.0                                        # a record stamped later than now + this is a clock fault, not evidence


class SelfevalError(Exception):
    """A usage error: exit 2."""


class CorruptState(Exception):
    """causes.json exists and is not a valid cause state: exit 3, the file is never touched."""


def scrub(text: str) -> str:
    text = CONTROL_RE.sub("?", text)
    for rx in SCRUBBERS:
        text = rx.sub(REDACTED, text)
    return text


def safe_token(text: str, limit: int = 48) -> str:
    """A value that names a cause or an id: ASCII word characters only, bounded, then scrubbed."""
    cleaned = SAFE_TOKEN_RE.sub("_", scrub(str(text))).strip("_")[:limit]      # scrub before AND after: the `_` it writes is a separator too
    return scrub(cleaned) or "unknown"


def short_hash(text: str, n: int = 8) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:n]


def iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def iso_us(ts: float) -> str:
    """Evidence time with microseconds (a file mtime has them): the retention order must not tie inside one second."""
    whole = int(ts // 1)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(whole)) + f".{int((ts - whole) * 1_000_000):06d}Z"


_TIME_RE = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?Z?")


def time_key(value: Any) -> tuple[int, int] | None:
    """Exact (seconds, microseconds) of a stored timestamp, or None when it is not one: the state validator and the eviction order use it."""
    m = _TIME_RE.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return None
    try:
        secs = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, OverflowError):
        return None
    return secs, int((m.group(2) or "0").ljust(6, "0"))


def parse_time(value: Any, *, local: bool = False) -> float | None:
    """Epoch seconds from `YYYY-MM-DDTHH:MM:SS[Z]` (UTC, or the machine's local time with `local=True`: load-watch writes naive local stamps)."""
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z?", value):
        return None
    base = value.rstrip("Z").split(".")[0]
    try:
        tm = time.strptime(base, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    if local and not value.endswith("Z"):
        return time.mktime(tm)
    return float(calendar.timegm(tm))


# ---------------------------------------------------------------- evidence

@dataclass(frozen=True)
class Evidence:
    cause: str            # names a cause, never an item
    id: str               # stable per piece of evidence (dedup key)
    time: float           # epoch seconds when the piece happened
    line: str             # ids and paths only


# ---------------------------------------------------------------- sources

@dataclass
class SourceStatus:
    name: str
    path: str
    state: str = "ok"     # ok | absent | unreadable
    detail: str = ""
    skipped_lines: int = 0

    def as_dict(self) -> dict:
        return {"name": self.name, "path": scrub(self.path), "state": self.state, "detail": scrub(self.detail),
                "skipped_lines": self.skipped_lines}


def read_jsonl(
    name: str,
    path: Path,
    statuses: list[SourceStatus],
    *,
    include_offsets: bool = False,
) -> list[dict]:
    """Rows of a JSONL file (its last TAIL_BYTES). A missing file is `absent` (not an error); an unreadable one, symlink,
    non-regular file, or a file whose every line is malformed, is `unreadable` (exit 3, the partial report is still printed);
    single malformed lines are counted and skipped."""
    st = SourceStatus(name, str(path))
    statuses.append(st)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        st.state = "absent"
        return []
    except OSError as exc:
        st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
        return []
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):                       # a FIFO or device would hang or never end
            st.state, st.detail = "unreadable", "not a regular file"
            return []
        size = fst.st_size
        base_offset = 0
        with os.fdopen(fd, "rb", closefd=False) as f:
            if size > TAIL_BYTES:
                # Single bounded read including 1 preceding byte so a tail landing cleanly on a
                # record boundary keeps that complete record, and an oversized line never reads past TAIL_BYTES.
                tail_start = size - TAIL_BYTES
                f.seek(tail_start - 1)
                raw_buf = f.read(TAIL_BYTES + 1)
                if len(raw_buf) <= 1:
                    data = b""
                    base_offset = tail_start
                elif raw_buf[0:1] == b"\n":
                    data = raw_buf[1:]
                    base_offset = tail_start
                else:
                    body = raw_buf[1:]
                    nl = body.find(b"\n")
                    if nl == -1:
                        data = b""
                        base_offset = tail_start + len(body)
                    else:
                        data = body[nl + 1:]
                        base_offset = tail_start + nl + 1
            else:
                data = f.read(TAIL_BYTES)
    except OSError as exc:
        st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
        return []
    finally:
        os.close(fd)
    rows: list[dict] = []
    nonempty = 0
    pos = base_offset
    gen_prefix = f"{fst.st_dev}:{fst.st_ino}:"
    for raw_line in data.splitlines(keepends=True):
        line_offset = pos
        pos += len(raw_line)
        raw = raw_line.rstrip(b"\r\n")
        if not raw.strip():
            continue
        nonempty += 1
        try:
            rec = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            st.skipped_lines += 1
            continue
        if isinstance(rec, dict):
            if include_offsets:
                rec = {**rec, "_selfeval_loc": f"{gen_prefix}{line_offset}"}
            rows.append(rec)
        else:
            st.skipped_lines += 1
    if nonempty and not rows:
        st.state, st.detail = "unreadable", "no parseable record"
    return rows


@dataclass
class Records:
    """Everything the detectors read: plain, already-loaded data, so a detector is a pure function of (records, now)."""
    stalls: list[dict] = field(default_factory=list)          # {id, time, cls}
    reports: list[dict] = field(default_factory=list)         # {path, mtime, first}   (BLOCKED first lines only)
    dones: list[dict] = field(default_factory=list)           # {path, mtime, acked}
    incidents: list[dict] = field(default_factory=list)       # load-watch incidents.jsonl rows
    guard: list[dict] = field(default_factory=list)           # load-watch guard.jsonl rows
    permits: list[dict] = field(default_factory=list)         # approval-window permits.jsonl rows
    ghwrites: list[dict] = field(default_factory=list)        # gh-audit writes.jsonl rows
    cloud_inbox: list[dict] = field(default_factory=list)     # {inbox_id, received_at, transport} (metadata only)
    sign_audits: list[dict] = field(default_factory=list)     # sign-audit/verify.jsonl rows (metadata only)
    statuses: list[SourceStatus] = field(default_factory=list)
    fleet_drift: dict[str, dict] = field(default_factory=dict)
    completion_gaps: list[Evidence] = field(default_factory=list)


def collect_cloud_inbox(home: Path, now: float, statuses: list[SourceStatus]) -> list[dict]:
    """Read strictly payload-free unacked S9 cloud inbox metadata from `cloud-inbox/inbox.unacked-meta.json`.

    Never touches SQLite WAL sidecars, never creates temporary files (true zero-write `--dry-run`), and never
    reads `payload_json` or sender text. Detects producer staleness (`inbox.unacked-meta.dirty` or `inbox.db`
    present without a projection -> `unreadable`, exit 3), validates producer-contract fields and age bounds
    before the 5,000-row cap, and surfaces producer or consumer truncation in `SourceStatus.detail`."""
    inbox_dir = home / ".local/state/djbclark-ade/cloud-inbox"
    meta_path = inbox_dir / "inbox.db.unacked-meta.json"
    dirty_path = inbox_dir / "inbox.db.unacked-meta.dirty"
    db_path = inbox_dir / "inbox.db"
    st = SourceStatus("cloud-inbox", str(meta_path))
    statuses.append(st)

    try:
        os.lstat(dirty_path)
        st.state, st.detail = "unreadable", "projection stale (dirty marker present; run ade-cloud-inbox sync-meta)"
        return []
    except FileNotFoundError:
        pass
    except OSError as exc:
        st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
        return []

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(meta_path), flags)
    except FileNotFoundError:
        try:
            os.lstat(db_path)
            st.state, st.detail = "unreadable", "projection missing while inbox.db exists; run ade-cloud-inbox sync-meta"
            return []
        except FileNotFoundError:
            st.state = "absent"
            return []
        except OSError as exc:
            st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
            return []
    except OSError as exc:
        st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
        return []
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            st.state, st.detail = "unreadable", "not a regular file"
            return []
        if fst.st_size > CLOUD_META_MAX_BYTES:
            st.state, st.detail = "unreadable", "file exceeds size cap"
            return []
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(CLOUD_META_MAX_BYTES + 1)
        if len(raw) > CLOUD_META_MAX_BYTES:
            st.state, st.detail = "unreadable", "file exceeds size cap"
            return []
    except OSError as exc:
        st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
        return []
    finally:
        os.close(fd)

    try:
        doc = json.loads(raw.decode("utf-8", "strict"))
    except (UnicodeDecodeError, ValueError):
        st.state, st.detail = "unreadable", "invalid json"
        return []
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("unacked"), list):
        st.state, st.detail = "unreadable", "invalid schema"
        return []
    producer_truncated = doc.get("truncated") is True
    recent_truncated = doc.get("recent_truncated") is True
    updated_at_raw = doc.get("updated_at")
    updated_at: float | None = None
    if isinstance(updated_at_raw, (int, float)) and not isinstance(updated_at_raw, bool):
        try:
            cand = float(updated_at_raw)
            if math.isfinite(cand):
                updated_at = cand
        except (OverflowError, ValueError):
            updated_at = None

    eligible: list[dict] = []
    for item in doc["unacked"]:
        if not isinstance(item, dict):
            st.skipped_lines += 1
            continue
        iid = item.get("inbox_id")
        rec_at = item.get("received_at")
        transport = item.get("transport")
        if (
            not isinstance(iid, str)
            or not CLOUD_INBOX_ID_RE.fullmatch(iid)
            or not isinstance(transport, str)
            or transport not in ALLOWED_CLOUD_TRANSPORTS
            or not isinstance(rec_at, (int, float))
            or isinstance(rec_at, bool)
        ):
            st.skipped_lines += 1
            continue
        try:
            t = float(rec_at)
        except (OverflowError, ValueError):
            st.skipped_lines += 1
            continue
        if not math.isfinite(t) or t > now + SKEW_S:
            continue
        age = now - t
        if CLOUD_UNACKED_MIN_AGE_S <= age <= CLOUD_UNACKED_MAX_AGE_S:
            eligible.append({"inbox_id": iid, "received_at": t, "transport": transport})

    # Deterministic order: newest first, tie-broken by inbox_id descending; cap AFTER producer validation & age filter.
    eligible.sort(key=lambda r: (r["received_at"], r["inbox_id"]), reverse=True)
    if len(eligible) > CLOUD_INBOX_MAX_ITEMS:
        eligible = eligible[:CLOUD_INBOX_MAX_ITEMS]
        st.state, st.detail = "unreadable", f"incomplete coverage: truncated at {CLOUD_INBOX_MAX_ITEMS} rows; run ade-cloud-inbox sync-meta"
    elif producer_truncated:
        st.state, st.detail = "unreadable", "incomplete coverage: overdue rows truncated at publish; run ade-cloud-inbox sync-meta"
    elif recent_truncated and (updated_at is None or now > updated_at):
        st.state, st.detail = "unreadable", "incomplete coverage: recent rows truncated at publish may now be overdue; run ade-cloud-inbox sync-meta"
    elif recent_truncated:
        st.detail = "recent rows truncated at publish"
    return eligible


def collect_sign_audits(home: Path, statuses: list[SourceStatus]) -> list[dict]:
    """Item-24 verification/approval audit JSONL rows from `sign-audit/verify.jsonl` (`ade_sign.append_audit`)."""
    audit_log = home / ".local/state/djbclark-ade/sign-audit/verify.jsonl"
    return read_jsonl("sign-verify-audit", audit_log, statuses, include_offsets=True)


def default_scan_stalls(home: Path, now: float) -> list[Any]:
    """`ade_subagent_stalls.scan(cfg)`, imported, never reimplemented. Tests replace this module attribute."""
    import ade_subagent_stalls as ss
    cfg = ss.make_config(home, now=now)
    return list(ss.scan(cfg).stalled)


scan_stalls: Callable[[Path, float], list[Any]] = default_scan_stalls


def collect_stalls(home: Path, now: float, statuses: list[SourceStatus]) -> list[dict]:
    """Live stalls from `scan()` plus the history in `stall-audit.jsonl`, one entry per sub-agent."""
    out: dict[str, dict] = {}
    st = SourceStatus("stalls-scan", "ade_subagent_stalls.scan")
    statuses.append(st)
    try:
        for s in scan_stalls(home, now):
            agent = safe_token(getattr(s, "agent_id", ""), 64)
            out[agent] = {"id": agent, "time": float(getattr(s, "transcript_mtime", 0.0) or now),
                          "cls": safe_token(getattr(s, "cls", "unknown"), 32)}
    except Exception as exc:                       # noqa: BLE001 - any scan failure is a source failure, never a crash
        st.state, st.detail = "unreadable", type(exc).__name__
    audit = read_jsonl("stall-audit", home / ".local/state/djbclark-ade/subagent-stalls/stall-audit.jsonl", statuses)
    for r in audit:
        t = parse_time(r.get("time"))
        agent, cls = r.get("agent_id"), r.get("class")
        if t is None or t > now + SKEW_S or not isinstance(agent, str) or not isinstance(cls, str):
            continue
        agent = safe_token(agent, 64)
        prev = out.get(agent)
        if prev is None or t > prev["time"]:
            out[agent] = {"id": agent, "time": t, "cls": safe_token(cls, 32)}
    return list(out.values())


def collect_reports(home: Path, now: float, window_s: float, statuses: list[SourceStatus]) -> tuple[list[dict], list[dict]]:
    """(BLOCKED first-line reports, `.done` markers) under `<home>/.local/state/agent-reports/<session>/`. Only the first line of a report is read
    and only its hash leaves this function; the body is never read."""
    root = home / ".local/state/agent-reports"
    st = SourceStatus("agent-reports", str(root))
    statuses.append(st)
    reports: list[dict] = []
    dones: list[dict] = []
    if not root.exists():
        st.state = "absent"
        return reports, dones
    try:
        paths = sorted(root.glob("*/*-report.md"))
    except OSError as exc:
        st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
        return reports, dones
    acking_dirs: dict[Path, bool] = {}              # does this lead's folder hold any `.done*.ack`: only such leads ack their workers
    for p in paths:
        try:
            if not p.is_file():
                continue
            mtime = p.stat().st_mtime
            if now - mtime <= window_s:
                with open(p, "rb") as f:
                    first = f.readline(512).decode("utf-8", "replace").strip()
                if first.startswith("BLOCKED:") and mtime <= now + SKEW_S:
                    reports.append({"path": str(p), "mtime": mtime, "first": first[len("BLOCKED:"):]})
            done = Path(str(p) + ".done")
            if done.is_file():
                dmt = done.stat().st_mtime
                if now - dmt <= window_s:
                    if p.parent not in acking_dirs:
                        acking_dirs[p.parent] = any(True for _ in p.parent.glob("*.done*.ack"))
                    ack = Path(str(done) + ".ack")
                    # an ack counts only for THIS completion round: a re-tasked worker renames `.done` to `.done.rN` and leaves the old
                    # `.done.ack` behind, so the ack must not be older than the marker (same test as bin/ade-tidy report_done)
                    acked = ack.is_file() and ack.stat().st_mtime >= dmt
                    dones.append({"path": str(done), "mtime": dmt, "acked": acked, "lead_acks": acking_dirs[p.parent]})
        except FileNotFoundError:
            continue                                    # vanished between listing and reading: not a failure
        except OSError as exc:                          # PermissionError and the like: the source is unreadable, the scan goes on
            st.state, st.detail = "unreadable", errno.errorcode.get(exc.errno or 0, "OSError")
            st.skipped_lines += 1
    return reports, dones


@contextlib.contextmanager
def open_completion_file(path: Path) -> Iterator[BinaryIO]:
    """Avoid following symlink claims or blocking on a non-regular artifact."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        yield f


def recent_completion(now: float, when: float, window_s: float) -> bool:
    return SILENT_SUCCESS_GRACE_S <= now - when <= window_s


def final_report(path: Path) -> bool:
    with open_completion_file(path) as f:
        first = f.readline(512).strip()
        if first.lower().startswith(b"status: working"):
            return False
        if first.startswith(b"BLOCKED:"):
            return True
        # Reports can be large. Read both edges and discard any partial leading tail line.
        offset = max(0, f.seek(0, os.SEEK_END) - 8192)
        f.seek(max(0, offset - 1))
        if offset and f.read(1) != b"\n":
            f.readline()
        lines = [line.strip() for line in f.read(8192).split(b"\n") if line.strip()]
    return bool(lines and (lines[-1] == b"DONE" or
                           (len(lines) >= 2 and lines[-2] == b"DONE" and lines[-1].startswith(b"AC_DONE:"))))


def report_gap(kind: str, path: Path, event: str | int, when: float) -> Evidence:
    return Evidence(f"silent-success:{kind}", f"completion:{short_hash(f'{path}|{event}', 16)}", when,
                    f"claim lacks evidence ({kind}) report={path}")


def record_completion_error(source: SourceStatus, exc: OSError) -> None:
    source.state = "unreadable"
    source.detail = errno.errorcode.get(exc.errno or 0, "OSError")
    source.skipped_lines += 1


def regular_mtime_ns(path: Path) -> int | None:
    """A missing, rotated away, or non-regular marker is not evidence."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    return st.st_mtime_ns if stat.S_ISREG(st.st_mode) else None


def launch_marker_associations(home: Path, root: Path) -> dict[Path, Path]:
    """Read explicit local marker associations even when no completion notice was sent."""
    receipts = home / ".local/state/djbclark-ade/no-report/receipts"
    if receipts.is_symlink() or receipts.parent.is_symlink() or not receipts.is_dir():
        return {}

    import ade_no_report as no_report

    associations = {}
    for path in sorted(receipts.glob("*.json")):
        if not no_report.AGENT_ID_RE.fullmatch(path.stem):
            continue
        launch = no_report.load_receipt(path)
        if launch is None:
            continue
        try:
            report = Path(launch["report"]).relative_to(root.absolute())
        except ValueError:
            continue
        marker = Path(launch["done"]).name
        if len(report.parts) == 2 and ".." not in report.parts and marker not in ("", "..", report.name):
            associations[root / report.with_name(marker)] = root / report
    return associations


def notice_has_marker(marker: Path, version: object, sent_ns: int) -> bool:
    oldest = (version if type(version) is int and 0 < version < 2**63 else sent_ns) - COMPLETION_MTIME_SKEW_NS
    current = regular_mtime_ns(marker)
    if current is not None and current >= oldest:
        return True

    # A rotated marker must belong to this send's round. A newer current marker can arrive during the grace period.
    prefix = marker.name + ".r"
    for old in marker.parent.glob("*.r*"):
        if old.name.startswith(prefix) and old.name[len(prefix):].isdigit():
            mtime = regular_mtime_ns(old)
            if mtime is not None and oldest <= mtime <= sent_ns + COMPLETION_MTIME_SKEW_NS:
                return True
    return False


def collect_completion_gaps(home: Path, now: float, window_s: float, statuses: list[SourceStatus]) -> list[Evidence]:
    root = home / ".local/state/agent-reports"
    source = SourceStatus("agent-report-completion", str(root))
    statuses.append(source)
    gaps = []
    try:
        associations = launch_marker_associations(home, root)
    except OSError as exc:
        record_completion_error(source, exc)
        associations = {}
    journal = home / ".local/state/djbclark-ade/completion-notice/sent.jsonl"
    receipts = read_jsonl("completion-notice-sent", journal, statuses)
    for row in receipts:
        relative, msg_id, sent_ns = row.get("report"), row.get("id"), row.get("time_ns")
        if not isinstance(relative, str) or "\x00" in relative or not isinstance(msg_id, str) or not SAFE_ID_RE.fullmatch(msg_id):
            continue
        relative = Path(relative)
        if relative.is_absolute() or len(relative.parts) != 2 or ".." in relative.parts:
            continue
        if type(sent_ns) is not int or not 0 < sent_ns < 2**63 or sent_ns / 1e9 > now + SKEW_S:
            continue
        report = root / relative
        name = row.get("marker", report.name + ".done")
        if not isinstance(name, str) or "\x00" in name or name in ("", ".", "..", report.name) or "/" in name:
            continue
        marker = report.with_name(name)
        associations[marker] = report
        if not recent_completion(now, sent_ns / 1e9, window_s):
            continue
        try:
            if report.parent.is_symlink():
                continue
            if notice_has_marker(marker, row.get("report_mtime_ns"), sent_ns):
                continue
            gaps.append(report_gap("notice-without-done", report, msg_id, sent_ns / 1e9))
        except OSError as exc:
            record_completion_error(source, exc)

    try:
        for marker in sorted(set(root.glob("*/*-report.md.done")) | associations.keys()):
            if marker.parent.is_symlink():
                continue
            try:
                mtime_ns = regular_mtime_ns(marker)
                if mtime_ns is None:
                    continue
                when = mtime_ns / 1e9
                if not recent_completion(now, when, window_s):
                    continue
                try:
                    with open_completion_file(marker) as f:
                        if f.read(10) == b"NO-REPORT:":
                            continue
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.EINVAL):
                        continue  # an entry was replaced with a non-regular artifact during the scan
                    raise
                report = associations.get(marker, marker.with_suffix(""))
                try:
                    final = final_report(report)
                except FileNotFoundError:
                    final = False
                if not final:
                    gaps.append(report_gap("done-without-final-report", report, mtime_ns, when))
            except FileNotFoundError:
                continue  # a retask can rotate a marker while the scan is in progress
            except OSError as exc:
                record_completion_error(source, exc)
        if source.state == "ok" and not root.exists():
            source.state = "absent"
    except OSError as exc:
        record_completion_error(source, exc)
    return gaps


def load_fleet_causes(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    with path.open() as stream:
        raw = json.loads(stream.read(1024 * 1024))
    if not isinstance(raw, dict):
        raise ValueError("Invalid fleet doctor cause state")
    causes = raw.get("causes")
    if raw.get("version") != 1 or not isinstance(causes, dict):
        raise ValueError("Invalid fleet doctor cause state")
    for cause, row in causes.items():
        if (not re.fullmatch(r"fleet\.[a-z_0-9]+\.[a-zA-Z0-9_-][a-zA-Z0-9_.-]*", cause)
                or not isinstance(row, dict)
                or any(type(row.get(key)) not in (int, float) or not math.isfinite(row[key])
                       for key in ("first_seen", "last_seen"))
                or any(type(row.get(key, 0)) not in (int, float) for key in ("notified_at", "notified_magnitude"))):
            raise ValueError("Invalid fleet doctor cause record")
    return causes


def load_records(home: Path, now: float, window_s: float) -> Records:
    rec = Records()
    st = rec.statuses
    rec.stalls = collect_stalls(home, now, st)
    rec.reports, rec.dones = collect_reports(home, now, window_s, st)
    lw = home / ".local/state/load-watch"
    rec.incidents = read_jsonl("load-watch-incidents", lw / "incidents.jsonl", st)
    rec.guard = read_jsonl("load-watch-guard", lw / "guard.jsonl", st, include_offsets=True)
    ade = home / ".local/state/djbclark-ade"
    rec.permits = read_jsonl("approval-window-permits", ade / "approval-window/permits.jsonl", st, include_offsets=True)
    rec.ghwrites = read_jsonl("gh-audit-writes", ade / "gh-audit/writes.jsonl", st)
    rec.cloud_inbox = collect_cloud_inbox(home, now, st)
    rec.sign_audits = collect_sign_audits(home, st)
    rec.completion_gaps = collect_completion_gaps(home, now, window_s, st)
    doctor_state = home / FLEET_STATE_FILE
    source = SourceStatus("fleet-doctor", str(doctor_state))
    st.append(source)
    try:
        if doctor_state.exists():
            rec.fleet_drift = load_fleet_causes(doctor_state)
        else:
            source.state = "absent"
    except (OSError, ValueError):
        source.state = "unreadable"
    return rec


# ---------------------------------------------------------------- detectors

def _group(items: list[tuple[str, Evidence]]) -> dict[str, list[Evidence]]:
    groups: dict[str, list[Evidence]] = {}
    seen: set[tuple[str, str]] = set()
    for key, ev in items:
        if (key, ev.id) in seen:                        # a threshold counts distinct pieces, never repeated log rows of one
            continue
        seen.add((key, ev.id))
        groups.setdefault(key, []).append(ev)
    return groups


def detect_stall_repeat(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """>= STALL_MIN sub-agent stalls of the same class inside the window -> `stall:<class>`."""
    items = []
    for s in records.stalls:
        if now - s["time"] > window_s or s["time"] > now + SKEW_S:
            continue
        items.append((s["cls"], Evidence(f"stall:{s['cls']}", f"stall:{s['id']}", s["time"],
                                         f"stall agent={s['id']} class={s['cls']}")))
    return [ev for grp in _group(items).values() if len(grp) >= STALL_MIN for ev in grp]


_DIGITS_RE = re.compile(r"\d+")
_HEX_RE = re.compile(r"\b[0-9a-f]{7,}\b")
_PATH_RE = re.compile(r"(?:~|/)[\w./~-]+")
_NONWORD_RE = re.compile(r"[^a-z]+")


def normalize_reason(first_line: str) -> str:
    """The BLOCKED reason with ids, paths and numbers removed, so the same cause on different items hashes the same."""
    text = first_line.lower()
    text = _PATH_RE.sub(" ", text)
    text = _HEX_RE.sub(" ", text)
    text = _DIGITS_RE.sub(" ", text)
    return " ".join(_NONWORD_RE.sub(" ", text).split())


def detect_blocked_repeat(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """>= BLOCKED_MIN reports inside the window whose first line is `BLOCKED: <reason>` with the same normalized reason -> `blocked:<hash8>`.
    The evidence line carries the report path and the hash, never the reason text."""
    items = []
    for r in records.reports:
        if now - r["mtime"] > window_s or r["mtime"] > now + SKEW_S:
            continue
        norm = normalize_reason(r["first"])
        if not norm:
            continue
        h = short_hash(norm)
        items.append((h, Evidence(f"blocked:{h}", f"report:{short_hash(r['path'], 12)}", r["mtime"],
                                  f"blocked report={r['path']} reason-hash={h}")))
    return [ev for grp in _group(items).values() if len(grp) >= BLOCKED_MIN for ev in grp]


def detect_done_unacked(records: Records, now: float) -> list[Evidence]:
    """A `.done` marker with no `.done.ack` sibling for at least DONE_MIN_AGE_S -> `done-unacked` (one piece of evidence per marker).
    Only in a lead's report folder that holds at least one `.done*.ack` (that lead acks its workers); Agent-tool sub-agents' folders never
    hold one, and counting them buried the signal (2026-12-06 probe on bigmac: 163 unacked markers in 24 h, 3 in acking folders)."""
    out = []
    for d in records.dones:
        if d["acked"] or not d.get("lead_acks") or now - d["mtime"] < DONE_MIN_AGE_S:
            continue
        round_id = short_hash(f"{d['path']}|{int(d['mtime'])}", 12)       # the marker's own time tells rounds at one path apart; a retry of one round keeps its id
        out.append(Evidence("done-unacked", f"done:{round_id}", d["mtime"], f"done-unacked marker={d['path']}"))
    return out


def detect_incident_lingers(records: Records, now: float) -> list[Evidence]:
    """A load-watch incident with no `ack` for at least INCIDENT_MIN_AGE_S (and at most INCIDENT_MAX_AGE_S) -> `health:load-watch`."""
    out = []
    for r in records.incidents:
        t = parse_time(r.get("t"), local=True)             # load-watch stamps are naive local time
        iid = r.get("id")
        if t is None or not isinstance(iid, str) or not SAFE_ID_RE.fullmatch(iid) or r.get("ack"):
            continue
        age = now - t
        if INCIDENT_MIN_AGE_S <= age <= INCIDENT_MAX_AGE_S:
            out.append(Evidence("health:load-watch", f"incident:{iid}", t, f"load-watch incident={iid} unacked"))
    return out


def detect_guard_stopped_for_good(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """A load-watch guard `stopped-for-good` event inside the window -> `guard-stopped-for-good:<label>`."""
    out: list[Evidence] = []
    seen_same: dict[tuple[str, str], int] = {}
    for r in records.guard:
        if r.get("event") != "stopped-for-good":
            continue
        t_raw = r.get("t")
        t = parse_time(t_raw, local=True)                  # load-watch stamps are naive local time
        raw_label = r.get("label")
        if (
            t is None
            or not isinstance(t_raw, str)
            or now - t > window_s
            or t > now + SKEW_S
            or not isinstance(raw_label, str)
            or not raw_label.strip()
        ):
            continue
        label = safe_token(raw_label, 48)
        loc = r.get("_selfeval_loc")
        if isinstance(loc, str) and loc:
            # Stable across 8 MiB tail rollover: binds file generation (dev:ino) + absolute byte offset.
            gid = short_hash(f"{loc}|{t_raw}|{label}", 12)
        else:
            sig = (t_raw, label)
            ord_n = seen_same.get(sig, 0)
            seen_same[sig] = ord_n + 1
            gid = short_hash(f"{t_raw}|{label}|{ord_n}", 12)
        out.append(Evidence(f"guard-stopped-for-good:{label}", f"guard:{gid}", t,
                            f"load-watch guard stopped-for-good id={gid} label={label}"))
    return out


def detect_permit_kept_repeat(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """>= PERMIT_MIN permit records with decision `hold` (the approval window kept a request pending) of the same `rule` -> `permit-kept:<rule>`."""
    items = []
    for r in records.permits:
        t = parse_time(r.get("time"))
        if t is None or r.get("decision") != "hold" or now - t > window_s or t > now + SKEW_S:
            continue
        rule = safe_token(r.get("rule", ""), 40)
        agent = r.get("agent")
        agent_id = agent if isinstance(agent, str) and SAFE_ID_RE.fullmatch(agent) else "unknown"
        # identity of the request, never of the log row: the approval window writes the same pending `hold` on every watch pass (107 rows were 26 requests)
        rid = short_hash(f"{agent}|{r.get('request')}|{r.get('rule')}", 12)
        items.append((rule, Evidence(f"permit-kept:{rule}", f"permit:{rid}", t, f"permit-kept rule={rule} agent={agent_id}")))
    return [ev for grp in _group(items).values() if len(grp) >= PERMIT_MIN for ev in grp]


def detect_permit_error_repeat(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """>= PERMIT_ERROR_MIN approval-window records with decision `error` of the same `rule` inside the window -> `permit-error:<rule>`."""
    items = []
    seen_same: dict[tuple[str, str, str, str], int] = {}
    for r in records.permits:
        ts_raw = r.get("time")
        t = parse_time(ts_raw)
        if t is None or not isinstance(ts_raw, str) or r.get("decision") != "error" or now - t > window_s or t > now + SKEW_S:
            continue
        raw_rule = r.get("rule")
        rule = safe_token(raw_rule if isinstance(raw_rule, str) else "", 40)
        agent = r.get("agent")
        agent_id = agent if isinstance(agent, str) and SAFE_ID_RE.fullmatch(agent) else ""
        loc = r.get("_selfeval_loc")
        if isinstance(loc, str) and loc:
            # Stable across 8 MiB tail rollover: binds file generation (dev:ino) + absolute byte offset.
            eid = short_hash(f"{loc}|{ts_raw}|{rule}", 12)
        else:
            req = r.get("request") if isinstance(r.get("request"), str) else ""
            sig = (ts_raw, rule, agent_id, req)
            ord_n = seen_same.get(sig, 0)
            seen_same[sig] = ord_n + 1
            eid = short_hash(f"{ts_raw}|{rule}|{agent_id}|{req}|{ord_n}", 12)
        agent_txt = f" agent={agent_id}" if agent_id else ""
        items.append((rule, Evidence(f"permit-error:{rule}", f"permit-error:{eid}", t,
                                     f"permit-error id={eid} rule={rule}{agent_txt}")))
    return [ev for grp in _group(items).values() if len(grp) >= PERMIT_ERROR_MIN for ev in grp]


def detect_gh_write_failed_repeat(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """>= GHFAIL_MIN failed `gh` writes (gh-audit state `failed`) of the same `sub verb` -> `gh-write-failed:<sub>-<verb>`."""
    items = []
    for r in records.ghwrites:
        t = parse_time(r.get("time"))
        wid = r.get("id")
        if t is None or r.get("state") != "failed" or now - t > window_s or t > now + SKEW_S or not isinstance(wid, str) or not SAFE_ID_RE.fullmatch(wid):
            continue
        what = f"{safe_token(r.get('sub', ''), 16)}-{safe_token(r.get('verb', ''), 16)}"
        code = r.get("exit")
        exit_txt = f" exit={code}" if isinstance(code, int) and not isinstance(code, bool) else ""
        items.append((what, Evidence(f"gh-write-failed:{what}", f"ghwrite:{wid}", t, f"gh-write-failed id={wid}{exit_txt}")))
    return [ev for grp in _group(items).values() if len(grp) >= GHFAIL_MIN for ev in grp]


def detect_silent_success(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """Find starts without a terminal audit row and unsupported completion claims."""
    closed = {r["id"] for r in records.ghwrites if r.get("state") in ("done", "failed") and isinstance(r.get("id"), str)}
    out = list(records.completion_gaps)
    for row in records.ghwrites:
        wid = row.get("id")
        if row.get("state") != "started" or not isinstance(wid, str) or not SAFE_ID_RE.fullmatch(wid) or wid in closed:
            continue
        when = parse_time(row.get("time"))
        if when is not None and recent_completion(now, when, window_s):
            out.append(Evidence("silent-success:gh-write-unpaired-started", f"ghwrite:{wid}", when,
                                f"claim lacks evidence (gh-write-unpaired-started) id={wid}"))
    return out


def detect_cloud_inbox_unacked(records: Records, now: float) -> list[Evidence]:
    """An unacknowledged S9 cloud inbox message aged CLOUD_UNACKED_MIN_AGE_S..CLOUD_UNACKED_MAX_AGE_S -> `cloud-inbox-unacked`."""
    out: list[Evidence] = []
    for r in records.cloud_inbox:
        iid = r.get("inbox_id")
        rec_at = r.get("received_at")
        transport = r.get("transport")
        if (
            not isinstance(iid, str)
            or not CLOUD_INBOX_ID_RE.fullmatch(iid)
            or not isinstance(transport, str)
            or transport not in ALLOWED_CLOUD_TRANSPORTS
            or not isinstance(rec_at, (int, float))
            or isinstance(rec_at, bool)
        ):
            continue
        t = float(rec_at)
        if not math.isfinite(t) or t > now + SKEW_S:
            continue
        age = now - t
        if CLOUD_UNACKED_MIN_AGE_S <= age <= CLOUD_UNACKED_MAX_AGE_S:
            out.append(Evidence("cloud-inbox-unacked", f"cloud-inbox:{iid}", t,
                                f"cloud-inbox-unacked id={iid} transport={transport}"))
    return out


def detect_sign_verify_failed_repeat(records: Records, now: float, window_s: float = DAY) -> list[Evidence]:
    """>= SIGN_FAIL_MIN failed item-24 verification/approval audit events (`ok=False`) of the same `op` in window -> `sign-verify-failed:<op>`."""
    items = []
    seen_same: dict[tuple[str, str, str, str, str, str], int] = {}
    for r in records.sign_audits:
        if r.get("ok") is not False:
            continue
        ts_raw = r.get("ts")
        t = parse_time(ts_raw)
        op = r.get("op")
        if (
            t is None
            or not isinstance(ts_raw, str)
            or now - t > window_s
            or t > now + SKEW_S
            or not isinstance(op, str)
            or op not in ALLOWED_SIGN_OPS
        ):
            continue
        fc_raw = r.get("failure_class")
        fc = safe_token(fc_raw, 32) if isinstance(fc_raw, str) and fc_raw else "unknown"
        loc = r.get("_selfeval_loc")
        if isinstance(loc, str) and loc:
            # Stable across 8 MiB tail rollover: binds file generation (dev:ino) + absolute byte offset.
            fid = short_hash(f"{loc}|{ts_raw}|{op}|{fc}", 12)
        else:
            nonce = r.get("nonce") if isinstance(r.get("nonce"), str) else ""
            key_id = r.get("claimed_key_id") if isinstance(r.get("claimed_key_id"), str) else ""
            scope = r.get("receiver_scope") if isinstance(r.get("receiver_scope"), str) else ""
            sig = (ts_raw, op, fc, nonce, key_id, scope)
            ord_n = seen_same.get(sig, 0)
            seen_same[sig] = ord_n + 1
            fid = short_hash(f"{ts_raw}|{op}|{fc}|{nonce}|{key_id}|{scope}|{ord_n}", 12)
        items.append((op, Evidence(f"sign-verify-failed:{op}", f"sign-audit:{fid}", t,
                                   f"sign-verify-failed id={fid} op={op} class={fc}")))
    return [ev for grp in _group(items).values() if len(grp) >= SIGN_FAIL_MIN for ev in grp]


def detect_fleet_drift_repeat(records: Records, now: float) -> list[Evidence]:
    """Escalate one continuous episode that is still being observed after 24 hours."""
    return [Evidence(f"fleet-drift-repeat:{key}", f"{key}:{row['first_seen']}",
                     row["first_seen"] + DAY, f"{key} persisted over 24 hours")
            for key, row in records.fleet_drift.items()
            if 0 <= now - row["last_seen"] <= FLEET_MAX_GAP
            and row["last_seen"] - row["first_seen"] > DAY]


DETECTORS: tuple[tuple[str, Callable[..., list[Evidence]]], ...] = (
    ("fleet_drift_repeat", detect_fleet_drift_repeat),
    ("stall-repeat", detect_stall_repeat),
    ("blocked-repeat", detect_blocked_repeat),
    ("done-unacked", detect_done_unacked),
    ("incident-lingers", detect_incident_lingers),
    ("guard-stopped-for-good", detect_guard_stopped_for_good),
    ("permit-kept-repeat", detect_permit_kept_repeat),
    ("permit-error-repeat", detect_permit_error_repeat),
    ("gh-write-failed-repeat", detect_gh_write_failed_repeat),
    ("silent-success", detect_silent_success),
    ("cloud-inbox-unacked", detect_cloud_inbox_unacked),
    ("sign-verify-failed-repeat", detect_sign_verify_failed_repeat),
)
WINDOWED = {
    "stall-repeat",
    "blocked-repeat",
    "guard-stopped-for-good",
    "permit-kept-repeat",
    "permit-error-repeat",
    "gh-write-failed-repeat",
    "sign-verify-failed-repeat",
    "silent-success",
}     # take --since; the others have their own fixed windows


def run_detectors(records: Records, now: float, window_s: float) -> list[Evidence]:
    found: list[Evidence] = []
    for name, fn in DETECTORS:
        found.extend(fn(records, now, window_s) if name in WINDOWED else fn(records, now))
    # scrub every line and cause key once, here, so nothing downstream can emit an unscrubbed one
    return [Evidence(scrub(e.cause), scrub(e.id), e.time, scrub(e.line)) for e in found if e.time <= now + SKEW_S]


# ---------------------------------------------------------------- cause state

def empty_state() -> dict:
    return {"version": STATE_VERSION, "causes": {}}


def _valid_cause(c: Any) -> bool:
    if not isinstance(c, dict):
        return False
    for k in ("first_seen", "last_seen"):
        if time_key(c.get(k)) is None:
            return False
    if not isinstance(c.get("distinct_count"), int) or isinstance(c.get("distinct_count"), bool) or c["distinct_count"] < 0:
        return False
    if not isinstance(c.get("reported_count"), int) or isinstance(c.get("reported_count"), bool):
        return False
    lr = c.get("last_reported_at")
    if lr is not None and time_key(lr) is None:
        return False
    ev = c.get("evidence")
    if not isinstance(ev, list) or len(ev) > KEEP_EVIDENCE:
        return False
    return all(isinstance(e, dict) and isinstance(e.get("id"), str) and time_key(e.get("time")) is not None
               and isinstance(e.get("line"), str) for e in ev)


def load_state(path: Path) -> dict:
    """The cause state, or an empty one when the file does not exist. A file that exists and is not a valid state raises CorruptState."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return empty_state()
    except OSError as exc:
        raise CorruptState(f"unreadable ({errno.errorcode.get(exc.errno or 0, 'OSError')})") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise CorruptState("not valid JSON") from exc
    if not isinstance(data, dict) or data.get("version") != STATE_VERSION or not isinstance(data.get("causes"), dict):
        raise CorruptState("wrong shape or version")
    for key, c in data["causes"].items():
        if not isinstance(key, str) or not _valid_cause(c):
            raise CorruptState("a cause entry is malformed")
    return data


@contextlib.contextmanager
def locked(path: Path) -> Iterator[None]:
    """Exclusive lock on a stable sidecar inode (replacing the ledger never replaces its lock); same pattern as ade-nightly-learning."""
    with open(path.with_name(path.name + ".lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def atomic_write(path: Path, data: dict) -> None:
    fd, name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, sort_keys=True, indent=1)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _key(e: dict) -> tuple[tuple[int, int], str]:
    return (time_key(e["time"]) or (0, 0), e["id"])


def merge_evidence(cause: dict, evidence: list[Evidence]) -> int:
    """Add each piece of evidence to the cause: an id already stored is not counted again; once the list holds KEEP_EVIDENCE entries a piece
    older than the oldest kept one is not counted either; the list keeps the newest KEEP_EVIDENCE. Returns how many pieces were counted."""
    stored = {e["id"] for e in cause["evidence"]}
    counted = 0
    for ev in sorted(evidence, key=lambda e: (e.time, e.id)):
        entry = {"id": ev.id, "time": iso_us(ev.time), "line": ev.line}
        if ev.id in stored:
            continue
        if len(cause["evidence"]) >= KEEP_EVIDENCE and _key(entry) < _key(min(cause["evidence"], key=_key)):
            continue
        cause["evidence"].append(entry)
        stored.add(ev.id)
        cause["distinct_count"] += 1
        counted += 1
        if len(cause["evidence"]) > KEEP_EVIDENCE:
            oldest = min(cause["evidence"], key=_key)
            cause["evidence"].remove(oldest)
            stored.discard(oldest["id"])
    cause["evidence"].sort(key=_key)
    return counted


@dataclass
class Reported:
    cause: str
    status: str            # new | grown
    distinct_count: int
    previously_reported: int
    first_seen: str
    last_seen: str
    evidence: list[dict]


def _is_grown(cause: dict, now: float) -> bool:
    last = parse_time(cause["last_reported_at"]) if cause["last_reported_at"] else None
    return cause["distinct_count"] > cause["reported_count"] and (last is None or now - last >= GROW_AFTER_S)


def _report(name: str, cause: dict, status: str, now: float) -> Reported:
    r = Reported(name, status, cause["distinct_count"], cause["reported_count"], cause["first_seen"], cause["last_seen"], list(cause["evidence"]))
    cause["last_reported_at"] = iso(now)
    cause["reported_count"] = cause["distinct_count"]
    return r


def prune_stale_causes(
    state: dict,
    now: float,
    prune_after_s: float = PRUNE_AFTER_S,
    *,
    active: set[str] | frozenset[str] = frozenset(),
) -> list[str]:
    """Remove causes that did not fire in this run, have no unreported growth, and have been quiet for at least `prune_after_s`."""
    pruned: list[str] = []
    causes = state.get("causes")
    if not isinstance(causes, dict):
        return pruned
    for name in sorted(list(causes)):
        if name in active:
            continue
        cause = causes[name]
        if cause.get("distinct_count", 0) > cause.get("reported_count", 0):
            continue
        last_seen = parse_time(cause.get("last_seen"))
        if last_seen is not None and now - last_seen >= prune_after_s:
            del causes[name]
            pruned.append(name)
    return pruned


def apply_evidence(
    state: dict,
    found: list[Evidence],
    now: float,
    *,
    prune_after_s: float | None = PRUNE_AFTER_S,
) -> list[Reported]:
    """Fold this run's evidence into `state` (mutates it) and return the causes to report: new (never seen) or grown (distinct_count rose since the
    last report AND that report is at least GROW_AFTER_S old). Reporting records the time and the count it reported. A cause that grew inside the
    24 h gate and has stopped firing is still reported once the gate has passed (it is checked against the whole state, not only this run's evidence).
    Quiet causes with no unreported growth older than `prune_after_s` are pruned after growth checks."""
    by_cause: dict[str, list[Evidence]] = {}
    for ev in found:
        by_cause.setdefault(ev.cause, []).append(ev)
    reports: list[Reported] = []
    for name in sorted(by_cause):
        cause = state["causes"].get(name)
        is_new = cause is None
        if is_new:
            cause = {"first_seen": iso(now), "last_seen": iso(now), "distinct_count": 0, "reported_count": 0,
                     "last_reported_at": None, "evidence": []}
            state["causes"][name] = cause
        merge_evidence(cause, by_cause[name])
        cause["last_seen"] = iso(now)
        if is_new:
            reports.append(_report(name, cause, "new", now))
        elif _is_grown(cause, now):
            reports.append(_report(name, cause, "grown", now))
    for name in sorted(state["causes"]):
        if name not in by_cause and _is_grown(state["causes"][name], now):
            reports.append(_report(name, state["causes"][name], "grown", now))
    if prune_after_s is not None:
        prune_stale_causes(state, now, prune_after_s, active=frozenset(by_cause))
    return sorted(reports, key=lambda r: r.cause)


# ---------------------------------------------------------------- output

def render_text(
    reports: list[Reported],
    statuses: list[SourceStatus],
    window_h: float,
    dry_run: bool,
    pruned: list[str] | None = None,
) -> str:
    lines = [f"ade-selfeval: {len(reports)} new or grown cause(s) (window {window_h:g}h{', dry run: state not updated' if dry_run else ''})"]
    for r in reports:
        extra = f", was {r.previously_reported}" if r.status == "grown" else ""
        lines.append(f"  {r.status.upper():5} {scrub(r.cause)}  distinct={r.distinct_count}{extra}  first={r.first_seen}  last={r.last_seen}")
        for e in r.evidence[-3:]:
            lines.append(f"        {scrub(e['time'])} {scrub(e['line'])}")
    for c in pruned or ():
        lines.append(f"  PRUNED {scrub(c)}")
    for s in statuses:
        if s.state == "unreadable":
            lines.append(f"  SOURCE UNREADABLE: {scrub(s.name)} ({scrub(s.detail)}) {scrub(s.path)}")
        elif s.state == "ok" and s.detail:
            lines.append(f"  SOURCE NOTE: {scrub(s.name)} ({scrub(s.detail)}) {scrub(s.path)}")
    return "\n".join(lines)


def render_json(
    reports: list[Reported],
    statuses: list[SourceStatus],
    window_h: float,
    dry_run: bool,
    exit_code: int,
    pruned: list[str] | None = None,
) -> str:
    payload = {
        "tool": "ade-selfeval", "window_hours": window_h, "dry_run": dry_run, "exit": exit_code,
        "causes": [{"cause": scrub(r.cause), "status": r.status, "distinct_count": r.distinct_count,
                    "previously_reported": r.previously_reported, "first_seen": r.first_seen, "last_seen": r.last_seen,
                    "evidence": [{"id": scrub(e["id"]), "time": e["time"], "line": scrub(e["line"])} for e in r.evidence[-3:]]}
                   for r in reports],
        "pruned": [scrub(c) for c in (pruned or ())],
        "sources": [s.as_dict() for s in statuses],
    }
    return json.dumps(payload, indent=1, sort_keys=True)


# ---------------------------------------------------------------- CLI

def parse_duration(text: str, flag: str = "--since") -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([mhd]?)", text.strip())
    if not m:
        raise SelfevalError(f"{flag}: expected a positive number with optional m/h/d suffix, got {text!r}")
    n = float(m.group(1))
    if not math.isfinite(n) or n <= 0:
        raise SelfevalError(f"{flag}: expected a positive number with optional m/h/d suffix, got {text!r}")
    hours = {"m": n / 60.0, "h": n, "d": n * 24.0, "": n}[m.group(2)]
    if not math.isfinite(hours) or hours <= 0:
        raise SelfevalError(f"{flag}: expected a positive number with optional m/h/d suffix, got {text!r}")
    return hours


def parse_since(text: str) -> float:
    return parse_duration(text, "--since")


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:               # argparse would print usage and exit 2 itself; main() reports it as a usage error
        raise SelfevalError(message)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="ade-selfeval", description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--home", type=Path, default=None, help="home directory holding .local/state (default: the real one; tests pass a fake)")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    ap.add_argument("--since", default="24h", help="evidence window for the windowed detectors, e.g. 24h, 90m, 2d (default 24h)")
    ap.add_argument("--prune-after", default="30d", help="prune quiet causes after this long, e.g. 30d, 14d (default 30d)")
    ap.add_argument("--dry-run", action="store_true", help="report without creating or updating the cause state")
    return ap


def _main(argv: list[str] | None, now: float | None) -> int:
    try:
        args = build_parser().parse_args(argv)
        window_h = parse_since(args.since)
        prune_h = parse_duration(args.prune_after, "--prune-after")
    except SelfevalError as exc:
        print(f"ade-selfeval: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except SystemExit as exc:                          # --help
        return int(exc.code or 0)
    home = Path(args.home) if args.home else Path.home()
    now = time.time() if now is None else now
    window_s = window_h * 3600.0
    prune_s = prune_h * 3600.0
    state_path = home / ".local/state/djbclark-ade/selfeval/causes.json"

    try:
        state = load_state(state_path)                  # a corrupt state is found before any scan work and never written (exit 3)
    except CorruptState as exc:
        print(f"ade-selfeval: {state_path} is corrupt ({exc}); left untouched, fix or move it by hand", file=sys.stderr)
        return EXIT_SOURCE

    records = load_records(home, now, window_s)
    found = run_detectors(records, now, window_s)

    unreadable = any(s.state == "unreadable" for s in records.statuses)
    effective_prune_s = None if unreadable else prune_s  # degraded scan cannot prove a cause stopped firing

    def emit(reports: list[Reported], pruned: list[str]) -> int:
        code = EXIT_SOURCE if unreadable else (EXIT_REPORTED if reports else EXIT_OK)
        text = (render_json(reports, records.statuses, window_h, args.dry_run, code, pruned) if args.json
                else render_text(reports, records.statuses, window_h, args.dry_run, pruned))
        sys.stdout.write(text + "\n")
        sys.stdout.flush()                              # the report is out before it is recorded as reported: a failed write must not silence a cause
        return code

    if args.dry_run:
        before_keys = set(state["causes"])
        reports = apply_evidence(state, found, now, prune_after_s=effective_prune_s)  # in memory only: nothing is created or written
        return emit(reports, sorted(before_keys - set(state["causes"])))
    state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(state_path.parent, 0o700)
    with locked(state_path):
        try:
            state = load_state(state_path)
        except CorruptState as exc:
            print(f"ade-selfeval: {state_path} is corrupt ({exc}); left untouched", file=sys.stderr)
            return EXIT_SOURCE
        before_keys = set(state["causes"])
        reports = apply_evidence(state, found, now, prune_after_s=effective_prune_s)
        pruned = sorted(before_keys - set(state["causes"]))
        code = emit(reports, pruned)                    # an exception here leaves causes.json as it was
        atomic_write(state_path, state)
    return code


def main(argv: list[str] | None = None, *, now: float | None = None) -> int:
    """Exit 0/1/2/3. A crash is never exit 1 (that means "causes reported"): any failure reaching here exits 3 with only its type and errno."""
    try:
        return _main(argv, now)
    except Exception as exc:                            # noqa: BLE001 - a scheduler must not read a crash as "reported"
        err = errno.errorcode.get(getattr(exc, "errno", None) or 0, "")
        print(f"ade-selfeval: failed ({type(exc).__name__}{' ' + err if err else ''}); nothing further was written", file=sys.stderr)
        return EXIT_SOURCE


if __name__ == "__main__":
    sys.exit(main())
