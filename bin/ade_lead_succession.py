"""Lead succession, read from `ade-self-session`'s own handoff records (2026-11-14).

An acknowledged self-handoff replaces the lead: the predecessor is archived and a new agent id carries on. Tools that pinned
the old id (ade-worker-run's window records and `ade.lead` labels, a scheduled `ade-net-resume --lead ID`, ade-auto-permit,
fable-wait) must follow the replacement without a hand step. The durable ledger already exists: `ade-self-session finish`
leaves `handoff-<predecessor>.json` in its state directory with `status: archived` once the predecessor is confirmed
archived, `successor` and `ack.agent_id` (the successor's acknowledgement, copied from the record: a consistency check only; the proof
of a completed handoff is `status: archived`, which only `finish` sets after an archive readback). This module only READS those records.
It never writes one and never calls paseo.

A link `predecessor -> successor` counts only when the record is a completed handoff of that daemon home: kind `handoff`,
`predecessor` equal to the file's own id, `home` equal to this daemon's PASEO_HOME, `status` exactly `archived`, a UUID
`successor` different from the predecessor, and `ack.agent_id` equal to that successor. Anything else (a handoff still
awaiting its acknowledgement, an `archive-unknown` one, a record of another home, a corrupt or oversized file, a symlink)
is no link, so the chain stops there and the callers keep their old refusals (`successor_of(..., statuses=ACKNOWLEDGED)` reads
an `acknowledged` record, or an `archive-unknown` one whose `native_error` is a waiting code, the same strict way and only while
fresh; only `ade_send_guard` uses it, rq-38). A cycle is a
SuccessionError, never an endless loop (every consumer reports it; none silently falls back to the old id).
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import time

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
RECORD_RE = re.compile(r"handoff-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.json")
MAX_RECORD_BYTES = 262144  # ade_self_session reads its own records with the same limit
# `paseo ls --label ade.lead=<id>` costs one CLI call per id: only this many nearest predecessors are queried that way (a
# worker of a lead eight handoffs back is long gone). Registries and ownership checks use the whole lineage (file reads only).
RECENT_PREDECESSORS = 8


class SuccessionError(Exception):
    """A cycle: the ledger is inconsistent, so nothing is resolved from it."""



def _coord():
    """Load only our trusted absolute sibling; valid after temporary -I paths restore."""
    import importlib.util
    import sys
    path = Path(__file__).resolve().with_name("ade_coord.py")
    name = "ade_coord"
    found = sys.modules.get(name)
    if found is not None and Path(found.__file__).resolve() == path:
        return found
    key = name if found is None else "_ade_coord_" + str(path)
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(key, None)
        raise
    return module


def default_state_dir(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("ADE_SELF_SESSION_STATE") or Path.home() / ".local/state/djbclark-ade/self-session")


def default_home(env=None) -> Path:
    env = os.environ if env is None else env
    return Path(env.get("PASEO_HOME") or Path.home() / ".paseo")


def _read_record(path: Path) -> dict | None:
    """The JSON object in a regular, small file, else None (missing, a symlink, oversized, unreadable, not an object)."""
    # Same discipline as ade_self_session.read_regular: no symlink, no FIFO wait, a bounded read of a regular file.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            # B1 (lead review of #669): only our own, not group/world-writable files count (planted records widen scopes)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
                return None
            raw = os.read(fd, MAX_RECORD_BYTES + 1)
        finally:
            os.close(fd)
        if len(raw) > MAX_RECORD_BYTES:
            return None
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
        return None
    return data if isinstance(data, dict) else None


COMPLETED = ("archived",)  # a finished handoff: the only status every consumer but the send guard follows
# The successor attested, the predecessor not yet archived (rq-38: peers must stop waking it). `finish` saves `archive-unknown`
# before every `agent archive` call and keeps it after Paseo refuses with AGENT_RUNNING, so that status counts too, but only
# with a waiting `native_error` (see _ack_is_fresh): a crashed archive with no recorded reason has an unknown outcome.
ACKNOWLEDGED = ("acknowledged", "archive-unknown")
# An `acknowledged` record is only a link while it can still be about to finish: `finish` waits at most 25 min for an idle
# predecessor, so the window is generous at one hour. Past it (or after any recorded failure but a wait) the handoff is taken as
# abandoned and the predecessor is the real lead again: no command ends an `acknowledged` record, so age is the only ending.
ACK_WINDOW_SECONDS = 3600.0
ACK_CLOCK_SKEW = 300.0  # a stamp this far in the future is not believed
ACK_WAIT_CODES = ("PREDECESSOR_NOT_IDLE", "AGENT_RUNNING")  # the `native_error` codes of a `finish` that is just waiting


def _ack_is_fresh(record: dict) -> bool:
    """An `acknowledged` (or `archive-unknown` refused for waiting) record counts as a handoff in progress: `acknowledged_at` (written by `accept`) is a recent UTC stamp and
    `finish` has recorded no failure other than waiting for the predecessor. A record without the stamp is no link."""
    stamp = record.get("acknowledged_at")
    if not isinstance(stamp, str):
        return False
    try:
        at = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return False
    age = time.time() - at
    if age > ACK_WINDOW_SECONDS or age < -ACK_CLOCK_SKEW:
        return False
    error = record.get("native_error")
    if error is None:
        return record.get("status") == "acknowledged"  # `archive-unknown` without a recorded reason: unknown outcome, no link
    return isinstance(error, dict) and error.get("code") in ACK_WAIT_CODES


def _link(record: dict | None, predecessor: str, home: Path, statuses: tuple = COMPLETED) -> str | None:
    """The successor id when `record` is a handoff of `predecessor` on this home in one of `statuses` (default: completed)."""
    if not record:
        return None
    successor = record.get("successor")
    ack = record.get("ack")
    raw_home = record.get("home")
    if not isinstance(raw_home, str) or not os.path.isabs(raw_home):  # ade-self-session writes an absolute resolved path
        return None
    try:
        same_home = Path(raw_home).resolve() == home.resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if (record.get("kind") != "handoff" or record.get("predecessor") != predecessor or not same_home
            or record.get("status") not in statuses or not isinstance(successor, str) or not UUID_RE.fullmatch(successor)
            or successor == predecessor or not isinstance(ack, dict) or ack.get("agent_id") != successor):
        return None
    if record.get("status") != "archived" and not _ack_is_fresh(record):  # an unfinished handoff must still be current
        return None
    return successor


def successor_of(lead: str, state_dir: Path | None = None, home: Path | None = None,
                 statuses: tuple = COMPLETED) -> str | None:
    """The agent that replaced `lead` through a completed self-handoff, or None. `statuses=ACKNOWLEDGED` asks about a handoff
    the successor accepted but whose predecessor `finish` has not archived yet (only ade_send_guard asks that)."""
    if not UUID_RE.fullmatch(lead):
        return None
    state = state_dir or default_state_dir()
    return _link(_read_record(state / f"handoff-{lead}.json"), lead, home or default_home(), statuses)


def acknowledged_predecessors(lead: str, state_dir: Path | None = None, home: Path | None = None) -> list[str]:
    """Agents whose FRESH acknowledged self-handoff (`ACKNOWLEDGED`, `_ack_is_fresh`) names `lead` as the successor, sorted.
    Only a link to `lead` itself: a record naming another agent, a stale or failed one, or a completed one (that is `predecessors`)
    is not listed. The caller still decides whether the predecessor has stopped acting (bin/ade-worker-run window adoption, hf-38c)."""
    state = state_dir or default_state_dir()
    home = home or default_home()
    try:
        names = sorted(p.name for p in state.iterdir())
    except OSError:
        return []
    out = []
    for name in names:
        m = RECORD_RE.fullmatch(name)
        if m and _link(_read_record(state / name), m.group(1), home, ACKNOWLEDGED) == lead:
            out.append(m.group(1))
    return out


def chain(lead: str, state_dir: Path | None = None, home: Path | None = None) -> list[str]:
    """[lead, its successor, that one's successor, ...] up to the agent no completed handoff replaces."""
    out = [lead]
    while True:
        nxt = successor_of(out[-1], state_dir, home)
        if nxt is None:
            return out
        if nxt in out:
            raise SuccessionError(f"lead succession from {lead} is cyclic")
        out.append(nxt)


def effective_lead(lead: str, state_dir: Path | None = None, home: Path | None = None) -> str:
    """The current holder of `lead`'s role: the end of its chain (`lead` itself when it was never replaced)."""
    current_role = _coord().current_role
    enrolled = current_role(lead)
    return enrolled if enrolled is not None else chain(lead, state_dir, home)[-1]


def _label_dict(value):
    """A registered host is remote input: labels that are not a mapping read as none (never an AttributeError)."""
    return value if isinstance(value, dict) else {}


def _registered_successor(row, fleet):
    """Only native retirement plus corroborated lineage can replace a remote ID."""
    labels = _label_dict(row.get("Labels"))
    ident, server = row["Id"], row["ServerId"]
    target = labels.get("ade.retired_to")
    if str(labels.get("ade.retired", "")).lower() in {"1", "true", "yes"}:
        if not isinstance(target, str) or not UUID_RE.fullmatch(target) or target == ident:
            raise SuccessionError("registered host retirement is missing its successor identity")
        successor = fleet.inspect(target, server)
        next_labels = _label_dict(successor.get("Labels"))
        if (next_labels.get("ade.predecessor") == ident
                and next_labels.get("ade.chain") == (labels.get("ade.chain") or ident)):
            return successor
        raise SuccessionError("registered host retirement labels disagree")

    if row.get("Archived") is not True:
        return None
    provenance = f"{server}:{ident}"
    matches = [
        candidate for candidate in fleet.agents(include_archived=True)
        if candidate.get("serverId") != server
        and _label_dict(candidate.get("labels")).get("ade.transferred_from") == provenance
    ]
    if len(matches) > 1:
        raise SuccessionError("multiple registered agents claim the same transfer provenance")
    if matches:
        return fleet.inspect(matches[0]["id"], matches[0]["serverId"])
    return None


def registered_lead(lead, fleet, state_dir=None, home=None, *, allow_draining=False):
    """Resolve exact addresses through local records and daemon-observed succession."""
    seen = set()
    row = None
    while lead not in seen:
        seen.add(lead)
        owner = _coord().message_owner_address(lead, allow_draining=allow_draining)
        if owner is not None:
            return fleet.inspect(owner["agent"], owner["server"])
        successor = successor_of(lead, state_dir, home)
        if successor is not None:
            lead, row = successor, None
            continue
        successor = successor_of(lead, state_dir, home, statuses=ACKNOWLEDGED)
        if successor is not None:
            try:
                pending = fleet.inspect(successor)
            except LookupError:
                pending = None
            if pending is not None and pending.get("Archived") is False:
                lead, row = successor, pending
                continue
        row = row if row is not None else fleet.inspect(lead)
        next_row = _registered_successor(row, fleet)
        if next_row is None:
            return row
        lead, row = next_row["Id"], next_row
    raise SuccessionError("registered-host lead succession is cyclic")


def predecessors_by_distance(lead: str, state_dir: Path | None = None, home: Path | None = None) -> list[str]:
    """Every archived agent whose completed-handoff chain ends at `lead` (not `lead` itself), nearest handoff first. A chain
    that comes back to `lead` is a cycle: SuccessionError."""
    state = state_dir or default_state_dir()
    home = home or default_home()
    by_successor: dict[str, set[str]] = {}
    try:
        names = sorted(p.name for p in state.iterdir())
    except OSError:
        return []
    for name in names:
        m = RECORD_RE.fullmatch(name)
        if m:
            nxt = _link(_read_record(state / name), m.group(1), home)
            if nxt:
                by_successor.setdefault(nxt, set()).add(m.group(1))
    found: list[str] = []
    level = [lead]
    while level:
        nxt_level: list[str] = []
        for cur in level:
            for pred in sorted(by_successor.get(cur, ())):
                if pred == lead:
                    raise SuccessionError(f"lead succession reaches {lead} again: the ledger is cyclic")
                if pred not in found:
                    found.append(pred)
                    nxt_level.append(pred)
        level = nxt_level
    return found


def predecessors(lead: str, state_dir: Path | None = None, home: Path | None = None) -> set[str]:
    return set(predecessors_by_distance(lead, state_dir, home))


def lineage(lead: str, state_dir: Path | None = None, home: Path | None = None) -> set[str]:
    """`lead` plus every archived predecessor it inherits from: the ids whose registries, labels and windows are `lead`'s."""
    return {lead} | predecessors(lead, state_dir, home)


def recent_lineage(lead: str, state_dir: Path | None = None, home: Path | None = None,
                   limit: int = RECENT_PREDECESSORS) -> list[str]:
    """`lead` and its `limit` nearest predecessors: the ids worth one `paseo ls --label` call each."""
    return [lead, *predecessors_by_distance(lead, state_dir, home)[:limit]]
