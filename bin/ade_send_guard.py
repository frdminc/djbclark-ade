"""Never resurrect an archived agent by messaging it (ls-02, 2026-11-14).

Paseo un-archives and runs an archived agent that is sent a message (2026-11-14: the ex-lead 994234ba came back running,
`Archived=false`, after a message reached it, and could act as a stale lead). `ade-self-session finish` archives a handed-off
agent and leaves `handoff-<predecessor>.json`; `ade_lead_succession` reads those records. This module decides, for one send
target, what a sender should do instead:

  pass      the target is live (or unknown to Paseo, which then reports it): send as asked.
  redirect  a completed self-handoff replaced the target: send to the current holder of its role instead. Applies even when
            the old agent is already running again (`Archived=false`): the chain says it was replaced.
            An `acknowledged` handoff (the successor attested, `finish` has not archived the predecessor yet) redirects too
            (rq-38, 2026-11-15: five done notices to the acknowledged 6621fe2b stretched `finish`'s idle wait ~15 min), but only to
            a successor (and the holder of its role) Paseo knows and reports `Archived: false`, and only while the record is fresh
            (`ade_lead_succession.ACK_WINDOW_SECONDS` after `accept`, no `finish` failure but waiting); otherwise the hop is
            ignored and the target passes as before.
  refuse    the target is archived and nothing replaced it, or its succession ledger is cyclic, or the successor itself is
            archived: nothing is sent. A plain archived target (no handoff replaced it) passes in two cases only: (1) the SENDER
            OWNS it, `owner_proof` below (operator ruling 2026-11-21: agents may un-archive their own archived workers without
            asking the operator when resuming one with its context is cheaper than a fresh one; the launcher is the lead; fail
            closed; the use is logged, `log_resume`), or (2) `allow_archived` (operator override, deliberate resume of any
            archived agent) is True or equals that agent's full id. Neither ever overrides a redirect or a cycle. `allow_replaced` (operator override, ADE_ALLOW_REPLACED_SEND, 2026-11-14) turns a redirect
            into `pass` only when it equals the target's full id, the target is live (`Archived` is False, so the send cannot
            un-archive it) and its succession chain is sound; the decision then carries `replaced_by` and `guard()` logs the use.

`inspect` is injected: `inspect(id_or_name) -> {"Id": ..., "Archived": bool, ...}`, raising LookupError when Paseo does not
know the agent and anything else (OSError, ValueError, ...) when it cannot answer. A Paseo outage fails OPEN (`pass`): a
guard that blocks every message during a daemon restart would be worse than the bug (the send itself fails then).
Read-only: this module never writes a record and never sends.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import threading
import uuid
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ade_lead_of as lead_of  # noqa: E402
import ade_lead_succession as succ  # noqa: E402
import ade_paseo_client as paseo_client  # noqa: E402

PASS, REDIRECT, REFUSE = "pass", "redirect", "refuse"
ALLOW_ENV = "ADE_ALLOW_ARCHIVED_SEND"  # =<the agent's full id> in a command's environment: one deliberate resume of it
ALLOW_REPLACED_ENV = "ADE_ALLOW_REPLACED_SEND"  # =<a live, replaced agent's full id>: send to it anyway, not to its successor
SENDER_ENV = "PASEO_AGENT_ID"  # the sender: ownership of an archived worker is judged against this agent and its lineage
LOG_ENV = "ADE_SEND_GUARD_LOG"  # where overrides are logged (default DEFAULT_LOG under the home directory)
DEFAULT_LOG = Path(".local/state/djbclark-ade/send-guard-overrides.jsonl")
EXIT_REFUSED = 4  # the ADE report class for "blocked"
EXIT_REDIRECT = 3  # send to the decision's target, not to the one asked for
MAX_PARENT_HOPS = 8  # a worker's worker's worker ...: further up is no proof
REGISTERED_SEND_HINT = "use ade-send-registered FULL-UUID --prompt TEXT (or ~/src/djbclark-ade/bin/ade-send-registered)"
SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
HOST_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\Z")
_UNRESOLVED_HOSTS = frozenset({"local", "localhost"})


def _valid_host_label(value, *, server_id: str | None = None) -> str | None:
    """Return a validated short lowercase host label, rejecting control chars, whitespace, and unresolved placeholders."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or (server_id and cleaned == server_id) or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in cleaned):
        return None
    short = cleaned.split(".", 1)[0].lower()
    if short in _UNRESOLVED_HOSTS or not HOST_LABEL_RE.fullmatch(short):
        return None
    return short


def format_target_location(host: str | None = None, server_id: str | None = None) -> str:
    """Format verified target host and/or serverId for human-readable guard output."""
    clean_sid = server_id.strip() if isinstance(server_id, str) and SERVER_ID_RE.fullmatch(server_id.strip()) else None
    clean_host = _valid_host_label(host, server_id=clean_sid)
    if clean_host and clean_sid:
        return f"{clean_host} ({clean_sid})"
    return clean_host or clean_sid or ""


def _resolve_host_and_server(
    server_id: str | None = None,
    *,
    explicit_host: str | None = None,
    is_local: bool = False,
    fleet=None,
    env=None,
    home: Path | None = None,
    remote_host: str | None = None,
) -> tuple[str | None, str | None]:
    """Resolve verified `(host, server_id)` without fabricating hostnames from untrusted text."""
    env_map = os.environ if env is None else env
    sid = server_id.strip() if isinstance(server_id, str) and server_id.strip() else None
    if sid is not None and not SERVER_ID_RE.fullmatch(sid):
        sid = None
    cfg = None
    try:
        cfg = lead_of._load_fleet_config_for_env(env_map)
    except Exception:  # noqa: BLE001
        cfg = None

    local_sid = _local_server_id(env_map, home=home)
    if sid is None and is_local:
        fleet_local = getattr(fleet, "local_server", None) if fleet is not None else None
        if isinstance(fleet_local, str) and SERVER_ID_RE.fullmatch(fleet_local):
            sid = fleet_local
        elif local_sid is not None:
            sid = local_sid
        elif cfg is not None:
            try:
                detected = cfg.detect_local_host(environ=dict(env_map))
                hcfg = cfg.host_by_name(detected) if detected else None
                if hcfg and isinstance(hcfg.server_id, str) and SERVER_ID_RE.fullmatch(hcfg.server_id):
                    sid = hcfg.server_id
            except Exception:  # noqa: BLE001
                pass

    host: str | None = None
    if sid is not None and cfg is not None:
        try:
            hcfg = cfg.host_by_server_id(sid)
            if hcfg and isinstance(hcfg.name, str):
                host = _valid_host_label(hcfg.name, server_id=sid)
        except Exception:  # noqa: BLE001
            pass
    if host is None and sid is not None and fleet is not None:
        host_name_fn = getattr(fleet, "host_name", None)
        if callable(host_name_fn):
            try:
                host = _valid_host_label(host_name_fn(sid), server_id=sid)
            except Exception:  # noqa: BLE001
                pass
    if host is None and isinstance(explicit_host, str):
        host = _valid_host_label(explicit_host, server_id=sid)
    _ = remote_host  # unverified caller endpoint must never be promoted into a fleet host name without a mapped ServerId
    local_match = is_local or (
        sid is not None and (
            (fleet is not None and getattr(fleet, "local_server", None) == sid)
            or (local_sid is not None and sid == local_sid)
        )
    )
    if host is None and local_match:
        for key in ("ADE_LOCAL_HOST", "ADE_FLEET_LOCAL_HOST"):
            cand = _valid_host_label(env_map.get(key), server_id=sid)
            if cand:
                host = cand
                break
        if host is None and cfg is not None:
            try:
                host = _valid_host_label(cfg.detect_local_host(environ=dict(env_map)), server_id=sid)
            except Exception:  # noqa: BLE001
                pass
        if host is None:
            try:
                host = _valid_host_label(lead_of.local_host_name(), server_id=sid)
            except Exception:  # noqa: BLE001
                pass
    return host, sid


@dataclass(frozen=True)
class Decision:
    action: str
    target: str  # the id to send to (the original target for pass and refuse)
    reason: str = ""
    replaced_by: str = ""  # set on a `pass` that ignored a redirect (ADE_ALLOW_REPLACED_SEND): the successor it skipped
    resumed: str = ""  # set on a `pass` that un-archives the sender's OWN worker: "owner"
    proof: str = ""  # with resumed == "owner": the evidence (`label:ade.lead=<id>` or `parent:<id>`)
    target_server_id: str | None = None  # Phase 2D: cross-host successor server_id for `--host` rewrite
    final: bool = False  # on a `refuse`: permanent (an archived agent no handoff replaced), not a transient fail-closed deferral
    transient: bool = False  # on a `refuse`: genuine transient daemon/authority/unverifiable outage, safe to retry
    target_endpoint: str | None = None  # verified legacy CLI endpoint
    target_via_registry: bool = False  # use native --server routing to the verified target_server_id
    server_id: str | None = None  # resolved registered-host route, never an address inferred from the caller text
    host: str | None = None  # verified short host label where the target agent was found
    check_registered: bool = False  # local evidence cannot rule out a registered successor
    target_route_resolved: bool = False  # fleet or transfer redirect explicitly resolved the destination route (even when local)

    def as_dict(self) -> dict:
        out = {"action": self.action, "target": self.target, "reason": self.reason}
        if self.target_server_id:
            out["target_server_id"] = self.target_server_id
        if self.target_endpoint:
            out["target_endpoint"] = self.target_endpoint
        if self.target_via_registry:
            out["target_via_registry"] = True
        if self.server_id:
            out["server_id"] = self.server_id
        if self.host:
            out["host"] = self.host
        return out


def _fleet_successor_refusal(rec, succ_id, where="") -> Decision | None:
    """The one live-successor check both fleet-redirect verification routes share (the CLI route `_verify_fleet_redirect` and the
    registered-host route `_registered_fence`): the record is the exact successor, it exists, and it is not archived (a redirected
    send would un-archive and run it, ls-02). Returns a REFUSE, or None when the successor is live."""
    if rec is None:
        return Decision(REFUSE, succ_id, f"fleet redirect successor {succ_id} is unknown{where}; refusing fail-closed")
    if rec.get("Archived") is not False:
        return Decision(REFUSE, succ_id, f"fleet redirect successor {succ_id}{where} is archived (or Archived unreadable): "
                        "a redirected send would un-archive and run it (ls-02)")
    if rec.get("Id") != succ_id:
        return Decision(REFUSE, succ_id, "Paseo returned a different fleet redirect successor")
    return None


def _registered_fence(target, fleet, *, env, home, leads):
    """Phase 2D fleet-lead fence for the registered-host path. It reuses the helpers `guard()` runs first: a transferring
    lead is refused; a predecessor is redirected to its owner only after the owner is verified live (`Archived is False`)
    on the exact server through `fleet.inspect` (fail closed). Returns a final Decision, or None to go on."""
    fence = _check_fleet_lead_fence(target, env=env, home=home, fleet_leads=leads)
    if fence is None or fence.action != REDIRECT:
        return fence
    srv = fence.target_server_id
    if srv is not None and not SERVER_ID_RE.fullmatch(srv):
        return Decision(REFUSE, fence.target, f"invalid cross-host target_server_id {srv!r}")
    try:
        info = fleet.inspect(fence.target, srv)
    except LookupError:
        return Decision(REFUSE, fence.target,
                        f"fleet redirect successor {fence.target} is unknown on the registered hosts; refusing fail-closed")
    except (paseo_client.DaemonError, OSError) as exc:
        return Decision(REFUSE, fence.target,
                        f"cannot verify fleet redirect successor {fence.target} ({type(exc).__name__}); refusing fail-closed")
    refused = _fleet_successor_refusal(info, fence.target, f" on {info.get('ServerId')!r}")
    if refused is not None:
        return refused
    again = _check_fleet_lead_fence(fence.target, env=env, home=home, fleet_leads=leads)
    if again is not None:
        return Decision(REFUSE, fence.target, f"fleet redirect successor {fence.target} is itself fenced ({again.reason}); "
                        "refusing a chained redirect")
    host, sid = _resolve_host_and_server(
        info["ServerId"], explicit_host=fence.host, fleet=fleet, env=env, home=home,
    )
    return Decision(REDIRECT, fence.target, fence.reason, server_id=sid or info["ServerId"], host=host)


def guard_registered(target, fleet, *, state_dir=None, home=None, env=None, fleet_leads=None):
    """Strict, host-qualified decision for a fleet send. Never resumes an archive. Runs the fleet-lead fence first, as
    `guard()` does: an unreadable lead authority refuses, a transferring lead refuses, a predecessor redirects to its
    verified successor."""
    env = os.environ if env is None else env
    if fleet_leads is None:
        leads, leads_err = _read_fleet_leads(env, home=home)
        if leads_err is not None:
            return Decision(
                REFUSE,
                target,
                f"fleet lead authority unavailable ({leads_err}); refusing send fail-closed",
                final=False,
                transient=True,
            )
    else:
        leads = fleet_leads
    fenced = _registered_fence(target, fleet, env=env, home=home, leads=leads)
    if fenced is not None:
        return fenced
    try:
        info = succ.registered_lead(target, fleet, state_dir, home, allow_draining=True)
    except LookupError:
        return Decision(REFUSE, target, "agent or its successor not found on the reachable registered hosts")
    except (succ.SuccessionError, _coord().CoordinationError, paseo_client.DaemonError, OSError) as exc:
        return Decision(REFUSE, target, f"registered-host recipient could not be verified: {exc}")
    if info.get("Archived") is not False:
        return Decision(REFUSE, target, "resolved agent is archived; no verified live successor")
    resolved = info["Id"]
    if resolved != target:
        late = _check_fleet_lead_fence(resolved, env=env, home=home, fleet_leads=leads)
        if late is not None:
            return Decision(REFUSE, resolved, f"resolved successor {resolved} is itself fenced ({late.reason}); refusing")
    host, sid = _resolve_host_and_server(info["ServerId"], fleet=fleet, env=env, home=home)
    return Decision(PASS if resolved == target else REDIRECT, resolved, server_id=sid or info["ServerId"], host=host)


def send_registered(fleet, decision, prompt, *, sender, message_id):
    """Submit one guarded prompt over the exact resolved server, without write retries."""
    if decision.action == REFUSE or decision.server_id is None:
        raise ValueError(decision.reason or "send needs a verified registered-host route")
    if decision.target == sender:
        raise ValueError("refusing a send to the caller itself")
    if fleet.inspect(sender, fleet.local_server).get("Archived") is not False:
        raise ValueError("sender must be an unarchived agent on the local daemon")
    with fleet.connect(decision.server_id) as ws:
        current = ws.fetch_agent(decision.target)
        if current.get("id") != decision.target or current.get("archivedAt"):
            raise ValueError("recipient changed or was archived before dispatch")
        receipt = ws.send_agent_message(
            decision.target, prompt, sender=sender, sender_server=fleet.local_server, message_id=message_id,
        )
    out = {
        "status": receipt.get("deliveryStatus") or "sent", "agent_id": decision.target,
        "server_id": decision.server_id, "message_id": message_id,
    }
    host = _valid_host_label(decision.host, server_id=decision.server_id)
    if host is None:
        host, _ = _resolve_host_and_server(
            decision.server_id, fleet=fleet, is_local=(decision.server_id == fleet.local_server),
        )
    if host:
        out["host"] = host
    return out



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


def _record(inspect, ident: str) -> dict | None:
    """The inspect record for `ident`, None when Paseo does not know it. Other failures propagate (caller fails open)."""
    try:
        data = inspect(ident)
    except LookupError:
        return None
    return data if isinstance(data, dict) else None


def _cached(inspect):
    """`inspect` memoised for one decision (sr-43 e): the target, the successor and the chain end are each read once.
    A not-found answer (LookupError) is cached too; any other failure is not, so it still fails open each time."""
    seen: dict = {}

    def cached(ident: str):
        if ident not in seen:
            try:
                seen[ident] = inspect(ident)
            except LookupError:
                seen[ident] = LookupError(ident)
        if isinstance(seen[ident], LookupError):
            raise seen[ident]
        return seen[ident]
    return cached


def _follow(ident: str, inspect, state_dir: Path | None, home: Path | None) -> str:
    """The current holder of `ident`'s role: the end of its completed chain, then across `acknowledged` hops (each only to a
    successor that is live, so a crashed successor never leaves the predecessor unreachable), then that agent's completed chain."""
    current = succ.effective_lead(ident, state_dir, home)
    seen = {ident, current}
    while True:
        nxt = succ.successor_of(current, state_dir, home, statuses=succ.ACKNOWLEDGED)
        if nxt is None:
            return current
        try:
            live = _record(inspect, nxt)
        except Exception:  # noqa: BLE001 - cannot tell whether the successor lives: do not redirect on a guess
            return current
        if live is None or live.get("Archived") is not False:
            return current
        end = succ.effective_lead(nxt, state_dir, home)
        if end != nxt:  # the successor itself was replaced since: its holder must be live too
            try:
                live = _record(inspect, end)
            except Exception:  # noqa: BLE001
                return current
            if live is None or live.get("Archived") is not False:
                return current
        current = end
        if current in seen:
            raise succ.SuccessionError(f"lead succession from {ident} is cyclic")
        seen.update((nxt, current))


def owner_proof(ident: str, sender, inspect, ls_label, state_dir: Path | None = None, home: Path | None = None) -> str:
    """Why the SENDER may resume the archived agent `ident` without the operator (ruling 2026-11-21): "" when it cannot be
    proven (fail closed: no sender, a sender that is not a full agent id, a sender that is the target, a Paseo that cannot be
    asked, an inconsistent ledger), else the evidence. The sender's lineage is the sender plus the leads it replaced through
    completed self-handoffs (`succ.recent_lineage`: a worker the previous incarnation launched is the successor's too). Two proofs,
    each from what Paseo itself records, never from a name or from text:
      `label:ade.lead=<x>`  the target is in the server-side listing `paseo ls -a -g --label ade.lead=<x>` for x in the lineage
                            (`bin/ade-worker-run` launches every ADE worker top-level with that label: it strips PASEO_AGENT_ID, so the
                            worker has no Paseo parent and the label is the only record of whose it is);
      `parent:<x>`          the target's `ParentAgentId` chain (at most MAX_PARENT_HOPS, cycle-safe, every hop read from Paseo) reaches
                            x in the lineage: a worker started natively (`paseo run`, `create_agent`) from the sender's session.
    A label can be set by whoever launches an agent, so this is an accident guard under the operator's internal-trust ruling
    (AGENTS.md, Trust), not a sandbox."""
    sender = sender.strip() if isinstance(sender, str) else ""
    if not succ.UUID_RE.fullmatch(sender) or sender == ident:
        return ""
    try:  # the sender must itself hold its role: a predecessor's old workers are its successor's (PR 907 review MED-1)
        if succ.effective_lead(sender, state_dir, home) != sender:
            return ""  # replaced by a completed handoff (or an enrolled role holder)
        if succ.successor_of(sender, state_dir, home, statuses=succ.ACKNOWLEDGED) is not None:
            return ""  # handing off right now: the successor owns them
        me = _record(inspect, sender)
        if me is None or me.get("Archived") is not False:
            return ""  # an archived (or unknown) sender is no live owner
        lineage = succ.recent_lineage(sender, state_dir, home)
    except Exception:  # noqa: BLE001 - a cyclic or unreadable ledger, or an unreadable sender: ownership unknown
        return ""
    members = set(lineage)
    try:  # the parent chain first: it needs only inspect reads
        seen, cur = {ident}, (inspect(ident) or {}).get("ParentAgentId")
        for _ in range(MAX_PARENT_HOPS):
            if not isinstance(cur, str) or not cur or cur in seen:
                break
            if cur in members:
                return f"parent:{cur}"
            seen.add(cur)
            cur = (_record(inspect, cur) or {}).get("ParentAgentId")
    except Exception:  # noqa: BLE001 - cannot read the chain: fall through to the label proof, which stands on its own evidence
        pass
    if ls_label is None:
        return ""
    try:  # canary (PR 907 review LOW-1): a Paseo that ignores the filter lists everything, so an unknown lead must list nothing
        if ls_label(f"ade.lead={uuid.uuid4()}") != []:
            return ""
    except Exception:  # noqa: BLE001
        return ""
    for lead in lineage:
        if not succ.UUID_RE.fullmatch(lead):  # never hand Paseo a label value that is not a full lowercase id
            continue
        try:
            rows = ls_label(f"ade.lead={lead}")
        except Exception:  # noqa: BLE001 - this lead's listing is unreadable: no evidence from it
            continue
        if any(isinstance(r, dict) and r.get("id") == ident for r in rows):
            return f"label:ade.lead={lead}"
    return ""


def _candidate_suffix(find_candidates, record: dict | None) -> str:
    """Best-effort informational suffix naming recorded or live candidate leads for a refused archived target.
    Never raises and never turns a refusal into a redirect (Carried #107)."""
    if find_candidates is None or not isinstance(record, dict):
        return ""
    try:
        hint = find_candidates(record)
    except Exception:  # noqa: BLE001
        return ""
    return hint if isinstance(hint, str) else ""


def decide(target: str, inspect, allow_archived: bool | str | None = False, state_dir: Path | None = None,
           home: Path | None = None, allow_replaced: str | None = None, sender: str | None = None, ls_label=None,
           find_candidates=None) -> Decision:
    """What to do about a send to `target` (an id, an id prefix or a name Paseo resolves). `sender` is the calling agent's full
    id (PASEO_AGENT_ID) and `ls_label(K=V)` lists the agents carrying a label: together they prove ownership of an archived
    worker (`owner_proof`). `find_candidates(record)` optionally returns an informational refusal suffix naming a recorded or
    live candidate lead for the target's repo (never used to redirect)."""
    inspect = _cached(inspect)
    if target.startswith("-"):  # an option, not an agent: never hand it to the inspect CLI
        return Decision(PASS, target, "not an agent id: not guarded")
    try:
        record = _record(inspect, target)
    except Exception:  # noqa: BLE001 - Paseo unreadable: fail open, the send reports its own error
        return Decision(PASS, target, "paseo could not inspect the target: not guarded", check_registered=True)
    if record is None or not isinstance(record.get("Id"), str):
        return Decision(PASS, target, "unknown to paseo: not guarded", check_registered=True)
    ident = record["Id"]
    try:
        current = _follow(ident, inspect, state_dir, home)
    except succ.SuccessionError as exc:
        return Decision(REFUSE, target, f"{exc}: the succession ledger is inconsistent; ask the operator")
    if current != ident:
        try:
            successor = _record(inspect, current)
        except Exception:  # noqa: BLE001
            successor = None
        if successor is not None and successor.get("Archived") is True:
            suffix = _candidate_suffix(find_candidates, successor or record)
            return Decision(REFUSE, target, f"{ident} was replaced by {current}, which is archived too: nothing to send to{suffix}",
                            final=True)
        if allow_replaced == ident and record.get("Archived") is False:  # live: the send cannot un-archive it
            return Decision(PASS, target, f"{ident} was replaced by {current}, but {ALLOW_REPLACED_ENV} names it and it is live: "
                            "sent as asked", replaced_by=current)
        return Decision(REDIRECT, current, f"{ident} was replaced through a self-handoff (completed, or acknowledged and not yet "
                        f"archived); send to {current}", check_registered=successor is None)
    if record.get("Archived") is True and not (allow_archived is True or allow_archived == ident):
        proof = owner_proof(ident, sender, inspect, ls_label, state_dir, home)
        if proof:  # operator ruling 2026-11-21: a lead may un-archive its own archived worker without asking
            return Decision(PASS, target, f"{ident} is archived and is the sender's own worker ({proof}): resumed (logged)",
                            resumed="owner", proof=proof, check_registered=True)
        suffix = _candidate_suffix(find_candidates, record)
        return Decision(REFUSE, target, f"{ident} is archived and no completed handoff replaced it: a send would un-archive "
                        f"and run it. Your own archived worker (launched by you or a lead you replaced: its `ade.lead=<you>` label, or "
                        f"your session as its Paseo parent) is let through without asking anyone, and this one is not provably yours. "
                        f"Send to its live owner; resuming another agent's archived one needs the operator's explicit "
                        f"instruction ({ALLOW_ENV}=<its full id>, for that one send){suffix}", final=True, check_registered=True)
    return Decision(PASS, target, check_registered=record.get("Archived") is True)


def _transport_env(env):
    """Environment for daemon transport discovery (never merges os.environ under an explicit caller env)."""
    return os.environ if env is None else env


def _cli_env(env):
    selected = dict(os.environ if env is None else env)
    selected.pop("PASEO_HOST", None)  # the caller supplies a verified endpoint explicitly
    selected.setdefault("PATH", os.environ.get("PATH") or os.defpath)
    selected.setdefault("HOME", str(Path.home()))
    return selected


def paseo_inspect(paseo: str = "paseo", timeout: int = 5, env=None, remote_host: str | None = None, *, pinned=False):
    """An `inspect` callable over Paseo's loopback daemon API (zero subprocesses by default), or `paseo [--host H] agent inspect`
    when an explicit CLI binary path, `ADE_PASEO_TRANSPORT=cli`, or `remote_host` is requested. LookupError for a not-found agent."""
    tenv = _transport_env(env)
    use_cli = bool(remote_host) or paseo_client.transport_mode(cli_override=paseo, env=tenv) == "cli"
    if not use_cli:
        client = None

        def inspect_daemon(ident: str) -> dict:
            nonlocal client
            try:
                if client is None:
                    client = paseo_client.PaseoClient(env=tenv, timeout=timeout)
                return client.inspect_agent(ident, cli_shape=True)
            except paseo_client.AgentNotFoundError as exc:
                raise LookupError(ident) from exc
            except paseo_client.DaemonError as exc:
                raise OSError(f"paseo daemon inspect failed: {exc}") from exc

        return inspect_daemon

    host_args = ["--host", remote_host] if remote_host else []

    def inspect(ident: str) -> dict:
        proc = subprocess.run([paseo, *host_args, "agent", "inspect", ident, "--json"], capture_output=True, text=True,
                              timeout=timeout, check=False, env=_cli_env(env) if pinned else None)
        if proc.returncode != 0:
            text = (proc.stderr + proc.stdout).lower()
            if "agent_not_found" in text or "agent not found" in text or "no agent" in text or "ambiguous" in text:
                raise LookupError(ident)
            raise OSError(f"paseo agent inspect exited {proc.returncode}")
        return json.loads(proc.stdout)
    return inspect


def paseo_ls_label(paseo: str = "paseo", timeout: int = 10, env=None, remote_host: str | None = None):
    """An `ls_label` callable over Paseo's loopback daemon API (zero subprocesses by default) or
    `paseo [--host H] ls -a -g --json --label K=V` when an explicit CLI binary, `ADE_PASEO_TRANSPORT=cli`, or `remote_host` is requested.
    Raises on any failure: a caller that cannot read the listing has no evidence (ownership fails closed)."""
    tenv = _transport_env(env)
    use_cli = bool(remote_host) or paseo_client.transport_mode(cli_override=paseo, env=tenv) == "cli"
    if not use_cli:
        client = None

        def ls_label_daemon(label: str) -> list:
            nonlocal client
            if "=" not in label:
                raise ValueError("label must be K=V")
            key, value = label.split("=", 1)
            try:
                if client is None:
                    client = paseo_client.PaseoClient(env=tenv, timeout=timeout)
                rows = client.list_agents(
                    include_background=True,
                    include_archived=True,
                    labels={key: value},
                    cli_rows=True,
                )
            except paseo_client.DaemonError as exc:
                raise OSError(f"paseo daemon ls failed: {exc}") from exc
            if not isinstance(rows, list):
                raise ValueError("paseo daemon did not return a list")
            return rows

        return ls_label_daemon

    host_args = ["--host", remote_host] if remote_host else []

    def ls_label(label: str) -> list:
        proc = subprocess.run([paseo, *host_args, "ls", "-a", "-g", "--json", "--label", label], capture_output=True, text=True,
                              timeout=timeout, check=False)
        if proc.returncode != 0:
            raise OSError(f"paseo ls exited {proc.returncode}")
        rows = json.loads(proc.stdout)
        if not isinstance(rows, list):
            raise ValueError("paseo ls did not return a list")
        return rows
    return ls_label


def _append_line(record: dict, log_path: Path | None) -> None:
    """One JSON line, appended atomically (O_APPEND, one write) to `log_path`, else $ADE_SEND_GUARD_LOG, else DEFAULT_LOG (directory
    0700, file 0600). Never raises and never blocks: a path that is a symlink, a FIFO or any non-regular file is not written
    (O_NOFOLLOW, O_NONBLOCK, fstat), and a failure is swallowed."""
    try:
        path = Path(log_path or os.environ.get(LOG_ENV) or Path.home() / DEFAULT_LOG)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        line = json.dumps({"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **record, "pid": os.getpid(),
                           "ppid": os.getppid(), "argv0": Path(sys.argv[0] if sys.argv and sys.argv[0] else "python").name})
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                os.write(fd, (line + "\n").encode())
        finally:
            os.close(fd)
    except Exception:  # noqa: BLE001
        pass


def log_override(d: Decision, log_path: Path | None = None, source: str = "send") -> None:
    """Append one JSON line for a send that ADE_ALLOW_REPLACED_SEND let through (no message text). `source` is `send` at the point
    of sending (the shim, an in-repo sender) and `hook-precheck` for the Claude hook, which runs before the command and cannot
    know it was sent. Never raises and never blocks (see `_append_line`)."""
    _append_line({"override": ALLOW_REPLACED_ENV, "target": d.target, "successor": d.replaced_by, "source": source}, log_path)


def log_resume(d: Decision, sender: str = "", log_path: Path | None = None, source: str = "send") -> None:
    """Append one JSON line for a send that un-archives the sender's own worker: `override` is `owner`, with the `proof`.
    Fields: ts (UTC), sender, target, proof, source (no message text). `source` as in `log_override`. Never raises, never blocks."""
    _append_line({"override": "owner", "sender": sender or "", "target": d.target, "proof": d.proof, "source": source}, log_path)


def log_revive(
    target: str,
    *,
    sender: str = "",
    proof: str = "",
    reason: str = "",
    log_path: Path | None = None,
    source: str = "ade-revive",
) -> None:
    """Append one JSON line for a supported `ade-revive` un-archive (queue #97, 2026-11-24; no message text).
    Fields: ts (UTC), event="revive", target, sender, proof, reason, source, pid, ppid, argv0. Never raises, never blocks."""
    _append_line(
        {
            "event": "revive",
            "target": target,
            "sender": sender or "",
            "proof": proof or "",
            "reason": reason or "",
            "source": source,
        },
        log_path,
    )


def _dead_lead_note(target: str, paseo: str, env, kw: dict) -> str:
    """When a refusal leaves the sender at a dead end, name why and what to run: the target's state (archived, closed, gone) and,
    when it is a repo's lead, the exact `ade-lead-of ensure REPO` command that opens a fresh lead (operator ruling 2026-12-05).
    Read-only (one inspect, a record read), best-effort: never raises and returns "" when nothing dead is proven."""
    if target.startswith("-"):  # an option, never an agent: nothing to inspect (decide() skips it too)
        return ""
    try:
        inspect_fn = paseo_inspect(paseo, env=env)
        try:
            record = inspect_fn(target)
        except LookupError:
            record = None
        state = "gone" if record is None else lead_of.lead_state(record)
        if state not in lead_of.DEAD_STATES:
            return ""
        ident = record.get("Id") if isinstance(record, dict) and isinstance(record.get("Id"), str) else target
        records = dict(state_dir=kw.get("state_dir"), home=kw.get("home"), env=env)
        repo = lead_of.repo_for_lead_id(ident, **records)  # the repo this agent is the recorded lead of
        if repo is None and record and not lead_of._is_worker_row(record):  # a lead-shaped agent the record does not name
            repo = lead_of.infer_repo_from_agent(record)
        if repo is None:
            hold = lead_of._hold_for_hint(ident, state, None, inspect_fn)
            if hold:
                return f" The target {ident} is {state} on this Paseo, but {hold}: `ensure` does not apply; message the owner on its host."
            return (f" The target {ident} is {state}; its repo is not recorded here: `{lead_of.ENSURE_BIN} list --check` names the "
                    f"repo leads that are dead, and `{lead_of.ENSURE_BIN} ensure REPO` opens a fresh one.")
        return " " + lead_of.dead_lead_text(repo, ident, state, inspect_fn)
    except Exception:  # noqa: BLE001 - a hint must never change the refusal
        return ""


def _resolve_coord_sock_and_gen(env_map, *, home: Path | None = None) -> tuple[Path | None, str | int | None, bool]:
    """Pure-stdlib `coord.sock`, generation, and explicit-override flag (keeps bundled guard closure pure stdlib)."""
    eff_home = home
    if eff_home is None and env_map.get("HOME"):
        eff_home = Path(env_map["HOME"]).expanduser()
    base_home = eff_home or Path.home()
    marker = Path(env_map.get("ADE_COORD_ENROLLMENT_MARKER") or str(base_home / ".local/state/ade-coord/enrollment.json"))
    cfg_path = env_map.get("ADE_COORD_CONFIG")
    if not cfg_path and marker.is_file():
        try:
            cfg_path = json.loads(marker.read_text(encoding="utf-8")).get("config")
        except (OSError, ValueError, AttributeError):
            cfg_path = None
    gen: str | int | None = None
    cfg_sock: Path | None = None
    if cfg_path:
        try:
            cfg_data = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
            st_dir = cfg_data.get("state_dir")
            if isinstance(st_dir, str) and Path(st_dir).is_absolute():
                cfg_sock = Path(st_dir) / "coord.sock"
            raw_gen = cfg_data.get("generation")
            if isinstance(raw_gen, str) and raw_gen.strip():
                gen = raw_gen.strip()
            elif isinstance(raw_gen, int) and not isinstance(raw_gen, bool):
                gen = raw_gen
        except (OSError, ValueError, AttributeError):
            pass
    explicit = (env_map.get("ADE_FLEET_COORD_SOCK") or "").strip()
    if explicit:
        return Path(explicit).expanduser(), gen, True
    if cfg_sock is not None:
        return cfg_sock, gen, False
    default_sock = base_home / ".local/state/ade-coord/coord.sock"
    return (default_sock if default_sock.exists() else None), gen, False


def _coord_ipc_request(
    sock_path: Path,
    command: str,
    req_input: dict,
    *,
    is_explicit: bool,
) -> tuple[dict | None, str | None]:
    """Bounded pure-stdlib JSON-line request against a verified local `coord.sock`."""
    encoded = (json.dumps({"command": command, "input": req_input}, allow_nan=False) + "\n").encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connected = False
    try:
        sock.settimeout(1.0)
        sock.connect(str(sock_path))
        connected = True
        sock.sendall(encoded)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > 4 * 1024 * 1024:
                return None, "fleet_coord_response_too_large"
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    except (FileNotFoundError, ConnectionRefusedError):
        return (None, "fleet_coord_unavailable") if (is_explicit or connected) else ({"_skip": True}, None)
    except TimeoutError:
        return None, "fleet_coord_timeout"
    except OSError:
        return (None, "fleet_coord_error") if (is_explicit or connected) else ({"_skip": True}, None)
    finally:
        sock.close()
    raw = b"".join(chunks)
    line = raw.split(b"\n", 1)[0]
    if not raw.endswith(b"\n") or not line:
        return None, "fleet_coord_bad_response"
    try:
        data = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, "fleet_coord_bad_response"
    if not isinstance(data, dict) or "ok" not in data:
        return None, "fleet_coord_bad_response"
    return data, None


def _daemon_lacks_fleet_leads_capability(sock_path: Path) -> bool:
    """True only when a live running `ade-coord` daemon answers `daemon stats` without `fleet_leads_v1`.

    Pre-Phase-2D daemons (e.g. release ff308c6e) throw `INVALID` from `registry.js`'s default command branch
    for `fleet lead list`. Probing `daemon stats` distinguishes a healthy pre-Phase-2D daemon (safe to degrade)
    from an upgraded daemon returning a real `INVALID` error or a broken/unresponsive daemon (must fail closed).
    """
    stats_data, stats_err = _coord_ipc_request(sock_path, "daemon stats", {}, is_explicit=True)
    if stats_err is not None or not isinstance(stats_data, dict) or stats_data.get("ok") is not True:
        return False
    res = stats_data.get("result")
    if not isinstance(res, dict) or res.get("running") is not True:
        return False
    caps = res.get("capabilities")
    return not (isinstance(caps, list) and "fleet_leads_v1" in caps)


def _read_fleet_leads(env=None, *, home: Path | None = None) -> tuple[list[dict] | None, str | None]:
    """Bounded pure-stdlib read of `ADE_FLEET_LEADS_V1` via `coord.sock`.

    Returns `(leads, None)` on success or absent/unprovisioned store, and `(None, err_code)` when a live
    or explicitly configured fleet lead authority fails (timeout, broker error, corrupt response) so callers
    can fail closed instead of allowing sends during an active `transferring` handoff.
    """
    env_map = os.environ if env is None else env
    if env_map.get("ADE_FLEET_DISABLE_LEADS", "").strip() == "1":
        return [], None
    sock_path, gen, is_explicit = _resolve_coord_sock_and_gen(env_map, home=home)
    if sock_path is None:
        return [], None
    try:
        pst = os.lstat(sock_path.parent)
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.geteuid():
            return (None, "fleet_coord_untrusted") if is_explicit else ([], None)
        sst = os.lstat(sock_path)
        if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != os.geteuid():
            return (None, "fleet_coord_untrusted") if is_explicit else ([], None)
    except FileNotFoundError:
        return (None, "fleet_coord_unavailable") if is_explicit else ([], None)
    except OSError:
        return (None, "fleet_coord_untrusted") if is_explicit else ([], None)

    req_input: dict = {}
    if gen is not None:
        req_input["generation"] = gen
    data, req_err = _coord_ipc_request(sock_path, "fleet lead list", req_input, is_explicit=is_explicit)
    if req_err is not None:
        return None, req_err
    if not isinstance(data, dict) or data.get("_skip"):
        return [], None
    if not data.get("ok"):
        code = str((data.get("error") or {}).get("code") or "UNKNOWN")
        if code in ("UNKNOWN_COMMAND", "FLEET_NOT_PROVISIONED", "UNSUPPORTED"):
            return [], None
        if code == "INVALID" and _daemon_lacks_fleet_leads_capability(sock_path):
            return [], None
        return None, f"fleet_coord_error:{code}"
    res = data.get("result")
    if not isinstance(res, dict) or not isinstance(res.get("leads"), list):
        return None, "fleet_coord_bad_response"
    if res.get("provisioned") is False:
        return [], None
    out: list[dict] = []
    for item in res["leads"]:
        if not isinstance(item, dict):
            continue
        rec = item.get("record") if isinstance(item.get("record"), dict) else item
        if isinstance(rec, dict):
            out.append(rec)
    return out, None


def _match_fleet_lead_prefix(prefix: str, leads: list[dict]) -> str | None:
    """If non-UUID `prefix` (len >= 6) uniquely matches a fleet lead owner/predecessor UUID, return that UUID."""
    if not isinstance(prefix, str) or len(prefix) < 6 or not leads:
        return None
    low = prefix.lower()
    matches: set[str] = set()
    for rec in leads:
        if not isinstance(rec, dict):
            continue
        for key in ("owner", "predecessor"):
            obj = rec.get(key)
            aid = obj.get("agent_id") if isinstance(obj, dict) else None
            if isinstance(aid, str) and succ.UUID_RE.fullmatch(aid) and aid.lower().startswith(low):
                matches.add(aid)
    return next(iter(matches)) if len(matches) == 1 else None


def _check_fleet_lead_fence(
    target: str,
    *,
    env=None,
    home: Path | None = None,
    fleet_leads: list[dict] | None = None,
) -> Decision | None:
    """Phase 2D (`docs/fleet-load-distribution.md` §XII.E.3):
    - Refuse/defer (`REFUSE`, exit 4) sends to a lead currently in `state == "transferring"`.
    - Redirect (`REDIRECT` with `target_server_id`) sends to a predecessor whose lead moved to a successor."""
    if not isinstance(target, str) or not succ.UUID_RE.fullmatch(target):
        return None
    if fleet_leads is None:
        leads, leads_err = _read_fleet_leads(env, home=home)
        if leads_err is not None:
            return Decision(
                REFUSE,
                target,
                f"fleet lead authority unavailable ({leads_err}); refusing send fail-closed",
                final=False,
                transient=True,
            )
    else:
        leads = fleet_leads
    if not leads:
        return None
    for rec in leads:
        if not isinstance(rec, dict):
            continue
        state = rec.get("state")
        repo = rec.get("repo") or "?"
        owner = rec.get("owner") if isinstance(rec.get("owner"), dict) else None
        pred = rec.get("predecessor") if isinstance(rec.get("predecessor"), dict) else None
        cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
        if state == "transferring" and (
            (owner and owner.get("agent_id") == target)
            or (pred and pred.get("agent_id") == target)
        ):
            cand_host = _valid_host_label(cand.get("host")) if cand else None
            where = f" to {cand_host}" if cand_host else ""
            return Decision(
                REFUSE,
                target,
                f"lead {repo} ({target}) is transferring{where}; retry once handoff commits",
            )
        if state == "active" and pred and pred.get("agent_id") == target and owner:
            succ_id = owner.get("agent_id")
            if isinstance(succ_id, str) and succ.UUID_RE.fullmatch(succ_id) and succ_id != target:
                srv_id = owner.get("server_id")
                clean_srv = str(srv_id).strip() if isinstance(srv_id, str) and srv_id.strip() else None
                owner_host = _valid_host_label(owner.get("host"), server_id=clean_srv)
                host = owner_host or clean_srv or "remote"
                return Decision(
                    REDIRECT,
                    succ_id,
                    f"lead {repo} handed off from {target} to {succ_id} on {host}",
                    target_server_id=clean_srv,
                    host=owner_host,
                )
    return None


def _local_server_id(env=None, *, home: Path | None = None) -> str | None:
    """Read local Paseo serverId from `ADE_LOCAL_SERVER_ID` or `~/.paseo/server-id`."""
    env_map = os.environ if env is None else env
    explicit = (env_map.get("ADE_LOCAL_SERVER_ID") or "").strip()
    if explicit and SERVER_ID_RE.fullmatch(explicit):
        return explicit
    eff_home = home
    if eff_home is None and env_map.get("HOME"):
        eff_home = Path(env_map["HOME"]).expanduser()
    base_home = eff_home or Path.home()
    paseo_home = Path(env_map.get("PASEO_HOME") or (base_home / ".paseo")).expanduser()
    try:
        sid = (paseo_home / "server-id").read_text(encoding="utf-8").strip()
        if sid and SERVER_ID_RE.fullmatch(sid):
            return sid
    except OSError:
        pass
    return None


def cli_endpoint(value) -> str | None:
    """A registered native CLI endpoint over an authenticated transport (`wss://` or `ssh://`), never clear-text, an ID, a bare host, or a credential-bearing URL."""
    if not isinstance(value, str) or any(c.isspace() or not c.isprintable() for c in value):
        return None
    try:
        url = urlsplit(value)
        if (url.scheme in {"wss", "ssh"} and url.hostname and url.password is None
                and url.query == url.fragment == "" and (url.username is None or url.scheme == "ssh")):
            return value
    except ValueError:
        pass
    return None


def _cli_json(paseo, *args, env, status=False):
    proc = subprocess.run([paseo, *args, "--json"], env=_cli_env(env), capture_output=True, text=True,
                          timeout=5, check=False)
    payload = json.loads(proc.stdout or proc.stderr)
    if proc.returncode == 0:
        return payload
    if status and isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict) and error.get("code") == "DAEMON_REQUEST_TIMEOUT":
            # Older daemons can authenticate and identify themselves before the status RPC times out.
            return error.get("details")
    raise OSError("Paseo CLI request failed")


def _online_registered_hosts(paseo, env) -> dict[str, set[str | None]]:
    rows = _cli_json(paseo, "host", "ls", env=env)
    if not isinstance(rows, list):
        raise ValueError("Paseo host inventory is not a list")
    servers: dict[str, set[str | None]] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("enabled") is not True or row.get("status") != "online":
            continue
        server = row.get("serverId")
        if isinstance(server, str) and SERVER_ID_RE.fullmatch(server):
            servers.setdefault(server, set()).add(cli_endpoint(row.get("targetDescription")))
    return servers


def _legacy_endpoints(servers: dict[str, set[str | None]]) -> dict[str, str]:
    return {server: endpoint for server, routes in servers.items() for endpoint in routes
            if len(routes) == 1 and endpoint is not None
            and sum(endpoint in other for other in servers.values()) == 1}


def _verified_server(paseo, endpoint, env) -> str:
    args = ["--host", endpoint] if endpoint else []
    observed = _cli_json(paseo, *args, "daemon", "status", env=env, status=True)
    if isinstance(observed, dict) and observed.get("connectedDaemon") == "reachable":
        server = observed.get("serverId")
        if isinstance(server, str) and SERVER_ID_RE.fullmatch(server):
            return server
    raise OSError("Paseo daemon identity could not be verified")


def _verified_endpoint(paseo, server: str, env, endpoints=None) -> str:
    routes = _legacy_endpoints(_online_registered_hosts(paseo, env)) if endpoints is None else endpoints
    endpoint = routes.get(server)
    if not endpoint or _verified_server(paseo, endpoint, env) != server:
        raise OSError("Paseo server route is offline, ambiguous, or has a different identity")
    return endpoint


class _LegacyPaseo(RuntimeError):
    """This CLI does not recognize the native registered-host option."""


class _RoutedRecordInvalid(ValueError):
    """Authoritative routed record failed identity or field validation (definitive, not transient)."""


def _registered_inspect(paseo, server: str, ident: str, env) -> dict | None:
    if not SERVER_ID_RE.fullmatch(server) or not succ.UUID_RE.fullmatch(ident):
        raise ValueError("registered Paseo inspection requires an exact server and agent ID")
    proc = subprocess.run([paseo, "agent", "inspect", "--server", server, ident, "--json"],
                          env=_cli_env(env), capture_output=True, text=True, timeout=10, check=False)
    if proc.returncode and proc.stderr.strip().splitlines()[:1] == ["error: unknown option '--server'"]:
        raise _LegacyPaseo
    response = json.loads(proc.stdout or proc.stderr)
    if isinstance(response, dict):
        if proc.returncode:
            error = response.get("error")
            if isinstance(error, dict) and error.get("code") == "AGENT_NOT_FOUND":
                return None
        else:
            if (response.get("ServerId") == server and response.get("Id") == ident
                    and isinstance(response.get("Labels"), dict)):
                return response
            raise _RoutedRecordInvalid("native registered Paseo inspection returned mismatched identity or labels")
    raise OSError("native registered Paseo inspection failed or returned different identity")


def _routed_record(paseo, server: str, ident: str, env) -> dict | None:
    """One exact registered-server record for a send decision. A CLI without `--server` cannot name the server, and a
    direct `--host` read needs that daemon's password, so read over the local daemon's authenticated registered link."""
    try:
        return _registered_inspect(paseo, server, ident, env)
    except _LegacyPaseo:
        pass
    from ade_paseo_fleet import AmbiguousAgentError, Fleet, IdentityMismatchError

    try:
        with Fleet(paseo_client.PaseoClient(env=env, timeout=10)) as fleet:
            try:
                row = fleet.get(ident, server)
            except LookupError:
                return None
    except (IdentityMismatchError, AmbiguousAgentError) as exc:
        raise _RoutedRecordInvalid(str(exc)) from exc
    if not isinstance(row, dict) or row.get("id") != ident or row.get("serverId") != server:
        raise _RoutedRecordInvalid("routed Paseo agent record failed identity verification")
    has_archived_at = "archivedAt" in row
    has_archived_bool = isinstance(row.get("archived"), bool)
    if "archived" in row and not has_archived_bool:
        raise _RoutedRecordInvalid("routed Paseo agent record has invalid archived field")
    if has_archived_at:
        archived_at = row["archivedAt"]
        if archived_at is not None and not (isinstance(archived_at, str) and archived_at.strip()):
            raise _RoutedRecordInvalid("routed Paseo agent record has invalid archivedAt field")
        archived_from_at = archived_at is not None
        if has_archived_bool and row["archived"] != archived_from_at:
            raise _RoutedRecordInvalid("routed Paseo agent record has conflicting archive fields")
        archived = archived_from_at
    elif has_archived_bool:
        archived_at = None
        archived = row["archived"]
    else:
        raise _RoutedRecordInvalid("routed Paseo agent record is missing authoritative archive state")
    raw_labels = row.get("labels")
    if not isinstance(raw_labels, dict):
        raise _RoutedRecordInvalid("routed Paseo agent record is missing authoritative Labels")
    return {
        **paseo_client.snapshot_to_inspect_dict(row),
        "Id": ident,
        "ServerId": server,
        "Archived": archived,
        "ArchivedAt": archived_at,
        "WorkspaceId": row.get("workspaceId"),
        "Labels": dict(raw_labels),
    }


def _inspect_remote(paseo, server: str, ident: str, env, endpoints=None, *,
                    legacy_cli: threading.Event | None = None) -> tuple[dict | None, str | None, bool]:
    """Prefer authenticated registered routing. Fall back only when the CLI lacks the option."""
    if legacy_cli is None or not legacy_cli.is_set():
        try:
            return _registered_inspect(paseo, server, ident, env), None, True
        except _LegacyPaseo:
            if legacy_cli is not None:
                legacy_cli.set()
    endpoint = _verified_endpoint(paseo, server, env, endpoints)
    record = _record(paseo_inspect(paseo, env=env, remote_host=endpoint, pinned=True), ident)
    return record, endpoint, False


def _transfer_labels(record: dict, paseo, endpoint, env) -> dict:
    labels = record.get("Labels")
    if isinstance(labels, dict):
        return labels
    # Older native CLI inspect JSON omits labels. Correlate exact ID and archive state with the list.
    args = ["--host", endpoint] if endpoint else []
    rows = _cli_json(paseo, *args, "ls", "-a", "-g", "--background", env=env)
    if isinstance(rows, list):
        matches = [row for row in rows if isinstance(row, dict) and row.get("id") == record["Id"]]
        if (len(matches) == 1 and bool(matches[0].get("archivedAt")) == record.get("Archived")
                and isinstance(matches[0].get("labels"), dict)):
            return matches[0]["labels"]
    raise OSError("Paseo transfer labels could not be read")


def _retired(labels: dict) -> bool:
    return labels.get("ade.retired") in ("1", "true", "yes")


def _transfer_redirect(original: str, source_endpoint, *, source_server=None, paseo, env, fleet_leads,
                       legacy_cli: threading.Event | None = None, home: Path | None = None) -> Decision | None:
    """Follow reciprocal transfer labels across verified routes. Only archived retired sources may redirect."""
    legacy_flag = legacy_cli if legacy_cli is not None else threading.Event()
    try:
        local_server = _verified_server(paseo, None, env)
        if source_server:
            record, source_endpoint, _ = _inspect_remote(paseo, source_server, original, env, legacy_cli=legacy_flag)
        else:
            source_server = _verified_server(paseo, source_endpoint, env) if source_endpoint else local_server
            if source_endpoint and _legacy_endpoints(_online_registered_hosts(paseo, env)).get(source_server) != source_endpoint:
                raise OSError("transfer source does not match a registered endpoint")
            record = _record(paseo_inspect(paseo, env=env, remote_host=source_endpoint, pinned=True), original)
        if record is None or record.get("Id") != original:
            raise OSError("transfer source is missing")
        labels = _transfer_labels(record, paseo, source_endpoint, env)
        seen = {(source_server, original)}
        for _ in range(MAX_PARENT_HOPS):
            previous = record["Id"]
            dest_server, sep, ident = str(labels.get("ade.transferred_to") or "").partition(":")
            if (record.get("Archived") is not True or not _retired(labels)
                    or not sep or not SERVER_ID_RE.fullmatch(dest_server) or not succ.UUID_RE.fullmatch(ident)
                    or labels.get("ade.retired_to") != ident or (dest_server, ident) in seen):
                raise ValueError("incomplete, conflicting, or cyclic transfer retirement")
            if dest_server == local_server:
                candidate = _record(paseo_inspect(paseo, env=env, pinned=True), ident)
                endpoint, via_registry = None, False
            else:
                candidate, endpoint, via_registry = _inspect_remote(paseo, dest_server, ident, env, legacy_cli=legacy_flag)
            if candidate is None or candidate.get("Id") != ident:
                raise OSError("transfer destination is missing")
            labels = _transfer_labels(candidate, paseo, endpoint, env)
            if labels.get("ade.transferred_from") != f"{source_server}:{previous}":
                raise ValueError("transfer destination backlink does not match")
            fence = _check_fleet_lead_fence(ident, env=env, fleet_leads=fleet_leads)
            if fence is not None:
                return _verify_fleet_redirect(fence, paseo=paseo, env=env, home=home)
            if "ade.transferred_to" not in labels:
                if (candidate.get("Archived") is not False or _retired(labels)
                        or candidate.get("Status") not in {"idle", "running", "initializing", "closed"}):
                    raise ValueError("transfer destination is not live")
                dest_host, dest_sid = _resolve_host_and_server(
                    dest_server, is_local=(dest_server == local_server), env=env, home=home, remote_host=endpoint,
                )
                where = f" via {endpoint}" if endpoint else f" via --server {dest_server}" if via_registry else " locally"
                return Decision(REDIRECT, ident, f"{original} transferred to {ident} on {dest_server}{where}",
                                target_server_id=dest_server, target_endpoint=endpoint, target_via_registry=via_registry,
                                server_id=dest_sid or dest_server, host=dest_host, target_route_resolved=True)
            seen.add((dest_server, ident))
            record, source_server = candidate, dest_server
        raise ValueError("transfer redirect chain is too long")
    except Exception as exc:  # noqa: BLE001 - fail closed on any transfer verification error
        return Decision(
            REFUSE,
            original,
            f"cannot verify transfer redirect for {original}: {exc} "
            "(no operator override applies to a transferred agent; inspect or fix the destination directly)",
        )


def _check_transfer_source(record, endpoint, *, server=None, paseo, env, fleet_leads,
                           legacy_cli: threading.Event | None = None, home: Path | None = None) -> Decision | None:
    if not isinstance(record, dict) or not isinstance(record.get("Id"), str) or not succ.UUID_RE.fullmatch(record["Id"]):
        return None
    labels = record.get("Labels")
    if not isinstance(labels, dict) and record.get("Archived") is True:
        try:
            labels = _transfer_labels(record, paseo, endpoint, env)
        except (OSError, ValueError, subprocess.SubprocessError):
            return None  # no positive transfer evidence; preserve the existing archive guard
    if isinstance(labels, dict) and "ade.transferred_to" in labels:
        return _transfer_redirect(record["Id"], endpoint, source_server=server, paseo=paseo, env=env,
                                  fleet_leads=fleet_leads, legacy_cli=legacy_cli, home=home)
    return None


def _find_remote_transfer(target: str, *, paseo, env, fleet_leads, home: Path | None = None) -> Decision | None:
    """Discover the archived original for a full UUID absent locally. Never route from a backlink alone."""
    if not succ.UUID_RE.fullmatch(target):
        return None
    try:
        registered = _online_registered_hosts(paseo, env)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    local_srv = _local_server_id(env, home=home)
    servers = [server for server in registered if server != local_srv]
    if not servers:
        return None
    endpoints = _legacy_endpoints(registered)
    legacy_cli = threading.Event()

    def _probe(server: str):
        try:
            found, endpoint, via_registry = _inspect_remote(
                paseo, server, target, env, endpoints, legacy_cli=legacy_cli
            )
        except (OSError, ValueError, subprocess.SubprocessError):
            return None
        if found is not None and found.get("Id") == target:
            return (found, endpoint, server if via_registry else None)
        return None

    if len(servers) == 1:
        results = [_probe(servers[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(len(servers), 8)) as pool:
            results = list(pool.map(_probe, servers))
    originals = [item for item in results if item is not None]
    if len(originals) > 1:
        return Decision(REFUSE, target, "exact agent ID appears on multiple registered Paseo daemons")
    if originals:
        record, endpoint, server = originals[0]
        return _check_transfer_source(
            record, endpoint, server=server, paseo=paseo, env=env, fleet_leads=fleet_leads,
            legacy_cli=legacy_cli, home=home,
        )
    return None


def _daemon_server_id(env=None) -> str | None:
    """The local daemon's serverId read over its WebSocket. Only reached when `_local_server_id` knows nothing; tests
    patch this (the conftest autouse fixture makes any unpatched call fail closed, never touching a live daemon)."""
    with paseo_client.PaseoClient(env=env, timeout=5).websocket() as ws:
        sid = ws.server_info.get("serverId")
    return sid if isinstance(sid, str) and sid else None


def _verify_fleet_redirect(
    decision: Decision,
    *,
    paseo: str,
    env,
    home: Path | None = None,
    cli_paseo: str | None = None,
) -> Decision:
    """Verify a fleet-lead redirect's successor on its owning daemon before allowing redirect (fail closed).

    Prevents redirecting a predecessor send into an archived successor (which would un-archive and run it)
    or bypassing remote inspection when the successor's daemon is unreachable or unknown.
    """
    if decision.action != REDIRECT:
        return decision
    succ_id = decision.target
    srv_id = decision.target_server_id
    if srv_id is not None and not SERVER_ID_RE.fullmatch(srv_id):
        return Decision(REFUSE, succ_id, f"invalid cross-host target_server_id {srv_id!r}")
    local_srv = _local_server_id(env, home=home)
    is_remote = bool(srv_id and srv_id != local_srv)
    where = f" on {srv_id!r}" if is_remote else " locally"
    try:
        if is_remote:
            rec, endpoint, via_registry = _inspect_remote(cli_paseo or paseo, srv_id, succ_id, env)
        else:
            if srv_id and _verified_server(cli_paseo or paseo, None, env) != srv_id:
                raise OSError("local Paseo does not match the registered server ID")
            rec = _record(paseo_inspect(paseo, env=env, pinned=True), succ_id)
            endpoint, via_registry = None, False
    except Exception as exc:  # noqa: BLE001 - fail closed when successor state cannot be verified
        return Decision(
            REFUSE,
            succ_id,
            f"cannot verify fleet redirect successor {succ_id}{where} ({type(exc).__name__}); refusing fail-closed",
        )
    refused = _fleet_successor_refusal(rec, succ_id, where)
    if refused is not None:
        return refused
    rec_sid = rec.get("ServerId") if isinstance(rec, dict) else None
    resolved_host, resolved_sid = _resolve_host_and_server(
        rec_sid or srv_id,
        explicit_host=decision.host,
        is_local=not is_remote,
        env=env,
        home=home,
        remote_host=endpoint,
    )
    return replace(
        decision,
        target_endpoint=endpoint,
        target_via_registry=via_registry,
        target_route_resolved=True,
        server_id=resolved_sid,
        host=resolved_host,
    )


def _guard_remote(
    target: str,
    *,
    remote_host: str | None,
    remote_server: str | None = None,
    paseo: str,
    env,
    allow: bool | str,
    sender: str,
    log_path: Path | None,
    source: str,
    state_dir: Path | None = None,
    home: Path | None = None,
    fleet_leads: list[dict] | None = None,
    cli_paseo: str | None = None,
) -> Decision:
    """Guard a `--host <remote_host>` send (CRITICAL-3 / ls-02 / Phase 2D): check `ADE_FLEET_LEADS_V1` transferring
    fences and cross-host redirects, then inspect the target directly on the remote daemon and fail closed (`REFUSE`,
    exit 4) if `Archived: true` (unless owned by the sender or explicitly allowed) or if remote inspection fails."""
    if target.startswith("-"):
        return Decision(PASS, target, "not an agent id: not guarded")
    if not remote_host and not remote_server:
        return Decision(REFUSE, target, "empty --host selector: refusing remote send fail-closed (ls-02)")
    lead_dec = _check_fleet_lead_fence(target, env=env, home=home, fleet_leads=fleet_leads)
    if lead_dec is not None:
        return _verify_fleet_redirect(lead_dec, paseo=paseo, env=env, home=home, cli_paseo=cli_paseo)
    where = remote_server or remote_host
    remote_inspect = paseo_inspect(paseo, env=env, remote_host=remote_host)
    try:
        if remote_server:
            record = _routed_record(cli_paseo or paseo, remote_server, target, env)
        else:
            record = _record(remote_inspect, target)
    except _RoutedRecordInvalid as exc:
        return Decision(
            REFUSE,
            target,
            f"remote daemon {where!r} record validation failed ({exc}); "
            "refusing send fail-closed (ls-02)",
            final=True,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed for remote daemon sends
        return Decision(
            REFUSE,
            target,
            f"remote daemon {where!r} unavailable: inspect failed ({type(exc).__name__}); "
            "cannot verify Archived state (ls-02 fail-closed)",
            final=False,
            transient=True,
        )
    if record is None or not isinstance(record.get("Id"), str):
        if remote_server:
            return Decision(REFUSE, target, f"exact agent not found on registered server {remote_server}", final=True)
        return Decision(PASS, target, f"unknown to remote paseo {remote_host!r}: not guarded")
    ident = record["Id"]
    if ident != target:
        lead_dec2 = _check_fleet_lead_fence(ident, env=env, home=home, fleet_leads=fleet_leads)
        if lead_dec2 is not None:
            return _verify_fleet_redirect(lead_dec2, paseo=paseo, env=env, home=home, cli_paseo=cli_paseo)
    moved = _check_transfer_source(record, remote_host, server=remote_server,
                                   paseo=cli_paseo or paseo, env=env, fleet_leads=fleet_leads, home=home)
    if moved is not None:
        return moved
    rec_sid = remote_server or (record.get("ServerId") if isinstance(record.get("ServerId"), str) else None)
    resolved_host, resolved_sid = _resolve_host_and_server(
        rec_sid, is_local=False, env=env, home=home, remote_host=remote_host,
    )
    if remote_server and record.get("Archived") is not False:
        return Decision(
            REFUSE,
            target,
            f"{ident} on registered server {remote_server} is archived or unreadable",
            final=True,
            server_id=resolved_sid,
            host=resolved_host,
        )
    if record.get("Archived") is True and not (allow is True or allow == ident):
        # Check whether the sender owns this remote worker via remote ade.lead=<lineage> label.
        ls_remote = paseo_ls_label(paseo, env=env, remote_host=remote_host)
        local_inspect = paseo_inspect(paseo, env=env)
        proof = ""
        if succ.UUID_RE.fullmatch(sender) and sender != ident:
            try:
                if (
                    succ.effective_lead(sender, state_dir, home) == sender
                    and succ.successor_of(sender, state_dir, home, statuses=succ.ACKNOWLEDGED) is None
                ):
                    me = _record(local_inspect, sender)
                    if me is not None and me.get("Archived") is False:
                        lineage = succ.recent_lineage(sender, state_dir, home)
                        if ls_remote(f"ade.lead={uuid.uuid4()}") == []:
                            for lead in lineage:
                                if not succ.UUID_RE.fullmatch(lead):
                                    continue
                                rows = ls_remote(f"ade.lead={lead}")
                                if any(isinstance(r, dict) and r.get("id") == ident for r in rows):
                                    proof = f"label:ade.lead={lead}"
                                    break
            except Exception:  # noqa: BLE001 - fail closed on remote owner proof
                proof = ""
        if proof:
            d = Decision(
                PASS,
                target,
                f"{ident} on remote {remote_host!r} is archived and is the sender's own worker ({proof}): resumed (logged)",
                resumed="owner",
                proof=proof,
                server_id=resolved_sid,
                host=resolved_host,
            )
            log_resume(d, sender, log_path, source)
            return d
        return Decision(
            REFUSE,
            target,
            f"{ident} on remote {remote_host!r} is archived: a send would un-archive and run it (ls-02). "
            f"Resuming requires ownership proof or operator override ({ALLOW_ENV}={ident})",
            final=True,
            server_id=resolved_sid,
            host=resolved_host,
        )
    return Decision(PASS, target, server_id=resolved_sid, host=resolved_host)


def _registered_legacy_route(target, paseo, env, state_dir, home):
    if not succ.UUID_RE.fullmatch(target) or paseo_client.transport_mode(cli_override=paseo, env=env) != "daemon":
        return None
    from ade_paseo_fleet import Fleet

    try:
        with Fleet(paseo_client.PaseoClient(env=env, timeout=5)) as fleet:
            route = guard_registered(target, fleet, state_dir=state_dir, home=home, env=env)
            if route.server_id and route.server_id != fleet.local_server:
                # Legacy callers still execute the local CLI. Never give them
                # a remote UUID as though it were a local destination.
                loc = format_target_location(route.host, route.server_id)
                where = f" ({loc})" if loc else ""
                return Decision(
                    REFUSE,
                    target,
                    f"recipient is on a registered remote host{where}; {REGISTERED_SEND_HINT}",
                    server_id=route.server_id,
                    host=route.host,
                )
            if route.action == REDIRECT:
                return Decision(
                    REDIRECT,
                    route.target,
                    "verified successor on this daemon",
                    server_id=route.server_id,
                    host=route.host,
                )
    except (paseo_client.DaemonError, OSError):
        pass
    return None


def guard(target: str, paseo: str = "paseo", env=None, log_path: Path | None = None, source: str = "send",
          remote_host: str | None = None, remote_server: str | None = None, **kw) -> Decision:
    """`decide` over the real paseo CLI, honouring ADE_ALLOW_ARCHIVED_SEND, ADE_ALLOW_REPLACED_SEND and the sender's ownership
    (PASEO_AGENT_ID); a use of the replaced override and every resume of the sender's own archived worker is logged
    (`log_override`, `log_resume`). When `remote_host` is set, checks NATS enrolled authority first and then inspects the
    target on the remote daemon fail-closed (`_guard_remote`, CRITICAL-3 / ls-02)."""
    env = os.environ if env is None else env
    if remote_server is not None and (remote_host is not None or not SERVER_ID_RE.fullmatch(remote_server)
                                      or not succ.UUID_RE.fullmatch(target)):
        return Decision(REFUSE, target, "registered sends require exact server and agent IDs and no --host")
    eff_home = Path(kw["home"]) if kw.get("home") is not None else None
    fleet_leads = kw.pop("fleet_leads", None)
    cli_paseo = kw.pop("cli_paseo", None)
    if fleet_leads is None:
        leads, leads_err = _read_fleet_leads(env, home=eff_home)
        if leads_err is not None:
            return Decision(
                REFUSE,
                target,
                f"fleet lead authority unavailable ({leads_err}); refusing send fail-closed",
                final=False,
                transient=True,
            )
    else:
        leads = fleet_leads
    lead_dec = _check_fleet_lead_fence(target, env=env, home=eff_home, fleet_leads=leads)
    if lead_dec is not None:
        return _verify_fleet_redirect(lead_dec, paseo=paseo, env=env, home=eff_home, cli_paseo=cli_paseo)
    allow = env.get(ALLOW_ENV) or False
    coord = _coord()
    daemon = remote_host is None and remote_server is None and paseo_client.transport_mode(cli_override=paseo, env=env) == "daemon"
    try:
        owner_fn = getattr(coord, "message_owner_address", None)
        owner = None
        if (daemon or remote_server is not None) and callable(owner_fn):
            owner = owner_fn(target)
            enrolled = owner["agent"] if owner is not None else None
            if owner is not None:
                if remote_server is not None:
                    if remote_server != owner["server"]:
                        owner_host, owner_sid = _resolve_host_and_server(owner["server"], env=env, home=eff_home)
                        owner_loc = format_target_location(owner_host, owner_sid) or owner["server"]
                        return Decision(
                            REFUSE,
                            target,
                            f"broker owner is on registered server {owner_loc}, not {remote_server}; {REGISTERED_SEND_HINT}",
                            server_id=owner["server"],
                            host=owner_host,
                        )
                else:
                    # No network when the local serverId is known (env or ~/.paseo/server-id); the daemon socket is a last resort.
                    local_srv = _local_server_id(env, home=eff_home) or _daemon_server_id(env)
                    if local_srv != owner["server"]:
                        owner_host, owner_sid = _resolve_host_and_server(owner["server"], env=env, home=eff_home)
                        owner_loc = format_target_location(owner_host, owner_sid)
                        where = f" ({owner_loc})" if owner_loc else ""
                        return Decision(
                            REFUSE,
                            target,
                            f"broker owner is on another registered host{where}; {REGISTERED_SEND_HINT}",
                            final=True,
                            server_id=owner["server"],
                            host=owner_host,
                        )
        else:
            enrolled = coord.message_owner(target)
        if enrolled is not None and not succ.UUID_RE.fullmatch(enrolled):
            # The broker's owner string becomes a `paseo send` argv element (and an inspect argument): never an option-shaped or
            # otherwise garbled value (adversary review of PR 1331 round 2, D). Not echoed: it is untrusted text.
            return Decision(REFUSE, target, "enrolled owner id is malformed (not a full agent id): nothing was sent; "
                            "the coordination record needs the operator", final=True)
        if enrolled is not None:
            enrolled_fence = _check_fleet_lead_fence(enrolled, env=env, home=eff_home, fleet_leads=leads)
            if enrolled_fence is not None:
                return _verify_fleet_redirect(enrolled_fence, paseo=paseo, env=env, home=eff_home, cli_paseo=cli_paseo)
            try:
                record = (_routed_record(cli_paseo or paseo, remote_server, enrolled, env) if remote_server
                          else paseo_inspect(paseo, env=env, remote_host=remote_host)(enrolled))
            except LookupError:
                record = None  # the role's owner is not on this Paseo (another host, or gone): its state cannot be read here
            except _RoutedRecordInvalid as exc:
                return Decision(
                    REFUSE,
                    target,
                    f"enrolled owner {enrolled} record validation failed ({exc}); refusing send fail-closed (ls-02)",
                    final=True,
                )
            if record is None:
                if remote_server:
                    return Decision(REFUSE, target, f"enrolled owner is unknown on registered server {remote_server}", final=True)
                # The authority itself was read: the owner is authoritative. A closed or remote lead is a resting state, not an
                # authority failure (2026-12-05: every send to an alias of a vps-hub lead refused as "authority unavailable").
                return Decision(REDIRECT if enrolled != target else PASS, enrolled,
                                "authoritative stable role owner (not known to this Paseo: another host or gone; state not checked here)")
            labels = record.get("Labels")
            if isinstance(labels, dict) and "ade.transferred_to" in labels:
                return Decision(REFUSE, target, "enrolled role owner has transfer retirement evidence; reconcile authority", final=True)
            rec_sid = (
                remote_server
                or (owner["server"] if isinstance(owner, dict) and isinstance(owner.get("server"), str) else None)
                or (record.get("ServerId") if isinstance(record.get("ServerId"), str) else None)
            )
            enrolled_host, enrolled_sid = _resolve_host_and_server(
                rec_sid,
                is_local=(remote_host is None and remote_server is None),
                env=env,
                home=eff_home,
                remote_host=remote_host,
            )
            if record.get("Archived") is not False:
                if enrolled == target and allow == enrolled:  # the operator's per-id override reaches the enrolled path too ...
                    try:  # ... but never beats a local succession (decide(): a handed-off agent is never resumed)
                        sdir = Path(kw["state_dir"]) if kw.get("state_dir") is not None else succ.default_state_dir(env)
                        phome = Path(kw["home"]) if kw.get("home") is not None else succ.default_home(env)
                        hpath = sdir / f"handoff-{enrolled}.json"
                        if os.path.lexists(hpath) and succ._read_record(hpath) is None:
                            replaced = True
                        else:
                            # Check local completed succession via `succ.chain` directly: `_follow` calls `effective_lead`, which
                            # short-circuits when `current_role(enrolled) == enrolled` and would miss a completed local handoff.
                            replaced = (
                                succ.chain(enrolled, sdir, phome)[-1] != enrolled
                                or _follow(enrolled, _cached(paseo_inspect(paseo, env=env, remote_host=remote_host)), sdir, phome) != enrolled
                            )
                    except Exception:  # noqa: BLE001 - an unreadable or cyclic ledger: ownership of the succession unknown
                        replaced = True
                    if not replaced:
                        return Decision(
                            PASS,
                            target,
                            f"{enrolled} is the enrolled role owner and is archived: resumed on {ALLOW_ENV}",
                            server_id=enrolled_sid,
                            host=enrolled_host,
                        )
                    return Decision(REFUSE, target, f"enrolled owner {enrolled} is archived and a completed or acknowledged handoff "
                                    "replaced it (or its succession ledger cannot be read): it is never resumed; send to its successor",
                                    final=True, server_id=enrolled_sid, host=enrolled_host)
                if record.get("Archived") is True or remote_server:
                    return Decision(REFUSE, target, f"enrolled owner {enrolled} is archived: a send would un-archive and "
                                    "run it. Send to its live owner; resuming another agent's archived one needs the operator's explicit "
                                    f"instruction ({ALLOW_ENV}=<its full id>, for that one send)" + _dead_lead_note(enrolled, paseo, env, kw),
                                    final=True, server_id=enrolled_sid, host=enrolled_host)
                return Decision(
                    REFUSE,
                    target,
                    f"enrolled owner {enrolled} archive state is unverifiable: refusing send fail-closed",
                    final=False,
                    transient=True,
                    server_id=enrolled_sid,
                    host=enrolled_host,
                )
            return Decision(
                REDIRECT if enrolled != target else PASS,
                enrolled,
                "authoritative stable role owner",
                server_id=enrolled_sid,
                host=enrolled_host,
            )
    except Exception as exc:  # noqa: BLE001 - fails closed: any enrollment lookup failure refuses the send, with no local fallback
        # A configured enrollment or role read error must never become legacy pass.
        code = f" ({exc})" if type(exc).__name__ == "CoordinationError" and re.fullmatch(r"[A-Z][A-Z_]+", str(exc)) else ""
        return Decision(
            REFUSE,
            target,
            "enrolled authority unavailable; no local fallback" + code + _dead_lead_note(target, paseo, env, kw),
            final=False,
            transient=True,
        )
    sender = (env.get(SENDER_ENV) or "").strip()
    if remote_host is not None or remote_server is not None:
        return _guard_remote(
            target,
            remote_host=remote_host,
            remote_server=remote_server,
            paseo=paseo,
            env=env,
            allow=allow,
            sender=sender,
            log_path=log_path,
            source=source,
            state_dir=kw.get("state_dir"),
            home=eff_home,
            fleet_leads=leads,
            cli_paseo=cli_paseo,
        )
    inspect_fn = _cached(paseo_inspect(paseo, env=env))
    resolved_ident: str | None = target if succ.UUID_RE.fullmatch(target) else None
    if leads and not target.startswith("-") and resolved_ident is None:
        prefix_hit = _match_fleet_lead_prefix(target, leads)
        if prefix_hit is not None:
            pref_fence = _check_fleet_lead_fence(prefix_hit, env=env, home=eff_home, fleet_leads=leads)
            if pref_fence is not None:
                return _verify_fleet_redirect(pref_fence, paseo=paseo, env=env, home=eff_home, cli_paseo=cli_paseo)
        try:
            rec = _record(inspect_fn, target)
        except Exception as exc:  # noqa: BLE001 - fail closed on non-UUID target when active fleet leads exist
            return Decision(
                REFUSE,
                target,
                f"cannot resolve non-UUID target {target!r} against active fleet lead authority ({type(exc).__name__}); "
                "pass full UUID or retry",
            )
        if rec is not None and isinstance(rec.get("Id"), str):
            resolved_ident = rec["Id"]
            ident_fence = _check_fleet_lead_fence(resolved_ident, env=env, home=eff_home, fleet_leads=leads)
            if ident_fence is not None:
                return _verify_fleet_redirect(ident_fence, paseo=paseo, env=env, home=eff_home, cli_paseo=cli_paseo)
    try:
        record = _record(inspect_fn, target) if not target.startswith("-") else None
    except Exception as probe_exc:  # noqa: BLE001 - legacy local inspect failure policy; replayed to `decide` below
        record = None
        # One inspect failure per decision: `decide` must see this same failure for the target (and so fail open as before),
        # not run a second `paseo agent inspect` that would time out again (ade_subagent_stalls marks Paseo down on the first).
        first_inspect = inspect_fn

        def inspect_fn(ident, _first=first_inspect, _failed_id=target, _exc=probe_exc):  # noqa: F811
            if ident == _failed_id:
                raise _exc
            return _first(ident)
    else:
        moved = (_check_transfer_source(record, None, paseo=cli_paseo or paseo, env=env, fleet_leads=leads, home=eff_home)
                 if record is not None
                 else _find_remote_transfer(target, paseo=cli_paseo or paseo, env=env, fleet_leads=leads, home=eff_home))
        if moved is not None:
            return moved
    if "find_candidates" not in kw:
        kw["find_candidates"] = lambda rec: lead_of.candidates_hint_for_refusal(
            rec,
            inspect=inspect_fn,
            list_agents=lead_of.paseo_list_agents_fn(paseo, env=env),
            list_workspaces=lead_of.paseo_list_workspaces_fn(paseo, env=env),
            state_dir=kw.get("state_dir"),
            home=kw.get("home"),
            env=env,
        )
    d = decide(target, inspect_fn, allow_archived=allow,
               allow_replaced=env.get(ALLOW_REPLACED_ENV) or None, sender=sender or None, ls_label=paseo_ls_label(paseo, env=env), **kw)
    if leads and d.action == REDIRECT:
        after_fence = _check_fleet_lead_fence(d.target, env=env, home=eff_home, fleet_leads=leads)
        if after_fence is not None:
            return _verify_fleet_redirect(after_fence, paseo=paseo, env=env, home=eff_home, cli_paseo=cli_paseo)
    if leads and d.action == REFUSE and resolved_ident is not None:
        # Resolve chained local A -> B (archived locally after cross-host retirement) -> C (live on remote fleet host).
        try:
            sdir = Path(kw["state_dir"]) if kw.get("state_dir") is not None else succ.default_state_dir(env)
            phome = Path(kw["home"]) if kw.get("home") is not None else succ.default_home(env)
            local_end = succ.effective_lead(resolved_ident, sdir, phome)
        except Exception:  # noqa: BLE001
            local_end = resolved_ident
        if local_end != resolved_ident and succ.UUID_RE.fullmatch(local_end):
            end_fence = _check_fleet_lead_fence(local_end, env=env, home=eff_home, fleet_leads=leads)
            if end_fence is not None:
                return _verify_fleet_redirect(end_fence, paseo=paseo, env=env, home=eff_home, cli_paseo=cli_paseo)
    if d.check_registered:
        registered = _registered_legacy_route(target, paseo, env, kw.get("state_dir"), kw.get("home"))
        if registered is not None:
            return registered
    if d.host is None and d.server_id is None:
        local_rec = None
        if d.action == REDIRECT:
            if not d.check_registered:
                try:
                    local_rec = _record(inspect_fn, d.target)
                except Exception:  # noqa: BLE001
                    local_rec = None
        elif record is not None and isinstance(record.get("Id"), str):
            local_rec = record
        if local_rec is not None:
            rec_sid = local_rec.get("ServerId") if isinstance(local_rec.get("ServerId"), str) else None
            local_host, local_sid = _resolve_host_and_server(
                rec_sid, is_local=True, env=env, home=eff_home,
            )
            if local_host or local_sid:
                d = replace(d, server_id=local_sid, host=local_host)
    if d.replaced_by:
        log_override(d, log_path, source)
    if d.resumed:
        log_resume(d, sender, log_path, source)
    return d


def main(argv=None) -> int:
    """`python3 ade_send_guard.py TARGET`: print the decision as JSON; exit 0 pass, 3 redirect (send to `.target`), 4 refuse."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0].startswith("-"):
        print("usage: ade-send-guard TARGET", file=sys.stderr)
        return 2
    d = guard(args[0])
    print(json.dumps(d.as_dict()))
    return EXIT_REFUSED if d.action == REFUSE else EXIT_REDIRECT if d.action == REDIRECT else 0


if __name__ == "__main__":
    raise SystemExit(main())
