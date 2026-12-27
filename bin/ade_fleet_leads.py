"""Phase 2D single-epoch NATS CAS lead authority & fenced cross-host handoff (`docs/fleet-load-distribution.md` §XII.E).

Provides:
- `CoordFleetLeadClient`: `get_lead(repo)`, `cas_lead(repo, expected_seq, record)`, `list_leads()` over `coord.sock`
- Explicit opt-in eligibility (`ade.lead_mode=headless` + `.ade/fleet.toml` `lead_host != "local"`)
- Standby-before-CAS lead creation (`begin_lead_create`, `commit_lead_create`, `is_orphaned_standby_candidate`)
- 4-phase fenced cross-host handoff (`check_cross_host_handoff_preflight`, `begin_lead_transfer`,
  `accept_lead_transfer`, `rollback_lead_transfer`)
- Guard fence/redirect lookup (`lookup_lead_send_fence`) for `ade_send_guard.py` & `ade-paseo-guard`
"""
from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

import ade_fleet_config as fleet_cfg
import ade_fleet_state as fleet_state

LEAD_STATES = frozenset({"active", "creating", "transferring"})
CREATE_FENCE_MS = 90_000
TRANSFER_FENCE_MS = 120_000
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE)


class FleetLeadError(ValueError):
    """Raised on invalid or unsafe fleet lead authority operations."""


class FleetLeadConflictError(FleetLeadError):
    """Raised on NATS CAS sequence conflict for `ade.fleet.v1.lead.<repo>`."""


def validate_repo_slug(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
        raise FleetLeadError(f"invalid fleet lead repo slug: {repo!r}")
    return repo


def is_headless_lead_eligible(
    labels: dict[str, Any] | None,
    *,
    repo_dir: Path | str | None = None,
    repo_lead_host: str | None = None,
) -> tuple[bool, str]:
    """Explicit opt-in check (`docs/fleet-load-distribution.md` §XII.E.1):
    unlabeled human chats and repos with `.ade/fleet.toml` `lead_host = "local"` always stay local."""
    lbl = labels if isinstance(labels, dict) else {}
    if lbl.get("ade.lead_mode") != "headless":
        return False, "lead_not_headless_opt_in"
    if repo_lead_host == "local":
        return False, "repo_pinned_local"
    if repo_dir is not None:
        try:
            rcfg = fleet_cfg.load_repo_fleet_config(repo_dir)
            if str(rcfg.get("lead_host") or "auto") == "local":
                return False, "repo_pinned_local"
        except fleet_cfg.FleetConfigError as exc:
            return False, f"invalid_repo_fleet_config:{exc}"
    return True, "eligible"


class CoordFleetLeadClient:
    """Thin `coord.sock` client for `ADE_FLEET_LEADS_V1` (`fleet lead get|cas|list`)."""

    def __init__(
        self,
        *,
        coord_client: fleet_state.CoordFleetClient | None = None,
        sock_path: Path | None = None,
        timeout_s: float = 3.0,
        home: Path | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._client = (
            coord_client
            if coord_client is not None
            else fleet_state.CoordFleetClient(sock_path=sock_path, timeout_s=timeout_s, home=home, environ=environ)
        )

    def _daemon_lacks_fleet_leads_capability(self) -> bool:
        """True only when a live running `ade-coord` daemon answers `daemon stats` without `fleet_leads_v1`."""
        res, err = self._client._call("daemon stats", {})
        if err is not None or not isinstance(res, dict) or res.get("running") is not True:
            return False
        caps = res.get("capabilities")
        return not (isinstance(caps, list) and "fleet_leads_v1" in caps)

    def get_lead(self, repo: str) -> tuple[int, dict[str, Any] | None, str | None]:
        validate_repo_slug(repo)
        res, err = self._client._call("fleet lead get", {"repo": repo})
        if err is not None:
            if err == "coord_error:INVALID" and self._daemon_lacks_fleet_leads_capability():
                return 0, None, "fleet_leads_not_provisioned"
            return 0, None, err
        if not isinstance(res, dict):
            return 0, None, "coord_bad_response"
        if res.get("provisioned") is False:
            return 0, None, "fleet_leads_not_provisioned"
        seq = res.get("seq", 0)
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            return 0, None, "coord_bad_seq"
        rec = res.get("record")
        if rec is not None and not isinstance(rec, dict):
            return 0, None, "coord_bad_record"
        return seq, rec, None

    def cas_lead(self, repo: str, expected_seq: int, record: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        validate_repo_slug(repo)
        try:
            res, err = self._client._call(
                "fleet lead cas",
                {"repo": repo, "expected_seq": int(expected_seq), "record": record},
            )
        except fleet_state.FleetStateConflictError as exc:
            raise FleetLeadConflictError(str(exc)) from exc
        if err is not None:
            raise FleetLeadError(f"fleet lead cas failed: {err}")
        if not isinstance(res, dict) or not isinstance(res.get("seq"), int):
            raise FleetLeadError("fleet lead cas returned invalid response")
        return int(res["seq"]), dict(res.get("record") or record)

    def list_leads(self) -> tuple[list[dict[str, Any]] | None, str | None]:
        res, err = self._client._call("fleet lead list", {})
        if err is not None:
            if err == "coord_error:INVALID" and self._daemon_lacks_fleet_leads_capability():
                return None, "fleet_leads_not_provisioned"
            return None, err
        if not isinstance(res, dict) or not isinstance(res.get("leads"), list):
            return None, "coord_bad_response"
        if res.get("provisioned") is False:
            return None, "fleet_leads_not_provisioned"
        out: list[dict[str, Any]] = []
        for item in res["leads"]:
            if not isinstance(item, dict):
                continue
            rec = item.get("record") if isinstance(item.get("record"), dict) else item
            if isinstance(rec, dict):
                out.append(rec)
        return out, None


# ---------------------------------------------------------------------------
# Standby-before-CAS lead creation (`ade-lead-of ensure`)
# ---------------------------------------------------------------------------

def begin_lead_create(
    client: Any,
    repo: str,
    *,
    attempt_id: str,
    target_host: str,
    target_server_id: str,
    inspect_owner_fn: Callable[[dict[str, Any]], str],
    now_ms: int | None = None,
    fence_ms: int = CREATE_FENCE_MS,
) -> dict[str, Any]:
    """Phase 1 of `ade-lead-of ensure`: honor unexpired fences & live owners, else CAS `creating(epoch+1)`.

    `inspect_owner_fn(owner)` MUST return one of:
    - `"live"`: existing owner is running/idle and unarchived
    - `"absent"`: existing owner is archived or not found
    - `"unreachable"`: owner's server could not be reached (FAIL CLOSED — never spawn duplicate lead!)
    """
    validate_repo_slug(repo)
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}

    cur_epoch = 0
    prev_owner: dict[str, Any] | None = None
    if rec is not None:
        cur_epoch = int(rec.get("epoch") or 0)
        state = rec.get("state")
        cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
        fence_dl = int(cand.get("fence_deadline_ms") or 0) if cand else 0
        if state in ("creating", "transferring") and t_ms < fence_dl:
            return {
                "status": "in_progress",
                "state": state,
                "epoch": cur_epoch,
                "candidate": cand,
                "fence_deadline_ms": fence_dl,
            }
        if state == "active" and isinstance(rec.get("owner"), dict):
            owner_state = inspect_owner_fn(rec["owner"])
            if owner_state == "live":
                return {"status": "already_active", "epoch": cur_epoch, "owner": rec["owner"], "seq": seq}
            if owner_state != "absent":
                return {
                    "status": "owner_unreachable",
                    "epoch": cur_epoch,
                    "owner": rec["owner"],
                    "error": f"owner server inspection returned {owner_state!r}; failing closed",
                }
            prev_owner = rec["owner"]
        elif state == "transferring":
            owner = rec.get("owner") if isinstance(rec.get("owner"), dict) else None
            if owner is not None:
                owner_state = inspect_owner_fn(owner)
                if owner_state == "live":
                    # Reconcile live transferring predecessor via fenced rollback CAS (E -> E+1),
                    # preserving handoff lineage and permanently fencing any late standby successor.
                    rb_rec: dict[str, Any] = {
                        "repo": repo,
                        "epoch": cur_epoch + 1,
                        "state": "active",
                        "owner": owner,
                        "candidate": None,
                        "predecessor": rec.get("predecessor"),
                        "abandoned": cand,
                    }
                    try:
                        new_seq, committed = client.cas_lead(repo, seq, rb_rec)
                    except FleetLeadConflictError:
                        return {"status": "conflict", "epoch": cur_epoch}
                    return {
                        "status": "rolled_back",
                        "epoch": cur_epoch + 1,
                        "owner": owner,
                        "seq": new_seq,
                        "record": committed,
                    }
                if owner_state != "absent":
                    return {
                        "status": "owner_unreachable",
                        "epoch": cur_epoch,
                        "owner": owner,
                        "error": f"transferring owner server inspection returned {owner_state!r}; failing closed",
                    }
                prev_owner = owner
            elif isinstance(rec.get("predecessor"), dict):
                prev_owner = rec["predecessor"]
        elif state == "creating":
            if isinstance(rec.get("predecessor"), dict):
                prev_owner = rec["predecessor"]
            elif isinstance(rec.get("owner"), dict):
                prev_owner = rec["owner"]

    next_epoch = cur_epoch + 1
    new_rec: dict[str, Any] = {
        "repo": repo,
        "epoch": next_epoch,
        "state": "creating",
        "owner": prev_owner,
        "candidate": {
            "host": target_host,
            "server_id": target_server_id,
            "agent_id": None,
            "attempt_id": attempt_id,
            "fence_deadline_ms": t_ms + int(fence_ms),
        },
        "predecessor": prev_owner,
    }
    try:
        new_seq, committed = client.cas_lead(repo, seq, new_rec)
    except FleetLeadConflictError:
        return {"status": "conflict", "epoch": cur_epoch}
    return {
        "status": "creating",
        "seq": new_seq,
        "epoch": next_epoch,
        "attempt_id": attempt_id,
        "record": committed,
    }


def release_lead_create(client: Any, repo: str, reservation: dict[str, Any]) -> None:
    """Expire this reservation via its original CAS sequence, preserving epoch and lineage."""
    record = reservation["record"]
    # The wire schema requires a positive deadline. One millisecond after
    # the Unix epoch is permanently expired and permits an immediate retry.
    expired = {**record, "candidate": {**record["candidate"], "fence_deadline_ms": 1}}
    try:
        client.cas_lead(repo, reservation["seq"], expired)
    except FleetLeadConflictError:
        pass  # The reservation has already been superseded.


def commit_lead_create(
    client: Any,
    repo: str,
    *,
    expected_seq: int,
    epoch: int,
    attempt_id: str,
    host: str,
    server_id: str,
    agent_id: str,
    predecessor: dict[str, Any] | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Phase 2 of `ade-lead-of ensure`: commit standby candidate `creating(E, attempt_id) -> active(E)`.

    Caller MUST keep the newly spawned candidate in standby (zero repo work) until this returns `status == "active"`.
    Validates current creating record, epoch, attempt_id, and candidate fence deadline before CAS so an expired
    candidate can never commit after becoming eligible for orphan cleanup.
    On `aborted_orphan`, caller MUST immediately archive the standby candidate.
    """
    validate_repo_slug(repo)
    if not UUID_RE.fullmatch(agent_id):
        raise FleetLeadError(f"invalid agent_id: {agent_id!r}")
    cur_seq, cur_rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if cur_seq != expected_seq or not isinstance(cur_rec, dict) or cur_rec.get("state") != "creating":
        return {"status": "aborted_orphan", "epoch": int(epoch), "attempt_id": attempt_id, "agent_id": agent_id}
    if int(cur_rec.get("epoch") or 0) != int(epoch):
        return {"status": "aborted_orphan", "epoch": int(epoch), "attempt_id": attempt_id, "agent_id": agent_id}
    cand = cur_rec.get("candidate") if isinstance(cur_rec.get("candidate"), dict) else None
    if (
        cand is None
        or cand.get("attempt_id") != attempt_id
        or cand.get("host") != host
        or cand.get("server_id") != server_id
    ):
        return {"status": "aborted_orphan", "epoch": int(epoch), "attempt_id": attempt_id, "agent_id": agent_id}
    fence_dl = int(cand.get("fence_deadline_ms") or 0)
    if t_ms >= fence_dl:
        return {
            "status": "aborted_orphan",
            "reason": "fence_expired",
            "epoch": int(epoch),
            "attempt_id": attempt_id,
            "agent_id": agent_id,
        }
    eff_pred = predecessor if predecessor is not None else cur_rec.get("predecessor")
    active_rec: dict[str, Any] = {
        "repo": repo,
        "epoch": int(epoch),
        "state": "active",
        "owner": {"host": host, "server_id": server_id, "agent_id": agent_id},
        "candidate": None,
        "predecessor": eff_pred,
    }
    try:
        new_seq, committed = client.cas_lead(repo, expected_seq, active_rec)
    except FleetLeadConflictError:
        return {"status": "aborted_orphan", "epoch": int(epoch), "attempt_id": attempt_id, "agent_id": agent_id}
    return {"status": "active", "seq": new_seq, "epoch": int(epoch), "record": committed}


def is_orphaned_standby_candidate(
    agent_labels: dict[str, Any] | None,
    agent_id: str,
    lead_record: dict[str, Any] | None,
    *,
    now_ms: int | None = None,
) -> bool:
    """True when a standby candidate stamped `ade.creating_attempt=<id>` was orphaned by a crashed or fenced creator."""
    lbl = agent_labels if isinstance(agent_labels, dict) else {}
    attempt = lbl.get("ade.creating_attempt")
    if not isinstance(attempt, str) or not attempt.strip():
        return False
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if lead_record is None:
        return True
    state = lead_record.get("state")
    owner = lead_record.get("owner") if isinstance(lead_record.get("owner"), dict) else None
    if state in ("active", "transferring") and owner is not None and owner.get("agent_id") == agent_id:
        # Active or transferring owner is never an orphan standby candidate.
        return False
    if state == "active":
        return True
    cand = lead_record.get("candidate") if isinstance(lead_record.get("candidate"), dict) else None
    if state == "creating" and cand is not None:
        if cand.get("attempt_id") != attempt:
            return True
        fence_dl = int(cand.get("fence_deadline_ms") or 0)
        return t_ms >= fence_dl
    return True


# ---------------------------------------------------------------------------
# 4-phase fenced cross-host handoff (`ade-self-session handoff`)
# ---------------------------------------------------------------------------

def _git_out(repo_dir: Path, args: list[str]) -> tuple[int, str]:
    r = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return r.returncode, r.stdout


def check_cross_host_handoff_preflight(
    repo_dir: Path | str,
    *,
    lead_id: str,
    claims_dir: Path | None = None,
    reports_dir: Path | None = None,
    labels: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Step 0 strict preflight (`docs/fleet-load-distribution.md` §XII.E.3):
    returns `{"ok": bool, "blockers": list[str]}` — any blocker forces a normal local handoff."""
    blockers: list[str] = []
    repo = Path(repo_dir)

    ok_opt, why_opt = is_headless_lead_eligible(labels, repo_dir=repo)
    if not ok_opt:
        blockers.append(why_opt)

    if not repo.is_dir():
        blockers.append("repo_missing")
        return {"ok": False, "blockers": blockers}

    # 1. Uncommitted tracked edits or untracked non-ignored files
    rc_st, out_st = _git_out(repo, ["status", "--porcelain"])
    if rc_st != 0:
        blockers.append("git_status_failed")
    elif out_st.strip():
        blockers.append("dirty_worktree")

    # 2. Non-empty git stash list
    rc_stash, out_stash = _git_out(repo, ["stash", "list"])
    if rc_stash != 0:
        blockers.append("git_stash_check_failed")
    elif out_stash.strip():
        blockers.append("non_empty_stash")

    # 3. Dirty, uninitialized, or unpushed submodules (fail closed if inspection fails)
    rc_sub, out_sub = _git_out(repo, ["submodule", "status", "--recursive"])
    if rc_sub != 0:
        blockers.append("git_submodule_check_failed")
    elif out_sub.strip():
        for ln in out_sub.splitlines():
            if not ln:
                continue
            if ln[0] in ("+", "-", "U"):
                blockers.append("dirty_or_uninit_submodule")
                break
            # Format: " <sha> <path> (<describe>)" or " <sha> <path>"
            parts = ln[1:].split(None, 2)
            if len(parts) >= 2:
                sub_path = repo / parts[1]
                rc_sst, out_sst = _git_out(sub_path, ["status", "--porcelain"])
                rc_sun, out_sun = _git_out(sub_path, ["log", "HEAD", "--branches", "--not", "--remotes", "--oneline", "-n", "1"])
                if rc_sst != 0 or rc_sun != 0 or out_sst.strip() or out_sun.strip():
                    blockers.append("dirty_or_unpushed_submodule")
                    break

    # 4. Unpushed commits on HEAD (including detached HEAD) or local branches (against remotes)
    rc_unpushed, out_unpushed = _git_out(repo, ["log", "HEAD", "--branches", "--not", "--remotes", "--oneline", "-n", "1"])
    if rc_unpushed != 0:
        blockers.append("git_unpushed_check_failed")
    elif out_unpushed.strip():
        blockers.append("unpushed_local_commits")

    # 5. Active local ade_claims owned by lead_id (authoritative ade_claims schema, expiry, and ADE_STATE_DIR)
    import ade_claims as _claims  # noqa: PLC0415

    active_claims: list[dict[str, Any]] = []
    if claims_dir is None:
        try:
            active_claims = [c for c in _claims.list_claims(strict=True) if _claims.claim_state_active(c)]
        except _claims.ClaimsUnreadableError:
            blockers.append("claims_unreadable")
    elif claims_dir.is_dir():
        try:
            entries = sorted(p for p in claims_dir.iterdir() if p.suffix == ".json" and not p.name.startswith("."))
        except OSError:
            blockers.append("claims_unreadable")
            entries = []
        for entry in entries:
            try:
                raw = json.loads(entry.read_text(encoding="utf-8"))
            except (OSError, ValueError, RecursionError):
                blockers.append(f"claims_unreadable:{entry.name}")
                break
            if not isinstance(raw, dict):
                blockers.append(f"claims_unreadable:{entry.name}")
                break
            doc = _claims._sanitize(raw, entry.stem)
            if _claims.claim_state_active(doc):
                active_claims.append(doc)
    for doc in active_claims:
        owner = doc.get("owner") if isinstance(doc.get("owner"), dict) else {}
        owners = {owner.get("agent"), owner.get("record"), owner.get("session"), doc.get("lead")}
        if lead_id in owners:
            blockers.append(f"active_local_claim:{doc.get('id') or 'unknown'}")
            break

    # 6. In-flight workers (`STATUS: working` or `.done` missing `.done.ack`) under reports_dir/<lead_id>/
    rbase = reports_dir if reports_dir is not None else (Path.home() / ".local" / "state" / "agent-reports")
    lead_rdir = rbase / lead_id
    if lead_rdir.is_dir():
        for done_file in sorted(lead_rdir.glob("*.done")):
            ack_file = done_file.with_name(done_file.name + ".ack")
            if not ack_file.exists():
                blockers.append(f"unacked_worker_done:{done_file.name}")
                break
        for rep_file in sorted(lead_rdir.glob("*.md")):
            try:
                head = rep_file.read_text(encoding="utf-8", errors="replace")[:512]
            except OSError:
                continue
            first_line = head.splitlines()[0].strip() if head.splitlines() else ""
            if first_line == "STATUS: working":
                blockers.append(f"in_flight_worker:{rep_file.name}")
                break

    return {"ok": len(blockers) == 0, "blockers": blockers}


def begin_lead_transfer(
    client: Any,
    repo: str,
    *,
    predecessor_agent_id: str,
    target_host: str,
    target_server_id: str,
    attempt_id: str,
    now_ms: int | None = None,
    fence_ms: int = TRANSFER_FENCE_MS,
) -> dict[str, Any]:
    """Step 1: fence predecessor `P` by CAS `active(E, owner=P) -> transferring(E, candidate={target, deadline})`."""
    validate_repo_slug(repo)
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    if not isinstance(rec, dict) or rec.get("state") != "active":
        return {"status": "refused", "error": "lead is not in active state"}
    owner = rec.get("owner")
    if not isinstance(owner, dict) or owner.get("agent_id") != predecessor_agent_id:
        return {"status": "refused", "error": "caller is not the active lead owner"}

    epoch = int(rec["epoch"])
    xfer_rec: dict[str, Any] = {
        "repo": repo,
        "epoch": epoch,
        "state": "transferring",
        "owner": owner,
        "candidate": {
            "host": target_host,
            "server_id": target_server_id,
            "agent_id": None,
            "attempt_id": attempt_id,
            "fence_deadline_ms": t_ms + int(fence_ms),
        },
        "predecessor": rec.get("predecessor"),
    }
    try:
        new_seq, committed = client.cas_lead(repo, seq, xfer_rec)
    except FleetLeadConflictError:
        return {"status": "conflict", "epoch": epoch}
    return {"status": "transferring", "seq": new_seq, "epoch": epoch, "attempt_id": attempt_id, "record": committed}


def accept_lead_transfer(
    client: Any,
    repo: str,
    *,
    expected_seq: int,
    expected_epoch: int,
    attempt_id: str,
    successor_host: str,
    successor_server_id: str,
    successor_agent_id: str,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Step 2: sole atomic CAS commit by standby successor `S`: `transferring(E, attempt_id) -> active(E+1, owner=S)`."""
    validate_repo_slug(repo)
    if not UUID_RE.fullmatch(successor_agent_id):
        raise FleetLeadError(f"invalid successor_agent_id: {successor_agent_id!r}")
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if not isinstance(rec, dict) or seq != expected_seq or rec.get("state") != "transferring":
        return {"status": "aborted_fenced", "reason": "transfer_no_longer_pending"}
    cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
    if (
        int(rec.get("epoch") or 0) != int(expected_epoch)
        or cand is None
        or cand.get("attempt_id") != attempt_id
        or cand.get("host") != successor_host
        or cand.get("server_id") != successor_server_id
        or t_ms >= int(cand.get("fence_deadline_ms") or 0)
    ):
        return {"status": "aborted_fenced", "reason": "fence_expired_or_candidate_mismatch"}

    next_epoch = int(expected_epoch) + 1
    active_rec: dict[str, Any] = {
        "repo": repo,
        "epoch": next_epoch,
        "state": "active",
        "owner": {
            "host": successor_host,
            "server_id": successor_server_id,
            "agent_id": successor_agent_id,
        },
        "candidate": None,
        "predecessor": rec.get("owner"),
    }
    try:
        new_seq, committed = client.cas_lead(repo, expected_seq, active_rec)
    except FleetLeadConflictError:
        return {"status": "aborted_fenced", "reason": "cas_conflict_predecessor_rolled_back"}
    return {"status": "accepted", "seq": new_seq, "epoch": next_epoch, "record": committed}


def rollback_lead_transfer(
    client: Any,
    repo: str,
    *,
    predecessor_agent_id: str,
    abandoned_agent_id: str | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Step 3 rollback: after `fence_deadline_ms` elapses, `P` recovers ONLY by CAS-bumping `epoch` to `E+1`,
    permanently fencing any late successor `S`."""
    validate_repo_slug(repo)
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    if not isinstance(rec, dict) or rec.get("state") != "transferring":
        return {"status": "not_transferring", "state": rec.get("state") if isinstance(rec, dict) else None}
    owner = rec.get("owner")
    cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
    if not isinstance(owner, dict) or owner.get("agent_id") != predecessor_agent_id:
        return {"status": "refused", "error": "caller is not transferring owner"}
    fence_dl = int(cand.get("fence_deadline_ms") or 0) if cand else 0
    if t_ms < fence_dl:
        return {"status": "fence_not_expired", "fence_deadline_ms": fence_dl}

    next_epoch = int(rec["epoch"]) + 1
    rolled_rec: dict[str, Any] = {
        "repo": repo,
        "epoch": next_epoch,
        "state": "active",
        "owner": owner,
        "candidate": None,
        "predecessor": rec.get("predecessor"),
        "abandoned_candidate": {
            "host": cand.get("host") if cand else None,
            "server_id": cand.get("server_id") if cand else None,
            "agent_id": abandoned_agent_id or (cand.get("agent_id") if cand else None),
            "attempt_id": cand.get("attempt_id") if cand else None,
        },
    }
    try:
        new_seq, committed = client.cas_lead(repo, seq, rolled_rec)
    except FleetLeadConflictError:
        return {"status": "conflict_successor_already_committed"}
    return {"status": "rolled_back", "seq": new_seq, "epoch": next_epoch, "record": committed}


# ---------------------------------------------------------------------------
# Guard lookup helper for `ade_send_guard.py` & `ade-paseo-guard`
# ---------------------------------------------------------------------------

def lookup_lead_send_fence(
    agent_id: str,
    leads: list[dict[str, Any]] | None,
    *,
    now_ms: int | None = None,
) -> dict[str, Any] | None:
    """Inspect `ADE_FLEET_LEADS_V1` records for an agent being messaged via `paseo send`.

    - If `agent_id` is currently the `owner` of a `transferring` lead -> `{"action": "defer_transferring", ...}` (exit 4!)
    - If `agent_id` is the `predecessor` of an `active` lead whose `owner` moved -> `{"action": "redirect", ...}`!
    """
    if not leads or not isinstance(agent_id, str) or not agent_id:
        return None
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    for rec in leads:
        if not isinstance(rec, dict):
            continue
        state = rec.get("state")
        owner = rec.get("owner") if isinstance(rec.get("owner"), dict) else None
        pred = rec.get("predecessor") if isinstance(rec.get("predecessor"), dict) else None
        cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
        if state == "transferring" and owner and owner.get("agent_id") == agent_id:
            fence_dl = int(cand.get("fence_deadline_ms") or 0) if cand else 0
            return {
                "action": "defer_transferring",
                "repo": rec.get("repo"),
                "epoch": rec.get("epoch"),
                "fence_expired": bool(fence_dl and t_ms >= fence_dl),
                "target_host": cand.get("host") if cand else None,
            }
        if state == "active" and pred and pred.get("agent_id") == agent_id and owner and owner.get("agent_id") != agent_id:
            return {
                "action": "redirect",
                "repo": rec.get("repo"),
                "epoch": rec.get("epoch"),
                "target_agent_id": owner.get("agent_id"),
                "target_server_id": owner.get("server_id"),
                "target_host": owner.get("host"),
            }
    return None
