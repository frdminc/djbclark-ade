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
import math
import os
import re
import stat
import subprocess
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable

import ade_fleet_config as fleet_cfg
import ade_fleet_state as fleet_state

LEAD_STATES = frozenset({"active", "creating", "transferring"})
CREATE_FENCE_MS = 90_000
TRANSFER_FENCE_MS = 120_000
MAX_CLAIM_BYTES = 1 * 1024 * 1024
MAX_REPORT_HEAD_BYTES = 4096
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_FORBIDDEN_CHAR_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE)


class FleetLeadError(ValueError):
    """Raised on invalid or unsafe fleet lead authority operations."""


class FleetLeadConflictError(FleetLeadError):
    """Raised on NATS CAS sequence conflict for `ade.fleet.v1.lead.<repo>`."""


def _has_ctrl_or_bidi(text: str) -> bool:
    return any(ch == "\x00" or unicodedata.category(ch) in _FORBIDDEN_CHAR_CATEGORIES for ch in text)


def _strip_ctrl_or_bidi(text: str) -> str:
    return "".join(ch for ch in text if ch != "\x00" and unicodedata.category(ch) not in _FORBIDDEN_CHAR_CATEGORIES)


def _strict_nonempty_str(val: Any, label: str) -> str:
    if not isinstance(val, str) or not val or val != val.strip() or _has_ctrl_or_bidi(val):
        raise FleetLeadError(f"invalid {label}: {val!r}")
    return val


def _is_safe_lead_id(lead_id: Any) -> bool:
    return (
        isinstance(lead_id, str)
        and bool(lead_id)
        and lead_id == lead_id.strip()
        and "/" not in lead_id
        and "\\" not in lead_id
        and "." not in lead_id
        and not _has_ctrl_or_bidi(lead_id)
    )


def _strict_nonneg_int(val: Any, label: str) -> int:
    if type(val) is not int or val < 0:
        raise FleetLeadError(f"invalid {label}: {val!r}")
    return val


def _strict_pos_int(val: Any, label: str) -> int:
    if type(val) is not int or val <= 0:
        raise FleetLeadError(f"invalid {label}: {val!r}")
    return val


def _record_nonneg_int(val: Any, default: int | None = 0) -> int | None:
    if val is None:
        return default
    if type(val) is not int or val < 0:
        return None
    return val


def _safe_home() -> Path | None:
    raw = os.environ.get("HOME", "")
    if not isinstance(raw, str) or not raw or raw != raw.strip() or _has_ctrl_or_bidi(raw):
        return None
    p = Path(raw)
    if not p.is_absolute():
        return None
    return p


def _read_bounded_regular_file(path: Path, max_bytes: int, *, truncate: bool = False) -> bytes:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative int")
    try:
        path_s = os.fspath(path)
    except TypeError as exc:
        raise ValueError("invalid path") from exc
    if not isinstance(path_s, str) or not path_s or "\x00" in path_s:
        raise ValueError("invalid path")
    fd = os.open(path_s, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        if not truncate and st.st_size > max_bytes:
            raise ValueError("file exceeds maximum allowed size")
        limit = max_bytes if truncate else max_bytes + 1
        chunks: list[bytes] = []
        total = 0
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if not truncate and total > max_bytes:
            raise ValueError("file exceeds maximum allowed size")
        return b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _loads_strict_json(text: str) -> Any:
    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"non-finite JSON constant: {token!r}")

    def _strict_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise ValueError(f"non-finite JSON float: {token!r}")
        return val

    try:
        return json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
            parse_float=_strict_float,
        )
    except RecursionError as exc:
        raise ValueError("invalid JSON: recursion depth exceeded") from exc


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
            return False, f"invalid_repo_fleet_config:{_strip_ctrl_or_bidi(str(exc))}"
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
        expected_seq = _strict_nonneg_int(expected_seq, "expected_seq")
        if not isinstance(record, dict):
            raise FleetLeadError("fleet lead cas record must be a dict")
        try:
            res, err = self._client._call(
                "fleet lead cas",
                {"repo": repo, "expected_seq": expected_seq, "record": record},
            )
        except fleet_state.FleetStateConflictError as exc:
            raise FleetLeadConflictError(str(exc)) from exc
        if err is not None:
            raise FleetLeadError(f"fleet lead cas failed: {err}")
        if not isinstance(res, dict) or type(res.get("seq")) is not int or res["seq"] < 0:
            raise FleetLeadError("fleet lead cas returned invalid response")
        resp_rec = res.get("record")
        if resp_rec is not None and not isinstance(resp_rec, dict):
            raise FleetLeadError("fleet lead cas returned invalid record")
        return res["seq"], dict(resp_rec if resp_rec is not None else record)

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
    attempt_id = _strict_nonempty_str(attempt_id, "attempt_id")
    target_host = _strict_nonempty_str(target_host, "target_host")
    target_server_id = _strict_nonempty_str(target_server_id, "target_server_id")
    fence_ms = _strict_pos_int(fence_ms, "fence_ms")
    t_ms = int(time.time() * 1000) if now_ms is None else _strict_nonneg_int(now_ms, "now_ms")
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    if rec is not None and not isinstance(rec, dict):
        return {"status": "error", "error": "coord_bad_record"}

    cur_epoch = 0
    prev_owner: dict[str, Any] | None = None
    if rec is not None:
        parsed_epoch = _record_nonneg_int(rec.get("epoch"), default=None)
        if parsed_epoch is None:
            return {"status": "error", "error": "coord_bad_epoch"}
        cur_epoch = parsed_epoch
        state = rec.get("state")
        cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
        if state in ("creating", "transferring"):
            fence_dl = _record_nonneg_int(cand.get("fence_deadline_ms"), default=None) if cand is not None else None
            if fence_dl is None:
                return {"status": "error", "error": "coord_bad_fence_deadline"}
            if t_ms < fence_dl:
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
            "fence_deadline_ms": t_ms + fence_ms,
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
    expected_seq = _strict_nonneg_int(expected_seq, "expected_seq")
    epoch = _strict_nonneg_int(epoch, "epoch")
    attempt_id = _strict_nonempty_str(attempt_id, "attempt_id")
    host = _strict_nonempty_str(host, "host")
    server_id = _strict_nonempty_str(server_id, "server_id")
    if not isinstance(agent_id, str) or not UUID_RE.fullmatch(agent_id):
        raise FleetLeadError(f"invalid agent_id: {agent_id!r}")
    t_ms = int(time.time() * 1000) if now_ms is None else _strict_nonneg_int(now_ms, "now_ms")
    cur_seq, cur_rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    if cur_seq != expected_seq or not isinstance(cur_rec, dict) or cur_rec.get("state") != "creating":
        return {"status": "aborted_orphan", "epoch": epoch, "attempt_id": attempt_id, "agent_id": agent_id}
    cur_epoch = _record_nonneg_int(cur_rec.get("epoch"), default=None)
    if cur_epoch is None or cur_epoch != epoch:
        return {"status": "aborted_orphan", "epoch": epoch, "attempt_id": attempt_id, "agent_id": agent_id}
    cand = cur_rec.get("candidate") if isinstance(cur_rec.get("candidate"), dict) else None
    if (
        cand is None
        or cand.get("attempt_id") != attempt_id
        or cand.get("host") != host
        or cand.get("server_id") != server_id
    ):
        return {"status": "aborted_orphan", "epoch": epoch, "attempt_id": attempt_id, "agent_id": agent_id}
    fence_dl = _record_nonneg_int(cand.get("fence_deadline_ms"), default=None)
    if fence_dl is None or t_ms >= fence_dl:
        return {
            "status": "aborted_orphan",
            "reason": "fence_expired",
            "epoch": epoch,
            "attempt_id": attempt_id,
            "agent_id": agent_id,
        }
    eff_pred = predecessor if predecessor is not None else cur_rec.get("predecessor")
    active_rec: dict[str, Any] = {
        "repo": repo,
        "epoch": epoch,
        "state": "active",
        "owner": {"host": host, "server_id": server_id, "agent_id": agent_id},
        "candidate": None,
        "predecessor": eff_pred,
    }
    try:
        new_seq, committed = client.cas_lead(repo, expected_seq, active_rec)
    except FleetLeadConflictError:
        return {"status": "aborted_orphan", "epoch": epoch, "attempt_id": attempt_id, "agent_id": agent_id}
    return {"status": "active", "seq": new_seq, "epoch": epoch, "record": committed}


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
    t_ms = int(time.time() * 1000) if now_ms is None else _strict_nonneg_int(now_ms, "now_ms")
    if lead_record is None:
        return True
    if not isinstance(lead_record, dict):
        return True
    state = lead_record.get("state")
    owner = lead_record.get("owner") if isinstance(lead_record.get("owner"), dict) else None
    if (
        state in ("active", "transferring")
        and owner is not None
        and isinstance(agent_id, str)
        and bool(agent_id)
        and owner.get("agent_id") == agent_id
    ):
        # Active or transferring owner is never an orphan standby candidate.
        return False
    if state == "active":
        return True
    cand = lead_record.get("candidate") if isinstance(lead_record.get("candidate"), dict) else None
    if state == "creating" and cand is not None:
        if cand.get("attempt_id") != attempt:
            return True
        fence_dl = _record_nonneg_int(cand.get("fence_deadline_ms"), default=None)
        if fence_dl is None:
            return True
        return t_ms >= fence_dl
    return True


# ---------------------------------------------------------------------------
# 4-phase fenced cross-host handoff (`ade-self-session handoff`)
# ---------------------------------------------------------------------------

def _git_out(repo_dir: Path | str, args: list[str]) -> tuple[int, str]:
    if not isinstance(repo_dir, (str, Path)):
        return 1, ""
    repo_s = str(repo_dir)
    if not repo_s or "\x00" in repo_s:
        return 1, ""
    if not isinstance(args, (list, tuple)) or any(not isinstance(a, str) or "\x00" in a for a in args):
        return 1, ""
    try:
        r = subprocess.run(
            ["git", "-C", repo_s, *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return 1, ""
    if type(r.returncode) is not int:
        return 1, ""
    out = r.stdout if isinstance(r.stdout, str) else ""
    return r.returncode, out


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
    if not _is_safe_lead_id(lead_id):
        blockers.append("invalid_lead_id")
        return {"ok": False, "blockers": blockers}

    if not isinstance(repo_dir, (str, Path)):
        blockers.append("repo_missing")
        return {"ok": False, "blockers": blockers}
    repo_s = str(repo_dir)
    if not repo_s or "\x00" in repo_s or _has_ctrl_or_bidi(repo_s):
        blockers.append("repo_missing")
        return {"ok": False, "blockers": blockers}
    repo = Path(repo_s)

    ok_opt, why_opt = is_headless_lead_eligible(labels, repo_dir=repo)
    if not ok_opt:
        blockers.append(why_opt)

    try:
        repo_is_dir = repo.is_dir()
    except OSError:
        repo_is_dir = False
    if not repo_is_dir:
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
        try:
            repo_resolved = repo.resolve(strict=True)
        except (OSError, ValueError, RuntimeError):
            repo_resolved = None
        for ln in out_sub.splitlines():
            if not ln:
                continue
            if ln[0] in ("+", "-", "U"):
                blockers.append("dirty_or_uninit_submodule")
                break
            # Format: " <sha> <path> (<describe>)" or " <sha> <path>"
            parts = ln[1:].split(None, 2)
            if len(parts) >= 2:
                sub_rel = parts[1]
                if repo_resolved is None or "\x00" in sub_rel or _has_ctrl_or_bidi(sub_rel):
                    blockers.append("dirty_or_unpushed_submodule")
                    break
                try:
                    sub_raw = Path(sub_rel)
                    if sub_raw.is_absolute():
                        raise ValueError("absolute submodule path")
                    sub_path = (repo_resolved / sub_raw).resolve(strict=True)
                    sub_path.relative_to(repo_resolved)
                    if sub_path == repo_resolved:
                        raise ValueError("submodule resolves to repo root")
                except (OSError, ValueError, RuntimeError):
                    blockers.append("dirty_or_unpushed_submodule")
                    break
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
    else:
        claims_dir_path: Path | None = None
        if isinstance(claims_dir, (str, Path)):
            claims_dir_s = str(claims_dir)
            if claims_dir_s and "\x00" not in claims_dir_s and not _has_ctrl_or_bidi(claims_dir_s):
                claims_dir_path = Path(claims_dir_s)
        if claims_dir_path is None:
            blockers.append("claims_unreadable")
        else:
            try:
                has_claims_dir = claims_dir_path.is_dir()
            except OSError:
                blockers.append("claims_unreadable")
                has_claims_dir = False
            if has_claims_dir:
                try:
                    entries = sorted(p for p in claims_dir_path.iterdir() if p.suffix == ".json" and not p.name.startswith("."))
                except OSError:
                    blockers.append("claims_unreadable")
                    entries = []
                for entry in entries:
                    try:
                        raw_bytes = _read_bounded_regular_file(entry, MAX_CLAIM_BYTES, truncate=False)
                        raw = _loads_strict_json(raw_bytes.decode("utf-8"))
                    except (OSError, ValueError, RecursionError):
                        blockers.append(f"claims_unreadable:{_strip_ctrl_or_bidi(entry.name)}")
                        break
                    if not isinstance(raw, dict):
                        blockers.append(f"claims_unreadable:{_strip_ctrl_or_bidi(entry.name)}")
                        break
                    doc = _claims._sanitize(raw, entry.stem)
                    if _claims.claim_state_active(doc):
                        active_claims.append(doc)
    for doc in active_claims:
        owner = doc.get("owner") if isinstance(doc.get("owner"), dict) else {}
        if any(
            isinstance(val, str) and val == lead_id
            for val in (owner.get("agent"), owner.get("record"), owner.get("session"), doc.get("lead"))
        ):
            blockers.append(f"active_local_claim:{_strip_ctrl_or_bidi(str(doc.get('id') or 'unknown'))}")
            break

    # 6. In-flight workers (`STATUS: working` or `.done` missing `.done.ack`) under reports_dir/<lead_id>/
    rbase: Path | None = None
    if reports_dir is not None:
        if isinstance(reports_dir, (str, Path)):
            rbase_s = str(reports_dir)
            if rbase_s and "\x00" not in rbase_s and not _has_ctrl_or_bidi(rbase_s):
                rbase = Path(rbase_s)
        if rbase is None:
            blockers.append("reports_unreadable")
    else:
        safe_h = _safe_home()
        if safe_h is None:
            blockers.append("reports_unreadable")
        else:
            rbase = safe_h / ".local" / "state" / "agent-reports"

    if rbase is not None:
        lead_rdir = rbase / lead_id
        lead_rdir_ok = False
        try:
            rst = os.lstat(lead_rdir)
            if stat.S_ISDIR(rst.st_mode):
                lead_rdir_ok = True
            else:
                blockers.append("reports_unreadable")
        except FileNotFoundError:
            lead_rdir_ok = False
        except OSError:
            blockers.append("reports_unreadable")
        if lead_rdir_ok:
            try:
                done_files = sorted(lead_rdir.glob("*.done"))
                rep_files = sorted(lead_rdir.glob("*.md"))
            except OSError:
                blockers.append("reports_unreadable")
                done_files = []
                rep_files = []
            for done_file in done_files:
                ack_file = done_file.with_name(done_file.name + ".ack")
                try:
                    ast = os.lstat(ack_file)
                    ack_ok = stat.S_ISREG(ast.st_mode)
                except OSError:
                    ack_ok = False
                if not ack_ok:
                    blockers.append(f"unacked_worker_done:{_strip_ctrl_or_bidi(done_file.name)}")
                    break
            for rep_file in rep_files:
                try:
                    raw_head = _read_bounded_regular_file(rep_file, MAX_REPORT_HEAD_BYTES, truncate=True)
                    head = raw_head.decode("utf-8", errors="replace")
                except (OSError, ValueError):
                    blockers.append(f"reports_unreadable:{_strip_ctrl_or_bidi(rep_file.name)}")
                    break
                lines = head.splitlines()
                first_line = lines[0].strip() if lines else ""
                if first_line == "STATUS: working":
                    blockers.append(f"in_flight_worker:{_strip_ctrl_or_bidi(rep_file.name)}")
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
    predecessor_agent_id = _strict_nonempty_str(predecessor_agent_id, "predecessor_agent_id")
    target_host = _strict_nonempty_str(target_host, "target_host")
    target_server_id = _strict_nonempty_str(target_server_id, "target_server_id")
    attempt_id = _strict_nonempty_str(attempt_id, "attempt_id")
    fence_ms = _strict_pos_int(fence_ms, "fence_ms")
    t_ms = int(time.time() * 1000) if now_ms is None else _strict_nonneg_int(now_ms, "now_ms")
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    if not isinstance(rec, dict) or rec.get("state") != "active":
        return {"status": "refused", "error": "lead is not in active state"}
    owner = rec.get("owner")
    owner_agent_id = owner.get("agent_id") if isinstance(owner, dict) else None
    if not isinstance(owner_agent_id, str) or not owner_agent_id or owner_agent_id != predecessor_agent_id:
        return {"status": "refused", "error": "caller is not the active lead owner"}

    epoch = _record_nonneg_int(rec.get("epoch"), default=None)
    if epoch is None:
        return {"status": "error", "error": "coord_bad_epoch"}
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
            "fence_deadline_ms": t_ms + fence_ms,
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
    expected_seq = _strict_nonneg_int(expected_seq, "expected_seq")
    expected_epoch = _strict_nonneg_int(expected_epoch, "expected_epoch")
    attempt_id = _strict_nonempty_str(attempt_id, "attempt_id")
    successor_host = _strict_nonempty_str(successor_host, "successor_host")
    successor_server_id = _strict_nonempty_str(successor_server_id, "successor_server_id")
    if not isinstance(successor_agent_id, str) or not UUID_RE.fullmatch(successor_agent_id):
        raise FleetLeadError(f"invalid successor_agent_id: {successor_agent_id!r}")
    t_ms = int(time.time() * 1000) if now_ms is None else _strict_nonneg_int(now_ms, "now_ms")
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    if not isinstance(rec, dict) or seq != expected_seq or rec.get("state") != "transferring":
        return {"status": "aborted_fenced", "reason": "transfer_no_longer_pending"}
    cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
    cur_epoch = _record_nonneg_int(rec.get("epoch"), default=None)
    fence_dl = _record_nonneg_int(cand.get("fence_deadline_ms"), default=None) if cand is not None else None
    if (
        cur_epoch is None
        or cur_epoch != expected_epoch
        or cand is None
        or cand.get("attempt_id") != attempt_id
        or cand.get("host") != successor_host
        or cand.get("server_id") != successor_server_id
        or fence_dl is None
        or t_ms >= fence_dl
    ):
        return {"status": "aborted_fenced", "reason": "fence_expired_or_candidate_mismatch"}

    next_epoch = expected_epoch + 1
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
    predecessor_agent_id = _strict_nonempty_str(predecessor_agent_id, "predecessor_agent_id")
    t_ms = int(time.time() * 1000) if now_ms is None else _strict_nonneg_int(now_ms, "now_ms")
    seq, rec, err = client.get_lead(repo)
    if err is not None:
        return {"status": "error", "error": err}
    if not isinstance(rec, dict) or rec.get("state") != "transferring":
        return {"status": "not_transferring", "state": rec.get("state") if isinstance(rec, dict) else None}
    owner = rec.get("owner")
    cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
    owner_agent_id = owner.get("agent_id") if isinstance(owner, dict) else None
    if not isinstance(owner_agent_id, str) or not owner_agent_id or owner_agent_id != predecessor_agent_id:
        return {"status": "refused", "error": "caller is not transferring owner"}
    fence_dl = _record_nonneg_int(cand.get("fence_deadline_ms"), default=None) if cand is not None else None
    if fence_dl is None:
        return {"status": "error", "error": "coord_bad_fence_deadline"}
    if t_ms < fence_dl:
        return {"status": "fence_not_expired", "fence_deadline_ms": fence_dl}

    cur_epoch = _record_nonneg_int(rec.get("epoch"), default=None)
    if cur_epoch is None:
        return {"status": "error", "error": "coord_bad_epoch"}
    next_epoch = cur_epoch + 1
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
    t_ms = int(time.time() * 1000) if now_ms is None else _strict_nonneg_int(now_ms, "now_ms")
    for rec in leads:
        if not isinstance(rec, dict):
            continue
        state = rec.get("state")
        owner = rec.get("owner") if isinstance(rec.get("owner"), dict) else None
        pred = rec.get("predecessor") if isinstance(rec.get("predecessor"), dict) else None
        cand = rec.get("candidate") if isinstance(rec.get("candidate"), dict) else None
        if state == "transferring" and owner and owner.get("agent_id") == agent_id:
            fence_dl = _record_nonneg_int(cand.get("fence_deadline_ms"), default=0) if cand is not None else 0
            return {
                "action": "defer_transferring",
                "repo": rec.get("repo"),
                "epoch": _record_nonneg_int(rec.get("epoch"), default=None),
                "fence_expired": bool(fence_dl is not None and fence_dl > 0 and t_ms >= fence_dl),
                "target_host": cand.get("host") if cand else None,
            }
        if state == "active" and pred and pred.get("agent_id") == agent_id and owner and owner.get("agent_id") != agent_id:
            return {
                "action": "redirect",
                "repo": rec.get("repo"),
                "epoch": _record_nonneg_int(rec.get("epoch"), default=None),
                "target_agent_id": owner.get("agent_id"),
                "target_server_id": owner.get("server_id"),
                "target_host": owner.get("host"),
            }
    return None
