"""Controlled local pilot retirement gate. No inferred remote process authority.

Native archive closes runtime by documented contract; explicit birth identities
and workspace census provide independent local exit evidence. Missing observables
block, never authorize takeover. Invoked by an external controller, not the dying
predecessor provider itself.
"""
from __future__ import annotations
import base64
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import stat
import subprocess
import tempfile
import time
import uuid
from ade_coord import config, call, metric, CoordinationError, _sibling
Resources = _sibling("ade_coord_resources").Resources
process_identity = _sibling("ade_coord_resources").process_identity
same_process = _sibling("ade_coord_resources").same_process
admission = _sibling("ade_coord_resources").admission
mark_admission = _sibling("ade_coord_resources").mark_admission
admission_marker_path = _sibling("ade_coord_resources").admission_marker_path

SUPPORTED_RETIREMENT_PROVIDERS = ("antigravity", "claude", "codex", "pi")
MAX_CHECKPOINT_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
CANARY_IDLE_ATTEMPTS = 10
CANARY_IDLE_BACKOFF_S = 1.0
_FILE_PART_RE = re.compile(r"^[A-Za-z0-9._+-]{1,128}\Z")


DAEMON_STATUS_ATTEMPTS = 3
DAEMON_STATUS_BACKOFF_S = 1.0


def _status_complete(status):
    """A daemon-status readback names both the running version and the server."""
    return (
        isinstance(status, dict)
        and isinstance(status.get("daemonVersion"), str) and bool(status["daemonVersion"])
        and isinstance(status.get("serverId"), str) and bool(status["serverId"])
    )


def native(*args):
    if args == ("daemon-status",):
        return _native_daemon_status_once()
    started = time.monotonic()
    try:
        if args and args[0] == "run":
            argv = ["paseo", "agent", "run", "--json", *args[1:]]
            timeout = 60
        else:
            argv = ["paseo", "agent", *args, "--json"]
            timeout = 30
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=True)
        metric("native " + args[0], time.monotonic() - started, len(json.dumps(args)), len(result.stdout))
        return json.loads(result.stdout)
    except Exception:  # noqa: BLE001 - fails closed: any native failure is the opaque NATIVE_RETIREMENT_UNKNOWN
        raise CoordinationError("NATIVE_RETIREMENT_UNKNOWN") from None


def _native_daemon_status_once(*, run=subprocess.run):
    """One `paseo daemon status --json` read; a failed or unparsable read is None (unknown).

    Re-reading is `_live_daemon_status`'s job, so every native_call (this one, the
    self-session bridge, test doubles) gets the same bounded retry.
    """
    started = time.monotonic()
    try:
        result = run(["paseo", "daemon", "status", "--json"], capture_output=True, text=True, timeout=30, check=True)
        status = json.loads(result.stdout)
    except Exception:  # noqa: BLE001 - fails closed: an unreadable status is unknown, never a mismatch
        return None
    metric("native daemon-status", time.monotonic() - started, 0, len(result.stdout))
    return status


def _live_daemon_status(native_call, *, attempts=DAEMON_STATUS_ATTEMPTS, backoff=DAEMON_STATUS_BACKOFF_S, sleep=None):
    """Live status from an injected or real native_call, re-read while the daemon is too busy to answer.

    A loaded daemon answers with local fields only plus a `note` (DAEMON_REQUEST_TIMEOUT,
    "Cannot connect ... Connection timed out") and no `daemonVersion`. That is an unknown
    readback, not a different version: it is re-read (sleeping backoff, then 2*backoff)
    and then reported as DAEMON_STATUS_UNAVAILABLE, never compared against a contract.
    A native_call that raises CoordinationError counts as one incomplete read.
    `sleep` defaults to time.sleep looked up at call time, so a patched time.sleep applies.
    """
    if sleep is None:
        sleep = time.sleep
    for attempt in range(attempts):
        try:
            live = native_call("daemon-status")
        except CoordinationError:
            live = None
        if _status_complete(live):
            return live
        if attempt + 1 < attempts:
            sleep(backoff * (2 ** attempt))
    raise CoordinationError("DAEMON_STATUS_UNAVAILABLE")


def census(path, *, timeout=30):
    try:
        result = subprocess.run(["lsof", "-t", "+D", path], capture_output=True, text=True, timeout=timeout, check=False)
        if result.returncode not in (0, 1) or result.stderr.strip():
            raise ValueError()
        return sorted({int(pid) for pid in result.stdout.split()})
    except Exception:  # noqa: BLE001 - fails closed: any census failure is the opaque WORKSPACE_CENSUS_UNKNOWN
        raise CoordinationError("WORKSPACE_CENSUS_UNKNOWN") from None


def _validate_identities(items, code):
    if not isinstance(items, list):
        raise CoordinationError(code)
    for identity in items:
        if (
            not isinstance(identity, dict)
            or type(identity.get("pid")) is not int
            or identity["pid"] <= 0
            or type(identity.get("pgid")) is not int
            or identity["pgid"] <= 0
            or not isinstance(identity.get("birth"), str)
            or not identity["birth"]
            or not isinstance(identity.get("boot"), str)
            or not identity["boot"]
        ):
            raise CoordinationError(code)


def _filter_allowed_pids(pids, allowed_identities, inspect_fn):
    if not pids or not allowed_identities:
        return list(pids)
    remaining = []
    for pid in pids:
        try:
            observed = inspect_fn(pid)
        except Exception:  # noqa: BLE001 - fails closed: a pid whose identity probe fails stays in the remaining set
            remaining.append(pid)
            continue
        if any(same_process(observed, allowed) for allowed in allowed_identities):
            continue
        remaining.append(pid)
    return remaining


def _manifest_contracts(manifest):
    contracts = []
    single = manifest.get("retirement_contract")
    if isinstance(single, dict):
        contracts.append(single)
    multi = manifest.get("retirement_contracts")
    if isinstance(multi, dict):
        for prov, entry in multi.items():
            if isinstance(entry, dict):
                contracts.append({"provider": prov, **entry} if "provider" not in entry else entry)
    elif isinstance(multi, list):
        for entry in multi:
            if isinstance(entry, dict):
                contracts.append(entry)
    return contracts


class ContractMismatchError(CoordinationError):
    """RUNNING_DAEMON_CONTRACT_MISMATCH naming the live {provider, daemon_version, server} triple."""

    def __init__(self, *, provider, daemon_version, server):
        self.code = "RUNNING_DAEMON_CONTRACT_MISMATCH"
        self.missing = {
            "provider": provider,
            "daemon_version": daemon_version,
            "server": server,
        }
        super().__init__(
            "RUNNING_DAEMON_CONTRACT_MISMATCH: missing verified retirement contract for "
            + json.dumps(self.missing, sort_keys=True)
        )


class DaemonServerMismatchError(CoordinationError):
    """DAEMON_SERVER_MISMATCH keeping dynamic server IDs out of error.code."""

    def __init__(self, *, expected, running):
        self.code = "DAEMON_SERVER_MISMATCH"
        super().__init__(
            f"DAEMON_SERVER_MISMATCH: expected {expected!r}, running {running!r}"
        )


def _verify_close_contract(contract, *, cfg, prior, native_call, source=None, legacy_codex=False, live=None):
    # `live` is a complete status the caller already read; passing it keeps one
    # bounded status check per decision (no second read, no read-A/verify-B gap).
    manifest = json.loads(Path(cfg["generation_manifest"]).read_text())
    if live is None:
        live = _live_daemon_status(native_call)
    if live.get("daemonVersion") != contract.get("daemon_version") or live.get("serverId") != contract.get("server"):
        provider = source.get("Provider") if isinstance(source, dict) and source.get("Provider") else contract.get("provider")
        raise ContractMismatchError(
            provider=provider,
            daemon_version=live.get("daemonVersion"),
            server=live.get("serverId"),
        )
    if contract.get("server") != prior["owner"]["server"] or contract.get("verified") is not True:
        raise CoordinationError("LIVE_DAEMON_CLOSE_CONTRACT_NOT_VERIFIED")
    prov = contract.get("provider")
    if legacy_codex:
        if manifest.get("retirement_contract") != contract or prov != "codex":
            raise CoordinationError("LIVE_DAEMON_CLOSE_CONTRACT_NOT_VERIFIED")
    else:
        if prov not in SUPPORTED_RETIREMENT_PROVIDERS:
            raise CoordinationError("LIVE_DAEMON_CLOSE_CONTRACT_NOT_VERIFIED")
        if contract not in _manifest_contracts(manifest):
            raise CoordinationError("LIVE_DAEMON_CLOSE_CONTRACT_NOT_VERIFIED")
    if source is not None and source.get("Provider") != prov:
        raise CoordinationError("UNSUPPORTED_PROVIDER_CLOSE_CONTRACT")


def _replacement_close_contract(saved, *, cfg, prior, native_call):
    live = _live_daemon_status(native_call)
    server, version = live.get("serverId"), live.get("daemonVersion")
    provider = saved.get("provider")
    if (
        server != prior["owner"]["server"] or server != saved.get("server")
        or not isinstance(version, str) or not version or version == saved.get("daemon_version")
        or provider not in SUPPORTED_RETIREMENT_PROVIDERS or saved.get("verified") is not True
    ):
        return None
    manifest = json.loads(Path(cfg["generation_manifest"]).read_text())
    replacement = next((
        contract for contract in _manifest_contracts(manifest)
        if contract.get("provider") == provider and contract.get("server") == server
        and contract.get("daemon_version") == version and contract.get("verified") is True
    ), None)
    if replacement is not None:
        source = native_call("inspect", prior["owner"]["agent"])
        if source.get("Archived") is not False:
            return None
        _verify_close_contract(replacement, cfg=cfg, prior=prior, native_call=native_call, source=source, live=live)
    return replacement


def _drain_started(root, role, prior, attempt):
    # The local fence is written before the broker transition. An active broker
    # snapshot alone cannot rule out interruption between those two writes.
    try:
        marker = json.loads(admission_marker_path(root, role).read_text())
    except FileNotFoundError:
        return False
    return marker.get("attempt_id") == attempt or (
        marker.get("generation") == prior["generation"]
        and marker.get("ownership_epoch") == prior["ownership_epoch"]
    )


def local_role_claims(role):
    module=_sibling("ade_claims");directory=module.claims_dir()
    if not directory.exists():return []
    try:
        if directory.is_symlink() or not directory.is_dir():raise ValueError()
        rows=[]
        for file in directory.iterdir():
            if file.suffix!=".json" or file.name.startswith("."):continue
            if file.is_symlink():raise ValueError()
            claim=module.read_claim(file.stem)
            if claim is None:raise ValueError()
            if "coordination" not in claim:continue
            marker=claim["coordination"]
            if not isinstance(marker,dict) or not isinstance(marker.get("role_id"),str) or not isinstance(marker.get("generation"),str):raise ValueError()
            if marker.get("role_id")==role and claim.get("state")=="active":rows.append(claim)
        return rows
    except Exception:  # noqa: BLE001 - fails closed: any failure is the opaque LOCAL_ROLE_CLAIM_CENSUS_UNKNOWN
        raise CoordinationError("LOCAL_ROLE_CLAIM_CENSUS_UNKNOWN") from None


def _valid_owner(owner):
    return isinstance(owner, dict) and all(isinstance(owner.get(k), str) and owner[k] for k in ("host", "server", "agent"))


def _verify_role_resources(cfg, role, prior, root, bindings_list, resource_free, *, expected_resources=None, check_jobs=True):
    read_claim = _sibling("ade_claims").read_claim
    bindings = {claim: binding for claim, binding in cfg["claims"].items() if binding["role_id"] == role}
    resources = sorted({path for binding in bindings.values() for path in binding["resources"]})
    if resource_free:
        marked = local_role_claims(role)
        if resources or bindings or marked or bindings_list:
            raise CoordinationError("RESOURCE_FREE_SCOPE_MISMATCH")
        return
    target = sorted(bindings_list) if expected_resources is None else expected_resources
    if resources != target or sorted(bindings_list) != target or not bindings:
        raise CoordinationError("ALL_BOUND_RESOURCES_REQUIRED")
    jobs = Resources(root / "jobs") if check_jobs else None
    try:
        for claim_id, binding in bindings.items():
            claim = read_claim(claim_id)
            if (
                not claim
                or claim.get("coordination") != {"role_id": role, "generation": cfg["generation"]}
                or claim["owner"]["agent"] != prior["owner"]["agent"]
                or claim["path"] not in binding["resources"]
            ):
                raise CoordinationError("CLAIM_PROJECTION_MISMATCH")
            if jobs is not None and not jobs.quiescence(claim_id, prior)["jobs_stopped"]:
                raise CoordinationError("TRACKED_JOBS_NOT_QUIESCENT")
    finally:
        if jobs is not None:
            jobs.close()


def _read_checkpoint(path):
    with Path(path).open("rb") as stream:
        checkpoint = stream.read(MAX_CHECKPOINT_BYTES + 1)
        os.fsync(stream.fileno())
    if len(checkpoint) > MAX_CHECKPOINT_BYTES:
        raise CoordinationError("CHECKPOINT_TOO_LARGE")
    return checkpoint


def transfer(request, *, cfg=None, native_call=native, inspect=process_identity, users=census, protocol=call, _authorized_self_handoff=False):
    cfg = cfg or config(); role = request["role_id"]
    settings = cfg["roles"].get(role, {})
    if settings.get("controlled_pilot") is not True:
        raise CoordinationError("CONTROLLED_PILOT_REQUIRED")
    next_owner = request["next_owner"]
    allowed_identities = request.get("allowed_identities") or []
    _validate_identities(allowed_identities, "ALLOWED_IDENTITY_INVALID")
    authorized_self = _authorized_self_handoff is True
    bind_successor_alias = request.get("bind_successor_alias") is True or authorized_self
    root = Path(cfg["state_dir"]); root.mkdir(parents=True, mode=0o700, exist_ok=True)
    # One machine writer per role. Never hold a SQLite transaction across network.
    lock_fd = os.open(root / "handoff.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    db = None
    barrier = None
    barrier_entered = False
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        barrier = admission(root)
        barrier.__enter__()
        barrier_entered = True
        file = root / "handoff.sqlite"
        fd = os.open(file, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600); os.close(fd)
        db = sqlite3.connect(file, timeout=10)
        db.executescript("""PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS handoffs(role TEXT PRIMARY KEY, intent TEXT NOT NULL, checkpoint BLOB NOT NULL, evidence TEXT);
          CREATE TABLE IF NOT EXISTS handoff_attempts(role TEXT,attempt TEXT,prior_epoch INTEGER NOT NULL,intent TEXT NOT NULL,checkpoint BLOB NOT NULL,evidence TEXT,status TEXT NOT NULL,result TEXT,PRIMARY KEY(role,attempt));
          CREATE UNIQUE INDEX IF NOT EXISTS one_unfinished_handoff ON handoff_attempts(role) WHERE status!='complete';""")
        # Preserve the old journal intact and migrate each attempt conservatively;
        # authoritative transfer/projection is reconciled before marking complete.
        with db:
            for legacy_role,packed,blob,proof in db.execute("SELECT role,intent,checkpoint,evidence FROM handoffs").fetchall():
                legacy=json.loads(packed)
                db.execute("INSERT OR IGNORE INTO handoff_attempts VALUES (?,?,?,?,?,?,'pending',NULL)",(legacy_role,legacy["attempt_id"],legacy["initial"]["record"]["ownership_epoch"],packed,blob,proof))
        attempt=request["attempt_id"]
        old=db.execute("SELECT intent,checkpoint,evidence,status,result FROM handoff_attempts WHERE role=? AND attempt=?",(role,attempt)).fetchone()
        if old:
            intent=json.loads(old[0]);checkpoint=bytes(old[1]);evidence=json.loads(old[2]) if old[2] else {}
            if intent["next_owner"] != next_owner:
                raise CoordinationError("EXISTING_HANDOFF_REQUIRES_SAME_ATTEMPT")
            if old[3]=="complete":
                # Historical retry may observe a later epoch. Never re-project its
                # old target or re-run native retirement/ownership changes.
                live=protocol("role get",{"role_id":role},cfg=cfg)
                return {"status":"already-complete","role":live,"attempt_result":json.loads(old[4]),"historical":True}
        else:
            if db.execute("SELECT attempt FROM handoff_attempts WHERE role=? AND status!='complete'",(role,)).fetchone():
                raise CoordinationError("UNFINISHED_HANDOFF_MUST_RECONCILE_FIRST")
            initial=protocol("role get",{"role_id":role},cfg=cfg)
            enrolled_successors = settings.get("successors") or initial["record"].get("successors") or []
            if not authorized_self and next_owner not in enrolled_successors:
                raise CoordinationError("SUCCESSOR_NOT_EXPLICITLY_ENROLLED")
            if initial["record"]["state"]!="active":
                raise CoordinationError("UNJOURNALED_LIFECYCLE_UNKNOWN")
            resource_free=settings.get("resource_free") is True
            local_bindings={key:value for key,value in cfg["claims"].items() if value["role_id"]==role}
            marked=local_role_claims(role)
            if resource_free and (initial["record"]["bindings"] or local_bindings or marked):
                raise CoordinationError("RESOURCE_FREE_SCOPE_MISMATCH")
            remote=any(next_owner[key]!=initial["record"]["owner"][key] for key in ("host","server"))
            if remote and not resource_free:
                raise CoordinationError("REMOTE_RESOURCE_ADAPTER_REQUIRED")
            checkpoint = _read_checkpoint(request["checkpoint_path"])
            static_runtime = settings.get("runtime")
            if (
                isinstance(static_runtime, dict)
                and static_runtime.get("owner") == initial["record"]["owner"]
                and static_runtime.get("ownership_epoch") == initial["record"]["ownership_epoch"]
            ):
                runtime_spec = static_runtime
            else:
                runtime_spec = request.get("runtime") or static_runtime
            intent={"initial":initial,"next_owner":next_owner,"attempt_id":attempt,"checkpoint_digest":hashlib.sha256(checkpoint).hexdigest(),"runtime":runtime_spec,"resources":sorted(initial["record"]["bindings"]),"resource_free":resource_free,"bind_successor_alias":bind_successor_alias,"authorized_self_handoff":authorized_self}
            evidence={}
            with db:
                db.execute("INSERT INTO handoff_attempts VALUES (?,?,?,?,?,NULL,'pending',NULL)",(role,attempt,initial["record"]["ownership_epoch"],json.dumps(intent,sort_keys=True),checkpoint))
        def finish(current):
            mark_admission(root,role,intent["initial"]["record"],"retired",attempt)
            with db:
                db.execute("UPDATE handoff_attempts SET status='transferred',result=? WHERE role=? AND attempt=?",(json.dumps(current,sort_keys=True),role,attempt))
            result=project(current,cfg)
            with db:
                db.execute("UPDATE handoff_attempts SET status='complete' WHERE role=? AND attempt=?",(role,attempt))
            return result
        initial = intent["initial"]; prior = initial["record"]
        if prior["generation"] != cfg["generation"] or prior["owner"]["host"] != cfg["identity"]["host"] or prior["owner"]["server"] != cfg["identity"]["server"]:
            raise CoordinationError("REMOTE_OR_STALE_GENERATION_RETIREMENT_BLOCKED")
        def save():
            with db:
                db.execute("UPDATE handoff_attempts SET evidence=? WHERE role=? AND attempt=?", (json.dumps(evidence,sort_keys=True), role, attempt))
        current = protocol("role get", {"role_id": role}, cfg=cfg)
        if current["record"]["owner"] == next_owner and current["record"]["ownership_epoch"] == prior["ownership_epoch"] + 1:
            if current["record"].get("handoff",{}).get("checkpoint_digest") != intent["checkpoint_digest"]:
                raise CoordinationError("UNKNOWN_TRANSFER_PROVENANCE")
            return finish(current)
        runtime = intent["runtime"]
        if not runtime or runtime.get("owner") != prior["owner"] or runtime.get("ownership_epoch") != prior["ownership_epoch"]:
            raise CoordinationError("BOUND_PROVIDER_RETIREMENT_CONTRACT_REQUIRED")
        _validate_identities(runtime.get("processes", []), "BOUND_PROVIDER_IDENTITY_INVALID")
        codex_contract = runtime.get("codex_close_contract")
        close_contract = runtime.get("close_contract")
        active_contract = codex_contract or close_contract
        if not runtime.get("processes") and not active_contract:
            raise CoordinationError("BOUND_PROVIDER_BIRTH_IDENTITIES_OR_AUDITED_CLOSE_REQUIRED")
        if active_contract:
            pre_drain_retry = (
                old is not None and authorized_self and intent.get("authorized_self_handoff") is True
                and old[3] == "pending" and old[4] is None and evidence == {}
                and current == initial and prior["state"] == "active"
                and not _drain_started(root, role, prior, attempt)
            )
            replacement = None
            try:
                _verify_close_contract(active_contract, cfg=cfg, prior=prior, native_call=native_call, legacy_codex=bool(codex_contract and not close_contract))
            except CoordinationError as error:
                if getattr(error, "code", str(error)) != "RUNNING_DAEMON_CONTRACT_MISMATCH" or not pre_drain_retry:
                    raise
                replacement = _replacement_close_contract(active_contract, cfg=cfg, prior=prior, native_call=native_call)
                if replacement is None or protocol("role get", {"role_id": role}, cfg=cfg) != initial:
                    raise
            if pre_drain_retry and (replacement is not None or intent.get("prior_close_contracts")):
                # Check the supplied checkpoint before updating the journal or
                # resuming a refresh interrupted before the admission fence.
                if _read_checkpoint(request["checkpoint_path"]) != checkpoint:
                    raise CoordinationError("HANDOFF_CHECKPOINT_CHANGED")
            if replacement is not None:
                intent.setdefault("prior_close_contracts", []).append(active_contract)
                runtime.pop("codex_close_contract", None)
                runtime["close_contract"] = active_contract = replacement
                with db:
                    db.execute("UPDATE handoff_attempts SET intent=? WHERE role=? AND attempt=?", (
                        json.dumps(intent, sort_keys=True), role, attempt,
                    ))
        resource_free=intent.get("resource_free",False)
        if resource_free != (settings.get("resource_free") is True):
            raise CoordinationError("RESOURCE_SCOPE_CHANGED_DURING_HANDOFF")
        if (next_owner["host"] != prior["owner"]["host"] or next_owner["server"] != prior["owner"]["server"]) and not resource_free:
            raise CoordinationError("REMOTE_RESOURCE_ADAPTER_REQUIRED")
        if cfg["aliases"].get(prior["owner"]["agent"]) != role:
            raise CoordinationError("PERSISTED_ROLE_ALIASES_REQUIRED")
        need_alias_bind = cfg["aliases"].get(next_owner["agent"]) != role
        eff_authorized_self = authorized_self or intent.get("authorized_self_handoff") is True
        eff_bind_alias = bind_successor_alias or intent.get("bind_successor_alias") is True
        if need_alias_bind and not eff_bind_alias:
            raise CoordinationError("PERSISTED_ROLE_ALIASES_REQUIRED")
        enrolled_successors = settings.get("successors") or initial["record"].get("successors") or []
        if not eff_authorized_self and next_owner not in enrolled_successors:
            raise CoordinationError("SUCCESSOR_NO_LONGER_ENROLLED")
        if current["record"]["owner"] != prior["owner"] or current["record"]["ownership_epoch"] != prior["ownership_epoch"]:
            raise CoordinationError("HANDOFF_AUTHORITY_CHANGED")
        mark_admission(root,role,prior,"draining",attempt)
        def verify_resources():
            _verify_role_resources(
                cfg,
                role,
                prior,
                root,
                current["record"]["bindings"],
                resource_free,
                expected_resources=intent["resources"],
                check_jobs=True,
            )
        def _upload_and_verify_checkpoint():
            if not evidence.get("checkpoint"):
                artifact = protocol("artifact upload", {"base64":base64.b64encode(checkpoint).decode(),"media_type":"text/markdown"},cfg=cfg)
                if artifact["sha256"] != intent["checkpoint_digest"]:
                    raise CoordinationError("CHECKPOINT_RETRIEVAL_DIGEST_MISMATCH")
                readback = protocol("artifact read", {"artifact": artifact}, cfg=cfg)
                if isinstance(readback, dict) and isinstance(readback.get("base64"), str):
                    if hashlib.sha256(base64.b64decode(readback["base64"])).hexdigest() != intent["checkpoint_digest"]:
                        raise CoordinationError("CHECKPOINT_RETRIEVAL_DIGEST_MISMATCH")
                evidence["checkpoint"] = artifact
                save()
            else:
                protocol("artifact read", {"artifact": evidence["checkpoint"]}, cfg=cfg)
            return evidence["checkpoint"]
        def _run_census(allow_predecessor=False):
            census_map = {}
            proc_list = list(runtime.get("processes", []))
            allowed = list(allowed_identities) + (proc_list if allow_predecessor else [])
            # In close-contract-only mode (processes=[]), predecessor PIDs cannot be known before
            # archive; still validate path availability and lsof census here, then enforce 0 users
            # strictly after archive on post_census and resume.
            strict = (not allow_predecessor) or bool(proc_list)
            for path in intent["resources"]:
                if not Path(path).is_absolute() or not Path(path).is_dir():
                    raise CoordinationError("RESOURCE_PATH_UNAVAILABLE")
                pids = _filter_allowed_pids(users(path), allowed, inspect)
                census_map[path] = pids
                if strict and pids:
                    raise CoordinationError("WORKSPACE_PROCESS_USERS_REMAIN")
            return census_map
        if current["record"]["state"] == "active":
            if current != initial:
                raise CoordinationError("INITIAL_ROLE_REVISION_CHANGED")
            try:
                current = protocol("role transition", {"snapshot":current,"state":"draining"},cfg=cfg)
            except CoordinationError:
                current = protocol("role get", {"role_id":role},cfg=cfg)
                if current["record"]["state"] != "draining" or current["record"]["owner"] != prior["owner"] or current["record"]["ownership_epoch"] != prior["ownership_epoch"]:
                    raise
        if current["record"]["state"] == "draining":
            if evidence.get("draining_revision",current["revision"]) != current["revision"]:
                raise CoordinationError("DRAINING_REVISION_CHANGED")
            evidence["draining_revision"] = current["revision"]; save()
            verify_resources()
            if _sibling("ade_coord_wake").blockers(cfg,role,prior["ownership_epoch"]):
                raise CoordinationError("WAKE_OUTCOME_UNKNOWN")
            operations = protocol("shared-operation list", {"role_id":role},cfg=cfg)
            if any(op["record"]["state"] == "UNKNOWN" for op in operations):
                raise CoordinationError("SHARED_OPERATION_UNKNOWN")
            source = native_call("inspect",prior["owner"]["agent"])
            if active_contract and source.get("Provider") != active_contract.get("provider"):
                raise CoordinationError("UNSUPPORTED_PROVIDER_CLOSE_CONTRACT")
            # Upload and verify checkpoint + run initial census BEFORE archiving predecessor (#1125).
            pre_census = _run_census(allow_predecessor=True)
            artifact = _upload_and_verify_checkpoint()
            if source.get("Archived") is not True:
                if source.get("Status") != "idle" or source.get("PendingPermissions") != []:
                    raise CoordinationError("PREDECESSOR_NOT_READY_FOR_EXPLICIT_RETIREMENT")
                if evidence.get("archive_attempted") and not evidence.get("archive_completed"):
                    raise CoordinationError("ARCHIVE_OUTCOME_UNKNOWN_RECONCILE_ENDPOINT")
                evidence["archive_attempted"] = True; save()
                native_call("archive",prior["owner"]["agent"])
                evidence["archive_completed"] = True; save()
            retired = native_call("inspect",prior["owner"]["agent"])
            if retired.get("Archived") is not True:
                raise CoordinationError("RUNTIME_ARCHIVE_NOT_CONFIRMED")
            if active_contract:
                if retired.get("Status") != "closed":
                    raise CoordinationError("PROVIDER_RUNTIME_NOT_CLOSED")
                if not evidence.get("archive_completed"):
                    proof = request.get("archive_reconciliation")
                    if not proof or proof.get("agent") != prior["owner"]["agent"] or proof.get("draining_revision") != current["revision"] or proof.get("completed") is not True or not proof.get("endpoint_evidence"):
                        raise CoordinationError("ARCHIVE_OUTCOME_UNKNOWN_RECONCILE_ENDPOINT")
                    evidence["archive_reconciliation"] = proof; save()
            for identity in runtime.get("processes",[]):
                if same_process(inspect(identity["pid"]), identity):
                    raise CoordinationError("PROVIDER_PROCESS_STILL_PRESENT")
            census_evidence = _run_census(allow_predecessor=False)
            evidence.update({"pre_archive_census":pre_census,"census":census_evidence,"runtime":runtime,"checkpoint":artifact,"resource_manifest_digest":hashlib.sha256(json.dumps(intent["resources"],sort_keys=True).encode()).hexdigest()}); save()
            proof = {"prior_revision":current["revision"],"prior_epoch":prior["ownership_epoch"],"prior_owner":prior["owner"],"processes_stopped":True,"jobs_stopped":True,"operations_reconciled":True,"resource_manifest_digest":evidence["resource_manifest_digest"],"checkpoint_digest":intent["checkpoint_digest"]}
            current = protocol("role transition", {"snapshot":current,"state":"quiescent","quiescence":proof},cfg=cfg,_retirement_proof=True)
        if current["record"]["state"] in ("quiescent","checkpointed"):
            if not evidence.get("checkpoint") or current["record"].get("quiescence",{}).get("prior_revision") != evidence.get("draining_revision"):
                raise CoordinationError("PERSISTED_RETIREMENT_EVIDENCE_REQUIRED")
            verify_resources()
            # Recheck evidence at resumption; saved booleans do not hide a new
            # process, restored object, unknown operation or unclosed runtime.
            retired = native_call("inspect",prior["owner"]["agent"])
            if retired.get("Archived") is not True or (active_contract and retired.get("Status") != "closed"):
                raise CoordinationError("RETIRED_RUNTIME_CHANGED")
            for identity in runtime.get("processes",[]):
                if same_process(inspect(identity["pid"]),identity):
                    raise CoordinationError("PROVIDER_PROCESS_STILL_PRESENT")
            _run_census(allow_predecessor=False)
            protocol("artifact read", {"artifact":evidence["checkpoint"]},cfg=cfg)
            if _sibling("ade_coord_wake").blockers(cfg,role,prior["ownership_epoch"]):
                raise CoordinationError("WAKE_OUTCOME_UNKNOWN")
            if any(op["record"]["state"] == "UNKNOWN" for op in protocol("shared-operation list",{"role_id":role},cfg=cfg)):
                raise CoordinationError("SHARED_OPERATION_UNKNOWN")
            if current["record"]["state"] == "quiescent":
                current = protocol("role transition", {"snapshot":current,"state":"checkpointed","checkpoint_digest":intent["checkpoint_digest"]},cfg=cfg,_retirement_proof=True)
            try:
                current = protocol("role transfer", {"snapshot":current,"priorOwner":prior["owner"],"priorEpoch":prior["ownership_epoch"],"nextOwner":next_owner,"quiescence":current["record"]["quiescence"],"checkpoint_digest":intent["checkpoint_digest"],"bind_alias":bool(need_alias_bind and eff_bind_alias)},cfg=cfg,_retirement_proof=True)
            except CoordinationError:
                current = protocol("role get", {"role_id":role},cfg=cfg)
                if current["record"]["owner"] != next_owner or current["record"]["ownership_epoch"] != prior["ownership_epoch"] + 1 or current["record"].get("handoff",{}).get("checkpoint_digest") != intent["checkpoint_digest"]:
                    raise
            return finish(current)
        raise CoordinationError("LIFECYCLE_RECONCILIATION_REQUIRED")
    finally:
        if db is not None: db.close()
        if barrier_entered: barrier.__exit__(None,None,None)
        os.close(lock_fd)


def _owner_is_dead_or_errored(info):
    if info.get("Archived") is True:
        return True
    return info.get("Status") == "error" and info.get("PendingPermissions") == []


def recover(request, *, cfg=None, native_call=native, inspect=process_identity, users=census, protocol=call):
    """Recover a role whose active/draining owner is Archived or in Status=='error' (#1126)."""
    cfg = cfg or config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    role = request.get("role_id")
    if not isinstance(role, str) or not role:
        raise CoordinationError("ROLE_ID_REQUIRED")
    settings = cfg.get("roles", {}).get(role)
    if not isinstance(settings, dict) or settings.get("controlled_pilot") is not True:
        raise CoordinationError("CONTROLLED_PILOT_REQUIRED")
    retire = request.get("retire") is True
    abandon_unprocessed = request.get("abandon_unprocessed") is True
    next_owner = None if retire else request.get("next_owner")
    if not retire and not _valid_owner(next_owner):
        raise CoordinationError("INVALID_NEXT_OWNER")
    explicit_attempt = request.get("attempt_id")
    if explicit_attempt is not None and (not isinstance(explicit_attempt, str) or not explicit_attempt):
        raise CoordinationError("ATTEMPT_ID_REQUIRED")
    allowed_identities = request.get("allowed_identities") or []
    _validate_identities(allowed_identities, "ALLOWED_IDENTITY_INVALID")
    req_runtime = request.get("runtime")
    if req_runtime is not None and not isinstance(req_runtime, dict):
        raise CoordinationError("BOUND_PROVIDER_RETIREMENT_CONTRACT_REQUIRED")
    root = Path(cfg["state_dir"]); root.mkdir(parents=True, mode=0o700, exist_ok=True)
    lock_fd = os.open(root / "handoff.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    db = None
    barrier = None
    barrier_entered = False
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        barrier = admission(root)
        barrier.__enter__()
        barrier_entered = True
        file = root / "handoff.sqlite"
        fd = os.open(file, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600); os.close(fd)
        db = sqlite3.connect(file, timeout=10)
        db.executescript("""PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS recovery_attempts(role TEXT, attempt TEXT, prior_epoch INTEGER NOT NULL, status TEXT NOT NULL, intent TEXT, result TEXT, PRIMARY KEY(role, attempt));""")
        try:
            db.execute("ALTER TABLE recovery_attempts ADD COLUMN intent TEXT")
        except sqlite3.OperationalError:
            pass
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_unfinished_recovery ON recovery_attempts(role) WHERE status!='complete'")
        initial = None
        if explicit_attempt is not None:
            attempt = explicit_attempt
            old = db.execute("SELECT status, intent, result FROM recovery_attempts WHERE role=? AND attempt=?", (role, attempt)).fetchone()
        else:
            pending_row = db.execute("SELECT attempt, status, intent, result FROM recovery_attempts WHERE role=? AND status!='complete'", (role,)).fetchone()
            if pending_row:
                attempt = pending_row[0]
                old = pending_row[1:]
            else:
                initial = protocol("role get", {"role_id": role}, cfg=cfg)
                if not isinstance(initial, dict) or not isinstance(initial.get("record"), dict):
                    raise CoordinationError("ROLE_NOT_FOUND")
                prefix = "retire" if retire else "recover"
                attempt = f"{prefix}-{role}-e{initial['record']['ownership_epoch']}"
                old = db.execute("SELECT status, intent, result FROM recovery_attempts WHERE role=? AND attempt=?", (role, attempt)).fetchone()
        if old:
            if old[1]:
                intent = json.loads(old[1])
                if intent.get("retire") != retire or intent.get("next_owner") != next_owner:
                    raise CoordinationError("EXISTING_RECOVERY_REQUIRES_SAME_ATTEMPT")
            else:
                intent = None
            if old[0] == "complete":
                live = protocol("role get", {"role_id": role}, cfg=cfg)
                return {"status": "already-complete", "role": live, "attempt_result": json.loads(old[2]), "historical": True}
        else:
            if db.execute("SELECT attempt FROM recovery_attempts WHERE role=? AND status!='complete'", (role,)).fetchone():
                raise CoordinationError("UNFINISHED_RECOVERY_MUST_RECONCILE_FIRST")
            if initial is None:
                initial = protocol("role get", {"role_id": role}, cfg=cfg)
            if not isinstance(initial, dict) or not isinstance(initial.get("record"), dict):
                raise CoordinationError("ROLE_NOT_FOUND")
            prior = initial["record"]
            if prior["generation"] != cfg["generation"] or prior["owner"]["host"] != cfg["identity"]["host"] or prior["owner"]["server"] != cfg["identity"]["server"]:
                raise CoordinationError("REMOTE_OR_STALE_GENERATION_RETIREMENT_BLOCKED")
            if prior["state"] == "retired":
                if retire:
                    return {"status": "retired", "role": initial}
                raise CoordinationError("RECOVERY_REQUIRES_ACTIVE_OR_DRAINING")
            if prior["state"] not in ("active", "draining"):
                raise CoordinationError("RECOVERY_REQUIRES_ACTIVE_OR_DRAINING")
            resource_free = settings.get("resource_free") is True
            local_bindings = {claim: binding for claim, binding in cfg["claims"].items() if binding["role_id"] == role}
            marked = local_role_claims(role)
            if retire and (not resource_free or prior.get("bindings") or local_bindings or marked):
                raise CoordinationError("BOUND_RESOURCES_BLOCK_RETIRE")
            if not retire and not resource_free:
                if any(next_owner[k] != prior["owner"][k] for k in ("host", "server")):
                    raise CoordinationError("REMOTE_RESOURCE_ADAPTER_REQUIRED")
            _verify_role_resources(cfg, role, prior, root, prior.get("bindings", []), resource_free, expected_resources=sorted(prior.get("bindings", [])), check_jobs=False)
            pre_inspect = native_call("inspect", prior["owner"]["agent"])
            if not _owner_is_dead_or_errored(pre_inspect):
                raise CoordinationError("OWNER_ALIVE_USE_HANDOFF")
            intent = {
                "initial": initial,
                "next_owner": next_owner,
                "retire": retire,
                "abandon_unprocessed": abandon_unprocessed,
                "attempt_id": attempt,
                "resources": sorted(prior.get("bindings", [])),
                "resource_free": resource_free,
            }
        initial = intent["initial"]
        prior = initial["record"]
        if prior["generation"] != cfg["generation"] or prior["owner"]["host"] != cfg["identity"]["host"] or prior["owner"]["server"] != cfg["identity"]["server"]:
            raise CoordinationError("REMOTE_OR_STALE_GENERATION_RETIREMENT_BLOCKED")
        resource_free = intent.get("resource_free") is True
        if resource_free != (settings.get("resource_free") is True):
            raise CoordinationError("RESOURCE_SCOPE_CHANGED_DURING_HANDOFF")
        if not intent["retire"] and not resource_free and any(next_owner[k] != prior["owner"][k] for k in ("host", "server")):
            raise CoordinationError("REMOTE_RESOURCE_ADAPTER_REQUIRED")

        def finish_recover(res_role, wake_list):
            mark_admission(root, role, prior, "retired", attempt)
            if intent["retire"]:
                out = {"status": "retired", "role": res_role, "wake_reconciled": wake_list}
            else:
                with db:
                    db.execute("UPDATE recovery_attempts SET status='transferred', result=? WHERE role=? AND attempt=?", (json.dumps(res_role, sort_keys=True), role, attempt))
                out = {**project(res_role, cfg), "status": "recovered", "wake_reconciled": wake_list}
            with db:
                db.execute("UPDATE recovery_attempts SET status='complete', result=? WHERE role=? AND attempt=?", (json.dumps(out, sort_keys=True), role, attempt))
            return out

        current = protocol("role get", {"role_id": role}, cfg=cfg)
        if not isinstance(current, dict) or not isinstance(current.get("record"), dict):
            raise CoordinationError("ROLE_NOT_FOUND")
        cur_rec = current["record"]
        if intent["retire"] and cur_rec["state"] == "retired":
            if cur_rec.get("retirement", {}).get("attempt_id") != attempt:
                raise CoordinationError("UNKNOWN_RECOVERY_PROVENANCE")
            return finish_recover(current, [])
        if not intent["retire"] and cur_rec["owner"] == next_owner and cur_rec["ownership_epoch"] == prior["ownership_epoch"] + 1:
            if cur_rec.get("recovery", {}).get("attempt_id") != attempt:
                raise CoordinationError("UNKNOWN_RECOVERY_PROVENANCE")
            return finish_recover(current, [])
        if cur_rec["owner"] != prior["owner"] or cur_rec["ownership_epoch"] != prior["ownership_epoch"]:
            raise CoordinationError("HANDOFF_AUTHORITY_CHANGED")
        if cur_rec["state"] not in ("active", "draining"):
            raise CoordinationError("RECOVERY_REQUIRES_ACTIVE_OR_DRAINING")
        if old is not None:
            retry_inspect = native_call("inspect", prior["owner"]["agent"])
            if not _owner_is_dead_or_errored(retry_inspect):
                raise CoordinationError("OWNER_ALIVE_USE_HANDOFF")
        mark_admission(root, role, prior, "draining", attempt)
        if cur_rec["state"] == "active":
            try:
                current = protocol("role transition", {"snapshot": current, "state": "draining"}, cfg=cfg)
            except CoordinationError:
                current = protocol("role get", {"role_id": role}, cfg=cfg)
                if not isinstance(current, dict) or current["record"]["state"] != "draining" or current["record"]["owner"] != prior["owner"] or current["record"]["ownership_epoch"] != prior["ownership_epoch"]:
                    raise
        # Re-inspect AFTER draining: abort immediately if owner became running or idle.
        post_inspect = native_call("inspect", prior["owner"]["agent"])
        if not _owner_is_dead_or_errored(post_inspect):
            raise CoordinationError("OWNER_RESUMED_DURING_DRAIN")
        if post_inspect.get("Archived") is not True:
            native_call("archive", prior["owner"]["agent"])
            post_inspect = native_call("inspect", prior["owner"]["agent"])
            if post_inspect.get("Archived") is not True:
                raise CoordinationError("RUNTIME_ARCHIVE_NOT_CONFIRMED")
        manifest = json.loads(Path(cfg["generation_manifest"]).read_text())
        prov = post_inspect.get("Provider")
        matching_contracts = [c for c in _manifest_contracts(manifest) if c.get("provider") == prov and c.get("server") == prior["owner"]["server"] and c.get("verified") is True]
        has_verified_close_contract = False
        if matching_contracts:
            live_status = _live_daemon_status(native_call)
            selected = next(
                (c for c in matching_contracts if c.get("daemon_version") == live_status.get("daemonVersion")),
                matching_contracts[0],
            )
            _verify_close_contract(selected, cfg=cfg, prior=prior, native_call=native_call, source=post_inspect, live=live_status)
            if post_inspect.get("Status") != "closed":
                raise CoordinationError("PROVIDER_RUNTIME_NOT_CLOSED")
            has_verified_close_contract = True
        static_runtime = settings.get("runtime")
        fresh_runtime = None
        if (
            isinstance(static_runtime, dict)
            and static_runtime.get("owner") == prior["owner"]
            and static_runtime.get("ownership_epoch") == prior["ownership_epoch"]
        ):
            fresh_runtime = static_runtime
        elif (
            isinstance(req_runtime, dict)
            and req_runtime.get("owner") == prior["owner"]
            and req_runtime.get("ownership_epoch") == prior["ownership_epoch"]
        ):
            fresh_runtime = req_runtime
        rt_procs = (fresh_runtime.get("processes") or []) if isinstance(fresh_runtime, dict) else []
        _validate_identities(rt_procs, "BOUND_PROVIDER_IDENTITY_INVALID")
        for identity in rt_procs:
            if same_process(inspect(identity["pid"]), identity):
                raise CoordinationError("PROVIDER_PROCESS_STILL_PRESENT")
        if not has_verified_close_contract and not rt_procs:
            raise CoordinationError("BOUND_PROVIDER_RETIREMENT_CONTRACT_REQUIRED")
        wake_mod = _sibling("ade_coord_wake")
        wake_reconciled = wake_mod.reconcile_epoch_for_recovery(
            cfg, role, prior["ownership_epoch"],
            {"recovery_attempt": attempt, "reason": "dead_or_errored_owner", "owner_status": post_inspect.get("Status")},
            protocol=protocol,
            _under_admission=True,
        )
        if wake_mod.blockers(cfg, role, prior["ownership_epoch"]):
            raise CoordinationError("WAKE_OUTCOME_UNKNOWN")
        if any(op["record"]["state"] == "UNKNOWN" for op in protocol("shared-operation list", {"role_id": role}, cfg=cfg)):
            raise CoordinationError("SHARED_OPERATION_UNKNOWN")
        _verify_role_resources(cfg, role, prior, root, current["record"].get("bindings", []), resource_free, expected_resources=intent["resources"], check_jobs=True)
        for path in intent["resources"]:
            if not Path(path).is_absolute() or not Path(path).is_dir():
                raise CoordinationError("RESOURCE_PATH_UNAVAILABLE")
            if _filter_allowed_pids(users(path), allowed_identities, inspect):
                raise CoordinationError("WORKSPACE_PROCESS_USERS_REMAIN")
        evidence_summary = {
            "prior_revision": current["revision"],
            "prior_epoch": prior["ownership_epoch"],
            "prior_owner": prior["owner"],
            "owner_archived": True,
            "owner_status": post_inspect.get("Status"),
            "wake_reconciled": wake_reconciled.get("reconciled", []),
            "processes_stopped": True,
            "jobs_stopped": True,
            "operations_reconciled": True,
            "attempt_id": attempt,
        }
        with db:
            db.execute(
                "INSERT OR REPLACE INTO recovery_attempts(role, attempt, prior_epoch, status, intent, result) VALUES (?,?,?,'pending',?,NULL)",
                (role, attempt, prior["ownership_epoch"], json.dumps(intent, sort_keys=True)),
            )
        if intent["retire"]:
            try:
                res = protocol("role retire", {
                    "snapshot": current,
                    "priorOwner": prior["owner"],
                    "priorEpoch": prior["ownership_epoch"],
                    "retirement_evidence": evidence_summary,
                    "abandon_unprocessed": intent["abandon_unprocessed"],
                }, cfg=cfg, _retirement_proof=True)
            except CoordinationError:
                retry_cur = protocol("role get", {"role_id": role}, cfg=cfg)
                if not isinstance(retry_cur, dict) or retry_cur["record"]["state"] != "retired" or retry_cur["record"].get("retirement", {}).get("attempt_id") != attempt:
                    with db:
                        db.execute("DELETE FROM recovery_attempts WHERE role=? AND attempt=? AND status='pending'", (role, attempt))
                    raise
                res = retry_cur
            return finish_recover(res, evidence_summary["wake_reconciled"])
        need_alias_bind = cfg["aliases"].get(next_owner["agent"]) != role
        try:
            res = protocol("role recover-transfer", {
                "snapshot": current,
                "priorOwner": prior["owner"],
                "priorEpoch": prior["ownership_epoch"],
                "nextOwner": next_owner,
                "recovery_evidence": evidence_summary,
                "bind_alias": need_alias_bind,
            }, cfg=cfg, _retirement_proof=True)
        except CoordinationError:
            retry_cur = protocol("role get", {"role_id": role}, cfg=cfg)
            if not isinstance(retry_cur, dict) or retry_cur["record"]["owner"] != next_owner or retry_cur["record"]["ownership_epoch"] != prior["ownership_epoch"] + 1 or retry_cur["record"].get("recovery", {}).get("attempt_id") != attempt:
                with db:
                    db.execute("DELETE FROM recovery_attempts WHERE role=? AND attempt=? AND status='pending'", (role, attempt))
                raise
            res = retry_cur
        return finish_recover(res, evidence_summary["wake_reconciled"])
    finally:
        if db is not None: db.close()
        if barrier_entered: barrier.__exit__(None, None, None)
        os.close(lock_fd)

def project(current,cfg):
    read_claim = _sibling("ade_claims").read_claim
    update_claim = _sibling("ade_claims").update_claim
    role=current["record"]["role_id"]
    if cfg["roles"][role].get("resource_free") is True:
        marked=local_role_claims(role)
        if current["record"]["bindings"] or marked or any(binding["role_id"]==role for binding in cfg["claims"].values()):
            raise CoordinationError("RESOURCE_FREE_SCOPE_MISMATCH")
        return {"status":"transferred","role":current,"scope":"resource-free coordination role; no local projections"}
    for claim_id,binding in cfg["claims"].items():
        if binding["role_id"]!=role: continue
        claim=read_claim(claim_id)
        if not claim: raise CoordinationError("CLAIM_PROJECTION_MISSING_AFTER_TRANSFER")
        owner={**claim["owner"],"agent":current["record"]["owner"]["agent"],"record":current["record"]["owner"]["agent"],"session":None}
        update_claim(claim_id,owner=owner)
    return {"status":"transferred","role":current,"scope":"controlled local pilot resources only"}


def _safe_file_part(value):
    if not isinstance(value, str) or not _FILE_PART_RE.fullmatch(value) or value in {".", ".."} or ".." in value:
        raise CoordinationError("INVALID_CONTRACT_PATH")
    return value


def _lstat_deepest_ancestor(p, code="INVALID_CONTRACT_PATH"):
    missing = []
    cur = p
    while True:
        try:
            st = os.lstat(cur)
            break
        except FileNotFoundError:
            if cur == cur.parent:
                raise CoordinationError(code) from None
            missing.append(cur.name)
            cur = cur.parent
        except OSError:
            raise CoordinationError(code) from None
    if stat.S_ISLNK(st.st_mode):
        raise CoordinationError("SYMLINK_REFUSED")
    if not stat.S_ISDIR(st.st_mode):
        raise CoordinationError(code)
    return cur, st, missing


def _open_real_dir(path, *, create=False, code="INVALID_CONTRACT_PATH"):
    if not isinstance(path, (str, Path)) or not str(path):
        raise CoordinationError(code)
    p = Path(path)
    if not p.is_absolute() or ".." in p.parts:
        raise CoordinationError(code)
    cur, _st, missing = _lstat_deepest_ancestor(p, code=code)
    if missing and not create:
        raise CoordinationError(code)
    try:
        cur_fd = os.open(cur, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CoordinationError("SYMLINK_REFUSED") from None
        raise CoordinationError(code) from None
    try:
        for seg in reversed(missing):
            if not seg or seg in {".", ".."} or "/" in seg or "\\" in seg or "\0" in seg:
                raise CoordinationError(code)
            try:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError:
                raise CoordinationError(code) from None
            try:
                seg_st = os.stat(seg, dir_fd=cur_fd, follow_symlinks=False)
            except OSError:
                raise CoordinationError(code) from None
            if stat.S_ISLNK(seg_st.st_mode):
                raise CoordinationError("SYMLINK_REFUSED")
            if not stat.S_ISDIR(seg_st.st_mode):
                raise CoordinationError(code)
            try:
                next_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise CoordinationError("SYMLINK_REFUSED") from None
                raise CoordinationError(code) from None
            os.close(cur_fd)
            cur_fd = next_fd
        ret_fd = cur_fd
        cur_fd = -1
        return ret_fd
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _check_regular_target(dir_fd, name, *, must_exist=False, missing_code="MANIFEST_UNAVAILABLE"):
    if not name or "/" in name or "\\" in name or "\0" in name or name in {".", ".."}:
        raise CoordinationError("INVALID_CONTRACT_PATH")
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        if must_exist:
            raise CoordinationError(missing_code) from None
        return False
    if stat.S_ISLNK(st.st_mode):
        raise CoordinationError("SYMLINK_REFUSED")
    if not stat.S_ISREG(st.st_mode):
        raise CoordinationError("NON_REGULAR_FILE_REFUSED")
    return True


_UNSET = object()


def _read_regular_bytes(dir_fd, name, *, missing_code="MANIFEST_UNAVAILABLE", max_bytes=_UNSET):
    if max_bytes is _UNSET:
        max_bytes = MAX_MANIFEST_BYTES
    _check_regular_target(dir_fd, name, must_exist=True, missing_code=missing_code)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CoordinationError("SYMLINK_REFUSED") from None
        raise CoordinationError(missing_code) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CoordinationError("NON_REGULAR_FILE_REFUSED")
        if max_bytes is not None and st.st_size > max_bytes:
            raise CoordinationError("MANIFEST_TOO_LARGE")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            if max_bytes is None:
                return stream.read()
            data = stream.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise CoordinationError("MANIFEST_TOO_LARGE")
            return data
    finally:
        if fd >= 0:
            os.close(fd)


def _manifest_lock_name(name):
    if len(name.encode("utf-8")) > 200:
        digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
        return f".contract-{digest}.lock"
    return f".{name}.lock"


def _open_lockfile_dirfd(dir_fd, lock_name):
    _check_regular_target(dir_fd, lock_name, must_exist=False)
    try:
        fd = os.open(lock_name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CoordinationError("SYMLINK_REFUSED") from None
        raise CoordinationError("INVALID_CONTRACT_PATH") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CoordinationError("NON_REGULAR_FILE_REFUSED")
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _atomic_write_private_dirfd(dir_fd, name, data_bytes):
    _check_regular_target(dir_fd, name, must_exist=False)
    if len(name.encode("utf-8")) > 200:
        tmp_name = f".contract.{uuid.uuid4().hex}.tmp"
    else:
        tmp_name = f".{name}.{uuid.uuid4().hex}.tmp"
    fd = os.open(tmp_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(data_bytes)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        _check_regular_target(dir_fd, name, must_exist=False)
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    finally:
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def _normalized_contract_list(manifest):
    multi = manifest.get("retirement_contracts")
    if multi is None:
        return []
    if isinstance(multi, list):
        if not all(isinstance(entry, dict) for entry in multi):
            raise CoordinationError("INVALID_MANIFEST_CONTRACTS")
        return [dict(entry) for entry in multi]
    if isinstance(multi, dict):
        items = []
        for prov, entry in multi.items():
            if not isinstance(entry, dict):
                raise CoordinationError("INVALID_MANIFEST_CONTRACTS")
            items.append({"provider": prov, **entry} if "provider" not in entry else dict(entry))
        return items
    raise CoordinationError("INVALID_MANIFEST_CONTRACTS")


def _verified_contract_pairs(manifest):
    pairs = set()
    for entry in _manifest_contracts(manifest):
        if entry.get("verified") is True:
            pairs.add((entry.get("provider"), entry.get("daemon_version"), entry.get("server")))
    return pairs


def _check_proof_dir_for_dry_run(proof_dir):
    p = Path(proof_dir)
    if not p.is_absolute() or ".." in p.parts:
        raise CoordinationError("INVALID_CONTRACT_PATH")
    cur, _st, missing = _lstat_deepest_ancestor(p, code="INVALID_CONTRACT_PATH")
    if missing:
        return None
    try:
        return os.open(cur, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CoordinationError("SYMLINK_REFUSED") from None
        raise CoordinationError("INVALID_CONTRACT_PATH") from None


def _wait_canary_idle(
    native_call, agent_id, provider, *,
    attempts=CANARY_IDLE_ATTEMPTS, backoff=CANARY_IDLE_BACKOFF_S, sleep=None,
):
    if sleep is None:
        sleep = time.sleep
    for attempt in range(attempts):
        info = native_call("inspect", agent_id)
        if not isinstance(info, dict) or info.get("Id") != agent_id:
            raise CoordinationError("CANARY_INSPECT_INVALID")
        if info.get("Provider") != provider:
            raise CoordinationError("UNSUPPORTED_PROVIDER_CLOSE_CONTRACT")
        if info.get("Archived") is not True and info.get("Status") == "idle" and info.get("PendingPermissions") == []:
            return info
        if info.get("Archived") is True or info.get("Status") in ("error", "closed"):
            raise CoordinationError("CANARY_NOT_IDLE")
        if attempt + 1 < attempts:
            sleep(backoff)
    raise CoordinationError("CANARY_NOT_IDLE")


def collect_contract(
    provider, *, server=None, manifest_path=None, proof_dir=None, dry_run=False,
    cfg=None, native_call=native, sleep=None,
    idle_attempts=CANARY_IDLE_ATTEMPTS, idle_backoff=CANARY_IDLE_BACKOFF_S,
):
    """Verify a provider retirement close contract via a disposable canary and update the manifest."""
    if provider not in SUPPORTED_RETIREMENT_PROVIDERS:
        raise CoordinationError("UNSUPPORTED_PROVIDER_CLOSE_CONTRACT")
    if manifest_path is None:
        cfg = cfg or config()
        if not cfg:
            raise CoordinationError("ENROLLMENT_REQUIRED")
        manifest_path = cfg["generation_manifest"]
        if server is None:
            server = cfg.get("identity", {}).get("server")
    mp = Path(manifest_path)
    if not mp.is_absolute() or ".." in mp.parts or not mp.name or mp.name in {".", ".."}:
        raise CoordinationError("INVALID_CONTRACT_PATH")
    backup_name = f"{mp.name}.bak"
    lock_name = _manifest_lock_name(mp.name)
    backup_path = mp.parent / backup_name
    target_proof_dir = mp.parent if proof_dir is None else Path(proof_dir)
    if not target_proof_dir.is_absolute() or ".." in target_proof_dir.parts:
        raise CoordinationError("INVALID_CONTRACT_PATH")

    manifest_dir_fd = -1
    proof_dir_fd = -1
    try:
        manifest_dir_fd = _open_real_dir(mp.parent, create=False)
        raw_manifest = _read_regular_bytes(manifest_dir_fd, mp.name)
        _check_regular_target(manifest_dir_fd, backup_name, must_exist=False)
        if not dry_run:
            _check_regular_target(manifest_dir_fd, lock_name, must_exist=False)
        try:
            manifest = json.loads(raw_manifest.decode("utf-8"))
        except Exception:  # noqa: BLE001 - fail closed on malformed manifest
            raise CoordinationError("INVALID_MANIFEST_CONTRACTS") from None
        if not isinstance(manifest, dict):
            raise CoordinationError("INVALID_MANIFEST_CONTRACTS")
        # Validate existing retirement_contracts shape before touching the daemon.
        _normalized_contract_list(manifest)

        same_dir = target_proof_dir == mp.parent
        if same_dir:
            proof_dir_fd = manifest_dir_fd
        elif dry_run:
            fd = _check_proof_dir_for_dry_run(target_proof_dir)
            proof_dir_fd = -1 if fd is None else fd
        else:
            proof_dir_fd = _open_real_dir(target_proof_dir, create=True)

        live = _live_daemon_status(native_call, sleep=sleep)
        daemon_version = live["daemonVersion"]
        live_server = live["serverId"]
        if server is not None and live_server != server:
            raise DaemonServerMismatchError(expected=server, running=live_server)
        proof_name = (
            f"retirement-contract-{_safe_file_part(provider)}"
            f"-{_safe_file_part(live_server)}-{_safe_file_part(daemon_version)}.json"
        )
        proof_path = target_proof_dir / proof_name
        if proof_dir_fd >= 0:
            _check_regular_target(proof_dir_fd, proof_name, must_exist=False)

        contract = {
            "provider": provider,
            "daemon_version": daemon_version,
            "server": live_server,
            "verified": True,
        }
        already_present = (provider, daemon_version, live_server) in _verified_contract_pairs(manifest)
        if dry_run:
            return {
                "status": "dry-run",
                "contract": contract,
                "manifest": str(mp),
                "backup_path": str(backup_path),
                "proof_path": str(proof_path),
                "already_present": already_present,
                "would_launch_canary": True,
            }

        with tempfile.TemporaryDirectory(prefix="ade-contract-canary-") as canary_cwd:
            agent_id = None
            archived = False
            orig_exc = None
            try:
                launch = native_call(
                    "run",
                    "--new-workspace", "local",
                    "--cwd", canary_cwd,
                    "--provider", provider,
                    "--no-wait",
                    "--label", "ade.canary=retirement-contract",
                    "--title=" + f"ade-contract-canary-{provider}",
                    "--",
                    "Retirement contract canary. Reply OK and stop.",
                )
                agent_id = launch.get("agentId") if isinstance(launch, dict) else None
                if not isinstance(agent_id, str) or not agent_id:
                    agent_id = None
                    raise CoordinationError("CANARY_LAUNCH_FAILED")
                pre_inspect = _wait_canary_idle(
                    native_call, agent_id, provider,
                    attempts=idle_attempts, backoff=idle_backoff, sleep=sleep,
                )
                archive_receipt = native_call("archive", agent_id)
                post_inspect = native_call("inspect", agent_id)
                if (
                    not isinstance(post_inspect, dict)
                    or post_inspect.get("Id") != agent_id
                    or post_inspect.get("Provider") != provider
                    or post_inspect.get("Archived") is not True
                    or post_inspect.get("Status") != "closed"
                ):
                    raise CoordinationError("CANARY_RETIREMENT_NOT_VERIFIED")
                archived = True
                live_after = _live_daemon_status(native_call, sleep=sleep)
                if live_after["daemonVersion"] != daemon_version or live_after["serverId"] != live_server:
                    raise CoordinationError("DAEMON_CHANGED_DURING_CANARY")
            except BaseException as exc:
                orig_exc = exc
                raise
            finally:
                if agent_id is not None and not archived:
                    try:
                        native_call("archive", agent_id)
                    except Exception:  # noqa: BLE001 - preserve original failure while attempting cleanup
                        if isinstance(orig_exc, CoordinationError) and not hasattr(orig_exc, "canary_agent"):
                            orig_exc.canary_agent = agent_id

        proof = {
            "schema": 1,
            "contract": contract,
            "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "manifest": str(mp),
            "canary_agent": agent_id,
            "daemon_status_before": live,
            "daemon_status_after": live_after,
            "launch_receipt": launch,
            "pre_archive_inspect": pre_inspect,
            "archive_receipt": archive_receipt,
            "post_archive_inspect": post_inspect,
        }
        proof_bytes = (json.dumps(proof, indent=2, sort_keys=True) + "\n").encode("utf-8")

        lock_fd = _open_lockfile_dirfd(manifest_dir_fd, lock_name)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            latest_raw = _read_regular_bytes(manifest_dir_fd, mp.name)
            if latest_raw != raw_manifest:
                raise CoordinationError("MANIFEST_CHANGED_DURING_COLLECT")

            _atomic_write_private_dirfd(proof_dir_fd, proof_name, proof_bytes)

            changed = False
            if not already_present:
                entries = _normalized_contract_list(manifest)
                replaced = False
                for idx, existing in enumerate(entries):
                    if (
                        existing.get("provider") == provider
                        and existing.get("daemon_version") == daemon_version
                        and existing.get("server") == live_server
                    ):
                        entries[idx] = contract
                        replaced = True
                        break
                if not replaced:
                    entries.append(contract)
                updated_manifest = {**manifest, "retirement_contracts": entries}
                updated_bytes = (json.dumps(updated_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
                _atomic_write_private_dirfd(manifest_dir_fd, backup_name, raw_manifest)
                _atomic_write_private_dirfd(manifest_dir_fd, mp.name, updated_bytes)
                changed = True
        finally:
            os.close(lock_fd)

        return {
            "status": "collected" if changed else "already-present",
            "contract": contract,
            "manifest": str(mp),
            "backup_path": str(backup_path) if changed else None,
            "proof_path": str(proof_path),
            "canary_agent": agent_id,
            "manifest_updated": changed,
        }
    finally:
        if proof_dir_fd >= 0 and proof_dir_fd != manifest_dir_fd:
            os.close(proof_dir_fd)
        if manifest_dir_fd >= 0:
            os.close(manifest_dir_fd)


def check_retirement_contracts(*, cfg=None, manifest_path=None, server=None, native_call=native, live=None, sleep=None):
    """Report enrolled roles whose live (provider, daemon_version, server) lacks a verified contract."""
    if cfg is None and manifest_path is None:
        cfg = config()
        if not cfg:
            return {
                "ok": False,
                "status": "unenrolled",
                "manifest": None,
                "server": server,
                "daemon_version": None,
                "daemon_status_error": None,
                "verified_contracts": [],
                "rows": [],
                "missing": [],
                "unknown": [],
            }
    elif cfg is None:
        cfg = {}

    mf_value = manifest_path or cfg.get("generation_manifest")
    if not mf_value:
        raise CoordinationError("MANIFEST_UNAVAILABLE")
    mp = Path(mf_value)
    if not mp.is_absolute() or ".." in mp.parts or not mp.name or mp.name in {".", ".."}:
        raise CoordinationError("INVALID_CONTRACT_PATH")
    dir_fd = _open_real_dir(mp.parent, create=False)
    try:
        raw_manifest = _read_regular_bytes(dir_fd, mp.name)
    finally:
        os.close(dir_fd)
    try:
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except Exception:  # noqa: BLE001 - fail closed on malformed manifest
        raise CoordinationError("INVALID_MANIFEST_CONTRACTS") from None
    if not isinstance(manifest, dict):
        raise CoordinationError("INVALID_MANIFEST_CONTRACTS")
    verified_pairs = _verified_contract_pairs(manifest)

    daemon_error = None
    if live is None:
        try:
            live = _live_daemon_status(native_call, sleep=sleep)
        except CoordinationError as exc:
            live = None
            daemon_error = getattr(exc, "code", str(exc))
    elif not _status_complete(live):
        live = None
        daemon_error = "DAEMON_STATUS_UNAVAILABLE"

    live_version = live["daemonVersion"] if live else None
    live_server = live["serverId"] if live else None
    expected_server = server or live_server or (cfg.get("identity") or {}).get("server")

    rows = []
    missing = []
    unknown = []
    roles = cfg.get("roles") if isinstance(cfg.get("roles"), dict) else {}
    for role_id, settings in sorted(roles.items()):
        if not isinstance(settings, dict):
            continue
        if settings.get("state") == "retired":
            rows.append({"role_id": role_id, "status": "skipped", "reason": "role_retired"})
            continue
        runtime = settings.get("runtime") if isinstance(settings.get("runtime"), dict) else {}
        owner = (
            runtime.get("owner") if isinstance(runtime.get("owner"), dict) else None
        ) or (
            settings.get("owner") if isinstance(settings.get("owner"), dict) else None
        )
        declared = runtime.get("close_contract") or runtime.get("codex_close_contract")
        if not isinstance(declared, dict):
            declared = {}
        role_server = (owner.get("server") if owner else None) or declared.get("server") or expected_server
        if server is not None and role_server != server:
            rows.append({"role_id": role_id, "server": role_server, "status": "skipped", "reason": "other_server"})
            continue
        if server is None and live_server is not None and role_server is not None and role_server != live_server:
            rows.append({"role_id": role_id, "server": role_server, "status": "skipped", "reason": "remote_server"})
            continue
        provider = declared.get("provider") if isinstance(declared.get("provider"), str) and declared.get("provider") else None
        if provider is None and isinstance(settings.get("provider"), str) and settings.get("provider"):
            provider = settings["provider"]
        if (
            provider is None
            and owner
            and isinstance(owner.get("agent"), str)
            and owner["agent"]
            and live_server is not None
            and role_server == live_server
        ):
            try:
                info = native_call("inspect", owner["agent"])
            except CoordinationError:
                info = None
            if isinstance(info, dict) and isinstance(info.get("Provider"), str) and info["Provider"]:
                provider = info["Provider"]
        if daemon_error is not None:
            row = {
                "role_id": role_id,
                "provider": provider,
                "daemon_version": None,
                "server": role_server,
                "status": "unknown",
                "reason": "daemon_status_unavailable",
            }
            rows.append(row)
            unknown.append(row)
            continue
        if not provider:
            row = {
                "role_id": role_id,
                "provider": None,
                "daemon_version": live_version,
                "server": role_server,
                "status": "unknown",
                "reason": "provider_unknown",
            }
            rows.append(row)
            unknown.append(row)
            continue
        if provider not in SUPPORTED_RETIREMENT_PROVIDERS:
            row = {
                "role_id": role_id,
                "provider": provider,
                "daemon_version": live_version,
                "server": role_server,
                "status": "unknown",
                "reason": "unsupported_provider",
            }
            rows.append(row)
            unknown.append(row)
            continue
        if (provider, live_version, role_server) in verified_pairs:
            rows.append({
                "role_id": role_id,
                "provider": provider,
                "daemon_version": live_version,
                "server": role_server,
                "status": "ok",
            })
        else:
            remediation = f"ade-coord contract collect --provider {shlex.quote(provider)}"
            if isinstance(role_server, str) and role_server:
                remediation += f" --server {shlex.quote(role_server)}"
            row = {
                "role_id": role_id,
                "provider": provider,
                "daemon_version": live_version,
                "server": role_server,
                "status": "missing",
                "reason": "missing_retirement_contract",
                "remediation": remediation,
            }
            rows.append(row)
            missing.append(row)

    verified_contracts = sorted(
        (
            {"provider": p, "daemon_version": v, "server": s}
            for (p, v, s) in verified_pairs
            if isinstance(p, str) and isinstance(v, str) and isinstance(s, str)
        ),
        key=lambda c: (c["server"], c["provider"], c["daemon_version"]),
    )
    no_roles_checked = not rows
    result = {
        "ok": not missing and not unknown and daemon_error is None and not no_roles_checked,
        "manifest": str(mp),
        "server": expected_server,
        "daemon_version": live_version,
        "daemon_status_error": daemon_error,
        "verified_contracts": verified_contracts,
        "rows": rows,
        "missing": missing,
        "unknown": unknown,
    }
    if no_roles_checked:
        result["status"] = "no-roles-checked"
    return result
