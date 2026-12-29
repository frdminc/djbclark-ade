"""Opt-in, at-most-once machine wakes. A wake never implies ADE/model processing."""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import time
from typing import Any
import uuid

from ade_coord import CoordinationError, _sibling, authority, call, metric
from ade_send_origin import origin_env_for_argv

_MAX_NATIVE_STDOUT_BYTES = 4 * 1024 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _has_control_chars(text: str) -> bool:
    return any(ord(c) < 32 or 0x7F <= ord(c) <= 0x9F for c in text)


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token!r}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float: {token!r}")
    return value


def _loads_strict(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_unique_json_pairs,
        parse_float=_parse_finite_float,
        parse_constant=_reject_nonfinite,
    )


def _dumps_strict(obj: Any, **kwargs: Any) -> str:
    return json.dumps(obj, allow_nan=False, **kwargs)


def _coerce_state_dir(cfg: object) -> Path:
    if not isinstance(cfg, dict):
        raise CoordinationError("INVALID_WAKE_STATE_DIR")
    raw = cfg.get("state_dir")
    if isinstance(raw, (bytes, bytearray, bool)):
        raise CoordinationError("INVALID_WAKE_STATE_DIR")
    try:
        raw_str = os.fspath(raw)
    except (TypeError, ValueError):
        raise CoordinationError("INVALID_WAKE_STATE_DIR") from None
    if not isinstance(raw_str, str) or not raw_str.strip() or _has_control_chars(raw_str):
        raise CoordinationError("INVALID_WAKE_STATE_DIR")
    if raw_str.lstrip().startswith("~"):
        if not raw_str.startswith("~"):
            raise CoordinationError("INVALID_WAKE_STATE_DIR")
        if (raw_str == "~" or raw_str.startswith("~/")) and not os.environ.get("HOME", "").strip():
            raise CoordinationError("INVALID_WAKE_STATE_DIR")
        try:
            expanded = os.path.expanduser(raw_str)
        except (RuntimeError, ValueError, OSError):
            raise CoordinationError("INVALID_WAKE_STATE_DIR") from None
        if not isinstance(expanded, str) or not expanded.strip() or expanded.startswith("~") or _has_control_chars(expanded):
            raise CoordinationError("INVALID_WAKE_STATE_DIR")
        raw_str = expanded
    return Path(raw_str)


def _valid_token(value: object, *, reject_leading_dash: bool = False) -> str | None:
    if not isinstance(value, str):
        return None
    if not value or value != value.strip() or _has_control_chars(value):
        return None
    if reject_leading_dash and value.startswith("-"):
        return None
    return value


def native(argv):
    try:
        raw_bin = os.environ.get("ADE_PASEO_BIN")
        if raw_bin is None or raw_bin == "":
            paseo_bin = "paseo"
        else:
            if not isinstance(raw_bin, str) or _has_control_chars(raw_bin):
                raise ValueError()
            paseo_bin = raw_bin.strip()
        if not paseo_bin or paseo_bin.startswith("-") or _has_control_chars(paseo_bin):
            raise ValueError()
        if not isinstance(argv, (list, tuple)) or not all(isinstance(arg, str) and "\x00" not in arg for arg in argv):
            raise ValueError()
        full = [paseo_bin, *argv]
        result = subprocess.run(
            full,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            env=origin_env_for_argv("ade:coord-wake", full),
        )
        if not isinstance(result.stdout, str):
            raise ValueError()
        if (
            len(result.stdout) > _MAX_NATIVE_STDOUT_BYTES
            or len(result.stdout.encode("utf-8", errors="replace")) > _MAX_NATIVE_STDOUT_BYTES
        ):
            raise ValueError()
        data = _loads_strict(result.stdout)
        if not isinstance(data, dict) or type(result.returncode) is not int or result.returncode not in (0, 5):
            raise ValueError()
        return data
    except Exception:  # noqa: BLE001 - coordination boundary: any native failure is the opaque WAKE_NATIVE_OUTCOME_UNKNOWN
        raise CoordinationError("WAKE_NATIVE_OUTCOME_UNKNOWN") from None


def database(cfg):
    root = _coerce_state_dir(cfg)
    try:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise CoordinationError("INVALID_WAKE_STATE_DIR") from exc
    path = root / "wakes.sqlite"
    for candidate in (path, root / "wakes.sqlite-wal", root / "wakes.sqlite-shm"):
        if candidate.is_symlink():
            raise CoordinationError("INVALID_WAKE_DB_PATH")
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise CoordinationError("INVALID_WAKE_DB_PATH") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise CoordinationError("INVALID_WAKE_DB_PATH")
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, 0o600)
    except OSError as exc:
        raise CoordinationError("INVALID_WAKE_DB_PATH") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise CoordinationError("INVALID_WAKE_DB_PATH")
        os.fchmod(fd, 0o600)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    db = sqlite3.connect(path, timeout=10)
    try:
        db.executescript(
            """PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS wakes(id TEXT PRIMARY KEY,role TEXT,generation TEXT,epoch INTEGER,owner TEXT,highwater INTEGER,attempt INTEGER,status TEXT,intent TEXT,result TEXT);
      CREATE UNIQUE INDEX IF NOT EXISTS wake_batch_attempt ON wakes(role,generation,epoch,owner,highwater,attempt);"""
        )
    except Exception:
        db.close()
        raise
    return db


def _rows(db, role):
    db.row_factory = sqlite3.Row
    return [dict(row) for row in db.execute("SELECT * FROM wakes WHERE role=? ORDER BY epoch,highwater,attempt", (role,))]


def status(cfg, role):
    db = database(cfg)
    try:
        return _rows(db, role)
    finally:
        db.close()


def blockers(cfg, role, epoch):
    return [row["id"] for row in status(cfg, role) if row["epoch"] == epoch and row["status"] in ("RESERVED", "UNKNOWN", "ACCEPTED_UNCONFIRMED")]


def wake(cfg, role, *, protocol=call, native_call=native):
    if not isinstance(cfg, dict) or not isinstance(cfg.get("roles"), dict):
        raise CoordinationError("INVALID_WAKE_CONFIG")
    if _valid_token(role) is None:
        raise CoordinationError("INVALID_WAKE_ROLE")
    role_cfg = cfg["roles"].get(role)
    if not isinstance(role_cfg, dict) or role_cfg.get("wake") is not True:
        return {"status": "disabled", "processed": False}
    state_dir = _coerce_state_dir(cfg)
    identity = cfg.get("identity")
    if not isinstance(identity, dict):
        raise CoordinationError("INVALID_WAKE_CONFIG")
    admission = _sibling("ade_coord_resources").admission
    with admission(state_dir):
        current = protocol("role get", {"role_id": role}, cfg=cfg)
        if not isinstance(current, dict) or not isinstance(current.get("record"), dict):
            raise CoordinationError("INVALID_WAKE_ROLE_RECORD")
        record = current["record"]
        record_owner = record.get("owner")
        if not isinstance(record_owner, dict):
            raise CoordinationError("INVALID_WAKE_ROLE_RECORD")
        if record.get("state") != "active":
            return {"status": "deferred-role", "processed": False}
        if record_owner.get("host") != identity.get("host") or record_owner.get("server") != identity.get("server"):
            return {"status": "refused-remote", "processed": False}
        epoch = record.get("ownership_epoch")
        if isinstance(epoch, bool) or not isinstance(epoch, int):
            raise CoordinationError("INVALID_WAKE_ROLE_RECORD")
        rec_generation = record.get("generation")
        if isinstance(rec_generation, bool) or not isinstance(rec_generation, (str, int)):
            raise CoordinationError("INVALID_WAKE_ROLE_RECORD")
        if type(current.get("revision")) is not int:
            raise CoordinationError("INVALID_WAKE_ROLE_RECORD")
        pending = protocol("inbox list", {"snapshot": current, "authority": authority(current)}, cfg=cfg)
        if not isinstance(pending, list):
            raise CoordinationError("INVALID_WAKE_INBOX")
        if not pending:
            return {"status": "empty", "processed": False}
        revisions: list[int] = []
        reports: list[str] = []
        for item in pending:
            if not isinstance(item, dict) or type(item.get("revision")) is not int:
                raise CoordinationError("INVALID_WAKE_INBOX")
            item_record = item.get("record")
            item_report = item_record.get("report") if isinstance(item_record, dict) else None
            if not isinstance(item_report, dict) or not isinstance(item_report.get("message_id"), str):
                raise CoordinationError("INVALID_WAKE_INBOX")
            revisions.append(item["revision"])
            reports.append(item_report["message_id"])
        highwater = max(revisions)
        owner = _dumps_strict(record_owner, sort_keys=True, separators=(",", ":"))
        generation = cfg.get("generation")
        if isinstance(generation, bool) or not isinstance(generation, (str, int)):
            raise CoordinationError("INVALID_WAKE_CONFIG")
        db = database(cfg)
        try:
            rows = [
                row
                for row in _rows(db, role)
                if row["generation"] == generation and row["epoch"] == epoch and row["owner"] == owner
            ]
            prior = max((row["highwater"] for row in rows if row["status"] != "REARMED_NOT_APPLIED"), default=0)
            if highwater <= prior:
                return {"status": "coalesced", "processed": False}
            host = native_call(["daemon", "status", "--json"])
            if not isinstance(host, dict) or host.get("serverId") != record_owner.get("server"):
                return {"status": "refused-daemon", "processed": False}
            target = _valid_token(record_owner.get("agent"), reject_leading_dash=True)
            if target is None:
                return {"status": "refused-target", "processed": False}
            agent = native_call(["agent", "inspect", target, "--json"])
            if not isinstance(agent, dict) or agent.get("Id") != target or agent.get("Archived") is not False:
                return {"status": "refused-target", "processed": False}
            if agent.get("Status") not in ("idle", "closed") or agent.get("PendingPermissions") != []:
                return {"status": "deferred-busy", "processed": False}
            attempt = 1 + max((row["attempt"] for row in rows if row["highwater"] == highwater), default=-1)
            key = _dumps_strict([role, generation, epoch, owner, highwater, attempt], separators=(",", ":"))
            wake_id = "wake_" + hashlib.sha256(key.encode()).hexdigest()
            intent = {
                "kind": "ADE-inbox-wake",
                "role_id": role,
                "owner": record_owner,
                "ownership_epoch": epoch,
                "highwater": highwater,
                "reports": sorted(reports),
                "nonce": uuid.uuid4().hex,
            }
            intent_json = _dumps_strict(intent, sort_keys=True)
            # Persist before any native send or authoritative external-operation intent.
            with db:
                db.execute(
                    "INSERT INTO wakes VALUES (?,?,?,?,?,?,?,'RESERVED',?,NULL)",
                    (wake_id, role, generation, epoch, owner, highwater, attempt, intent_json),
                )
            existing = protocol("shared-operation inspect", {"role_id": role, "id": wake_id}, cfg=cfg)
            if existing:
                if not isinstance(existing, dict) or not isinstance(existing.get("record"), dict):
                    raise CoordinationError("INVALID_WAKE_OPERATION_RECORD")
                operation = existing["record"]
                if not isinstance(operation.get("state"), str) or "intent" not in operation:
                    raise CoordinationError("INVALID_WAKE_OPERATION_RECORD")
                adopted = {"SUCCEEDED": "ACCEPTED", "NOT_APPLIED": "NOT_APPLIED"}.get(operation["state"], "UNKNOWN")
                with db:
                    db.execute(
                        "UPDATE wakes SET status=?,intent=?,result=? WHERE id=?",
                        (
                            adopted,
                            _dumps_strict(operation["intent"], sort_keys=True),
                            _dumps_strict(operation.get("resolution")),
                            wake_id,
                        ),
                    )
                return {
                    "status": "unknown-no-retry" if adopted == "UNKNOWN" else "coalesced-authoritative",
                    "wake_id": wake_id,
                    "processed": False,
                }
            protocol("shared-operation intent", {"snapshot": current, "id": wake_id, "intent": intent}, cfg=cfg)
            with db:
                db.execute("UPDATE wakes SET status='UNKNOWN' WHERE id=?", (wake_id,))
            fresh = protocol("role get", {"role_id": role}, cfg=cfg)
            if fresh != current:
                # Definitely no native send. Resolve only the operation ledger;
                # this is not an automatic retry or a role grant.
                protocol(
                    "shared-operation reconcile",
                    {"snapshot": fresh, "id": wake_id, "state": "NOT_APPLIED", "result": None, "evidence": {"before_send": "role changed"}},
                    cfg=cfg,
                )
                with db:
                    db.execute("UPDATE wakes SET status='NOT_APPLIED' WHERE id=?", (wake_id,))
                return {"status": "refused-replaced", "wake_id": wake_id, "processed": False}
            prompt = f"ADE durable inbox changed for role {role}. Read the inbox under current authority. This wake is not intake, understanding or processed proof."
            started = time.monotonic()
            try:
                answer = native_call(["send", "--json", "--no-wait", "--behavior", "queue", target, "--prompt", prompt])
                if not isinstance(answer, dict) or answer.get("status") not in ("queued", "sent", "completed"):
                    raise CoordinationError("WAKE_NATIVE_OUTCOME_UNKNOWN")
            except Exception:  # noqa: BLE001 - an unconfirmed wake send is reported unknown-no-retry and never retried
                return {"status": "unknown-no-retry", "wake_id": wake_id, "processed": False}
            receipt = {"native_status": answer["status"]}
            with db:
                db.execute(
                    "UPDATE wakes SET status='ACCEPTED_UNCONFIRMED',result=? WHERE id=?",
                    (_dumps_strict(receipt), wake_id),
                )
            metric("inbox wake", time.monotonic() - started, len(prompt.encode()), 0, wake_calls=1)
            try:
                protocol(
                    "shared-operation reconcile",
                    {"snapshot": current, "id": wake_id, "state": "SUCCEEDED", "result": receipt, "evidence": {"native_acceptance": answer["status"], "wake_id": wake_id}},
                    cfg=cfg,
                )
            except Exception:  # noqa: BLE001 - an unconfirmed ledger write after an accepted send is reported accepted-ledger-unknown
                return {"status": "accepted-ledger-unknown", "wake_id": wake_id, "processed": False}
            with db:
                db.execute("UPDATE wakes SET status='ACCEPTED' WHERE id=?", (wake_id,))
            return {"status": "accepted", "wake_id": wake_id, "native_status": answer["status"], "processed": False}
        finally:
            db.close()


def reconcile(cfg, request, *, protocol=call):
    if not isinstance(request, dict):
        raise CoordinationError("INVALID_WAKE_RECONCILE_REQUEST")
    if request.get("state") not in ("SUCCEEDED", "NOT_APPLIED") or not request.get("evidence"):
        raise CoordinationError("WAKE_ENDPOINT_EVIDENCE_REQUIRED")
    wake_id = _valid_token(request.get("wake_id"))
    if wake_id is None:
        raise CoordinationError("INVALID_WAKE_ID")
    state_dir = _coerce_state_dir(cfg)
    identity = cfg.get("identity")
    if not isinstance(identity, dict):
        raise CoordinationError("INVALID_WAKE_CONFIG")
    payload = _dumps_strict({"result": request.get("result"), "evidence": request["evidence"]})
    with _sibling("ade_coord_resources").admission(state_dir):
        db = database(cfg)
        try:
            db.row_factory = sqlite3.Row
            found = db.execute("SELECT * FROM wakes WHERE id=?", (wake_id,)).fetchone()
            if not found:
                raise CoordinationError("UNKNOWN_WAKE_ID")
            row = dict(found)
            current = protocol("role get", {"role_id": row["role"]}, cfg=cfg)
            if not isinstance(current, dict) or not isinstance(current.get("record"), dict):
                raise CoordinationError("INVALID_WAKE_ROLE_RECORD")
            owner = current["record"].get("owner")
            if not isinstance(owner, dict):
                raise CoordinationError("INVALID_WAKE_ROLE_RECORD")
            if owner.get("host") != identity.get("host") or owner.get("server") != identity.get("server"):
                raise CoordinationError("REMOTE_WAKE_RECONCILIATION_REQUIRED")
            if os.environ.get("PASEO_AGENT_ID") and owner.get("agent") != os.environ["PASEO_AGENT_ID"]:
                raise CoordinationError("CURRENT_WAKE_RECONCILIATION_OWNER_REQUIRED")
            existing = protocol("shared-operation inspect", {"role_id": row["role"], "id": row["id"]}, cfg=cfg)
            if existing:
                if not isinstance(existing, dict) or not isinstance(existing.get("record"), dict):
                    raise CoordinationError("INVALID_WAKE_OPERATION_RECORD")
                op_record = existing["record"]
                op_state = op_record.get("state")
                if not isinstance(op_state, str):
                    raise CoordinationError("INVALID_WAKE_OPERATION_RECORD")
                if op_state != "UNKNOWN":
                    if op_state != request["state"]:
                        raise CoordinationError("IMMUTABLE_WAKE_ENDPOINT_RESULT")
                    resolution = op_record.get("resolution")
                    if not isinstance(resolution, dict) or "result" not in resolution or "evidence" not in resolution:
                        raise CoordinationError("INVALID_WAKE_OPERATION_RECORD")
                    request = {**request, "result": resolution["result"], "evidence": resolution["evidence"]}
                    payload = _dumps_strict({"result": request.get("result"), "evidence": request["evidence"]})
                else:
                    protocol(
                        "shared-operation reconcile",
                        {"snapshot": current, "id": row["id"], "state": request["state"], "result": request.get("result"), "evidence": request["evidence"]},
                        cfg=cfg,
                    )
            elif row["status"] != "RESERVED" or request["state"] != "NOT_APPLIED":
                raise CoordinationError("WAKE_AUTHORITATIVE_INTENT_MISSING")
            state = "ACCEPTED" if request["state"] == "SUCCEEDED" else ("REARMED_NOT_APPLIED" if request.get("rearm") is True else "NOT_APPLIED")
            with db:
                db.execute("UPDATE wakes SET status=?,result=? WHERE id=?", (state, payload, row["id"]))
            return {"wake_id": row["id"], "status": state, "processed": False}
        finally:
            db.close()


def reconcile_epoch_for_recovery(cfg, role, prior_epoch, evidence, *, protocol=call, _under_admission=False):
    """External recovery reconciliation of unresolved wake attempts for a dead/errored owner."""
    if not evidence:
        raise CoordinationError("WAKE_ENDPOINT_EVIDENCE_REQUIRED")
    if isinstance(prior_epoch, bool) or not isinstance(prior_epoch, int):
        raise CoordinationError("INVALID_WAKE_EPOCH")
    if _valid_token(role) is None:
        raise CoordinationError("INVALID_WAKE_ROLE")
    _dumps_strict({"evidence": evidence})
    state_dir = _coerce_state_dir(cfg)
    lock_ctx = contextlib.nullcontext() if _under_admission else _sibling("ade_coord_resources").admission(state_dir)
    with lock_ctx:
        db = database(cfg)
        reconciled = []
        try:
            rows = [
                row
                for row in _rows(db, role)
                if row["generation"] == cfg.get("generation")
                and not isinstance(row["epoch"], bool)
                and isinstance(row["epoch"], int)
                and row["epoch"] <= prior_epoch
                and row["status"] in ("RESERVED", "UNKNOWN", "ACCEPTED_UNCONFIRMED")
            ]
            if not rows:
                return {"reconciled": []}
            current = protocol("role get", {"role_id": role}, cfg=cfg)
            for row in rows:
                target_state = "SUCCEEDED" if row["status"] == "ACCEPTED_UNCONFIRMED" else "NOT_APPLIED"
                raw_result = row.get("result")
                if isinstance(raw_result, str) and raw_result:
                    try:
                        stored_result = _loads_strict(raw_result)
                    except (ValueError, TypeError, RecursionError):
                        stored_result = None
                else:
                    stored_result = None
                existing = protocol("shared-operation inspect", {"role_id": role, "id": row["id"]}, cfg=cfg)
                if existing:
                    if not isinstance(existing, dict) or not isinstance(existing.get("record"), dict):
                        raise CoordinationError("INVALID_WAKE_OPERATION_RECORD")
                    op_record = existing["record"]
                    op_state = op_record.get("state")
                    if not isinstance(op_state, str):
                        raise CoordinationError("INVALID_WAKE_OPERATION_RECORD")
                    if op_state == "UNKNOWN":
                        final_local = "ACCEPTED" if target_state == "SUCCEEDED" else "NOT_APPLIED"
                        final_payload = {"result": stored_result, "evidence": evidence}
                        final_payload_json = _dumps_strict(final_payload)
                        protocol(
                            "shared-operation reconcile",
                            {"snapshot": current, "id": row["id"], "state": target_state, "result": stored_result, "evidence": evidence},
                            cfg=cfg,
                        )
                    else:
                        final_local = "ACCEPTED" if op_state == "SUCCEEDED" else "NOT_APPLIED"
                        final_payload = op_record.get("resolution")
                        final_payload_json = _dumps_strict(final_payload)
                else:
                    final_local = "NOT_APPLIED"
                    final_payload = {"result": None, "evidence": evidence}
                    final_payload_json = _dumps_strict(final_payload)
                with db:
                    db.execute("UPDATE wakes SET status=?,result=? WHERE id=?", (final_local, final_payload_json, row["id"]))
                reconciled.append(row["id"])
            return {"reconciled": reconciled}
        finally:
            db.close()
