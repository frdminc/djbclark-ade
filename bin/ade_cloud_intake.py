"""ade_cloud_intake: Mac-side verify-before-parse cloud intake diode & payload-free Paseo wake (S9 Phase 2).

Enforces S9 structural defenses #1, #2, and #3 (docs/s9-cloud-paseo.md §C):
- Proof-of-possession `hello` handshake: verifies domain-separated Ed25519 PoP over
  (session_id, challenge, public_key_pem) and registers the ephemeral cloud session key
  first-write-only into ade_sign's session_keys.db (provenance="cloud").
- Inbound message diode: delegates to ade_cloud_inbox.ingest_signed_envelope() for single-transaction
  ACID verification + replay commit + inbox persistence BEFORE JetStream ack or lead wake.
- Payload-free Paseo wake: wakes the target lead ONLY when status=="idle", archivedAt is None,
  and pendingPermissions==[]; sends a 100% constant template containing ZERO cloud-controlled bytes.
"""
from __future__ import annotations

import base64
import datetime as dt
import fcntl
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ade_cloud_inbox as inbox  # noqa: E402
import ade_sign  # noqa: E402
from ade_send_origin import origin_env_for_argv  # noqa: E402 - Fork 15+ system send origin (docs/uparrow-smoke.md)

POP_DOMAIN = "ade-cloud-pop-v1\n"
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
LEAD_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
SIG_B64U_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")
MAX_SESSIONS_BYTES = 512 * 1024


class CloudIntakeError(ValueError):
    pass


def default_sessions_file() -> Path:
    override = os.environ.get("ADE_CLOUD_INTAKE_SESSIONS", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".local" / "state" / "djbclark-ade" / "cloud-intake" / "sessions.json"


def _ensure_private_dir(path: Path) -> None:
    missing: list[Path] = []
    cur = path
    while cur != cur.parent:
        try:
            os.lstat(cur)
            break
        except FileNotFoundError:
            missing.append(cur)
            cur = cur.parent
    if missing:
        st_anchor = os.lstat(cur)
        if stat.S_ISLNK(st_anchor.st_mode) and (not hasattr(os, "getuid") or st_anchor.st_uid == os.getuid()):
            raise CloudIntakeError(f"intake state ancestor {cur} must not be a symlink")
    # Create only missing directories with 0700 (never call path-based os.chmod), and validate every
    # created or concurrently-appeared component via lstat before descending.
    for d in reversed(missing):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        st_d = os.lstat(d)
        if stat.S_ISLNK(st_d.st_mode) or not stat.S_ISDIR(st_d.st_mode):
            raise CloudIntakeError(f"intake state directory {d} must be a regular directory (not a symlink)")
        if hasattr(os, "getuid") and st_d.st_uid != os.getuid():
            raise CloudIntakeError(f"intake state directory {d} is not owned by current user")
        if (stat.S_IMODE(st_d.st_mode) & 0o077) != 0:
            raise CloudIntakeError(f"intake state directory {d} must not be group/world accessible")
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise CloudIntakeError(f"intake state directory {path} must be a regular directory (not a symlink)")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise CloudIntakeError(f"intake state directory {path} is not owned by current user")
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        raise CloudIntakeError(f"intake state directory {path} must not be group/world accessible")


def _load_sessions_locked(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"v": 1, "sessions": {}}
    if path.is_symlink():
        raise CloudIntakeError(f"refusing symlinked sessions file: {path}")
    st = path.stat()
    if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        raise CloudIntakeError(f"sessions file {path} must be mode 0600")
    if st.st_size > MAX_SESSIONS_BYTES:
        raise CloudIntakeError("sessions file exceeds 512 KiB limit")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("v") != 1 or not isinstance(data.get("sessions"), dict):
        raise CloudIntakeError("corrupt intake sessions file schema")
    return data


def _save_sessions_locked(path: Path, data: dict[str, Any]) -> None:
    raw = (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    if len(raw) > MAX_SESSIONS_BYTES:
        raise CloudIntakeError("intake sessions file exceeds capacity cap")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _with_sessions_lock(path: Path, fn: Callable[[dict[str, Any]], Any]) -> Any:
    _ensure_private_dir(path.parent)
    lock_path = path.parent / f".{path.name}.lock"
    if lock_path.is_symlink():
        raise CloudIntakeError("refusing symlinked lock file")
    lfd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        data = _load_sessions_locked(path)
        result, dirty = fn(data)
        if dirty:
            _save_sessions_locked(path, data)
        return result
    finally:
        os.close(lfd)


def _lookup_key_optional(key_id: str, *, session_db: Path | None) -> ade_sign.KeyRecord | None:
    """Return KeyRecord if present, None ONLY on explicit unknown key_id, and propagate all registry errors."""
    try:
        return ade_sign.lookup_key(key_id, session_db=session_db)
    except ade_sign.SignError as exc:
        if exc.failure_class == "key" and exc.message == "unknown key_id":
            return None
        raise


def _pem_spki_der(pem: str) -> bytes | None:
    lines = [ln.strip() for ln in pem.strip().splitlines() if ln.strip()]
    if len(lines) < 3 or lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        return None
    try:
        return base64.b64decode("".join(lines[1:-1]), validate=True)
    except ValueError:
        return None


def _prune_expired_sessions(data: dict[str, Any], now: int) -> None:
    """Drop expired sessions so long-running intake registries do not accumulate toward MAX_SESSIONS_BYTES."""
    sessions = data.get("sessions")
    if not isinstance(sessions, dict):
        return
    expired = [sid for sid, rec in sessions.items() if isinstance(rec, dict) and now >= int(rec.get("expires_at", 0))]
    for sid in expired:
        sessions.pop(sid, None)


def register_session(
    *,
    session_id: str,
    lead_id: str,
    ttl_sec: int = 14400,
    challenge: str | None = None,
    sessions_file: Path | None = None,
    session_db: Path | None = None,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Pre-register a cloud session with a one-time PoP challenge and bound Paseo lead_id."""
    if not SESSION_ID_RE.fullmatch(session_id):
        raise CloudIntakeError("session_id must match ^[A-Za-z0-9_-]{8,64}$")
    if not LEAD_ID_RE.fullmatch(lead_id):
        raise CloudIntakeError("lead_id must be a canonical lowercase Paseo UUID")
    if ttl_sec < 60 or ttl_sec > 43200:
        raise CloudIntakeError("ttl_sec must be between 60 and 43200 seconds")
    chal = challenge or secrets.token_urlsafe(32)
    if not CHALLENGE_RE.fullmatch(chal):
        raise CloudIntakeError("challenge must match ^[A-Za-z0-9_-]{32,128}$")
    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    expires_iso = ade_sign.format_utc(now + ttl_sec)
    sfile = sessions_file or default_sessions_file()
    sdb = session_db or ade_sign.default_session_keys_db()

    key_id = f"sess-{session_id}"

    def _op(data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        # Check permanent session_db reservation UNDER the sessions lock so a concurrent handle_hello
        # binding this session_id cannot race between expiry check and registration.
        # Only explicit "unknown key_id" proves absence; all DB/lock/ambiguous-key errors fail closed.
        if sdb.exists():
            try:
                existing_key = _lookup_key_optional(key_id, session_db=sdb)
            except ade_sign.SignError as exc:
                raise CloudIntakeError(
                    f"failed to verify permanent session key reservation for {session_id!r}: {exc.message}"
                ) from exc
            if existing_key is not None:
                raise CloudIntakeError(
                    f"session_id {session_id!r} was previously bound to permanent key_id {key_id!r}; allocate a fresh session_id"
                )
        _prune_expired_sessions(data, now)
        if session_id in data["sessions"]:
            raise CloudIntakeError(f"session_id {session_id!r} already registered")
        rec = {
            "session_id": session_id,
            "lead_id": lead_id,
            "challenge": chal,
            "created_at": now,
            "expires_at": now + ttl_sec,
            "expires": expires_iso,
            "key_id": None,
            "public_key_pem": None,
            "pop_verified_at": None,
        }
        data["sessions"][session_id] = rec
        return {
            "ok": True,
            "action": "register-session",
            "session_id": session_id,
            "lead_id": lead_id,
            "challenge": chal,
            "expires": expires_iso,
        }, True

    return _with_sessions_lock(sfile, _op)


def _verify_ed25519_pop(public_key_pem: str, payload_bytes: bytes, sig_b64u: str) -> str | None:
    """Verify raw Ed25519 signature over POP_DOMAIN + canonical payload via trusted Node 22+.

    Enforces `key.asymmetricKeyType === 'ed25519'` (rejecting RSA/EC keys that Node's
    `crypto.verify(null, ...)` would otherwise accept) and returns the canonical SPKI PEM
    string on success (or None on failure).
    """
    if not SIG_B64U_RE.fullmatch(sig_b64u):
        return None
    node_bin = ade_sign.resolve_trusted_node()
    script = (
        "const crypto = require('node:crypto');"
        "const fs = require('node:fs');"
        "const req = JSON.parse(fs.readFileSync(0, 'utf8'));"
        "const key = crypto.createPublicKey(req.pub_pem);"
        "if (key.asymmetricKeyType !== 'ed25519') {"
        "  process.stdout.write(JSON.stringify({ ok: false }));"
        "  process.exit(0);"
        "}"
        "const ok = crypto.verify(null, Buffer.from(req.msg_b64, 'base64'), "
        "key, Buffer.from(req.sig_b64u, 'base64url'));"
        "const canonical = ok ? key.export({ type: 'spki', format: 'pem' }).toString() : null;"
        "process.stdout.write(JSON.stringify({ ok: Boolean(ok), canonical_pub_pem: canonical }));"
    )
    req_json = json.dumps({
        "pub_pem": public_key_pem,
        "msg_b64": base64.b64encode(payload_bytes).decode("ascii"),
        "sig_b64u": sig_b64u,
    })
    proc = subprocess.run(
        [node_bin, "-e", script],
        input=req_json,
        env={"PATH": "/usr/bin:/bin", "NO_COLOR": "1"},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return None
    try:
        parsed = json.loads(proc.stdout)
    except ValueError:
        return None
    if parsed.get("ok") is True and isinstance(parsed.get("canonical_pub_pem"), str):
        return parsed["canonical_pub_pem"].strip() + "\n"
    return None


def build_pop_signing_input(session_id: str, challenge: str, public_key_pem: str) -> bytes:
    """Canonical domain-separated PoP bytes signed by the cloud sandbox's ephemeral Ed25519 key."""
    canon = ade_sign.canonicalize_jcs({
        "challenge": challenge,
        "public_key_pem": public_key_pem.strip() + "\n",
        "session_id": session_id,
    })
    return (POP_DOMAIN + canon).encode("utf-8")


def handle_hello(
    raw_hello_json: str,
    *,
    sessions_file: Path | None = None,
    session_db: Path | None = None,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Verify a cloud sandbox's proof-of-possession hello and bind its ephemeral key first-write-only."""
    try:
        obj = ade_sign.parse_strict_json(raw_hello_json)
    except ade_sign.SignError as exc:
        raise CloudIntakeError(f"malformed hello JSON: {exc.message}") from exc
    if not isinstance(obj, dict):
        raise CloudIntakeError("hello payload must be a JSON object")
    allowed_keys = {"v", "type", "session_id", "challenge", "public_key_pem", "pop_sig_b64u"}
    if set(obj.keys()) != allowed_keys:
        raise CloudIntakeError("hello payload keys mismatch")
    if obj.get("v") != 1 or obj.get("type") != "ade.cloud.hello":
        raise CloudIntakeError("unsupported hello type or version")
    session_id = obj["session_id"]
    challenge = obj["challenge"]
    pub_pem = obj["public_key_pem"]
    sig_b64u = obj["pop_sig_b64u"]
    if (
        not isinstance(session_id, str)
        or not SESSION_ID_RE.fullmatch(session_id)
        or not isinstance(challenge, str)
        or not CHALLENGE_RE.fullmatch(challenge)
        or not isinstance(pub_pem, str)
        or not isinstance(sig_b64u, str)
        or not SIG_B64U_RE.fullmatch(sig_b64u)
    ):
        raise CloudIntakeError("invalid hello field format")

    norm_pub = pub_pem.strip() + "\n"
    if not norm_pub.startswith("-----BEGIN PUBLIC KEY-----\n") or not norm_pub.endswith("-----END PUBLIC KEY-----\n"):
        raise CloudIntakeError("public_key_pem must be a valid SPKI PEM public key")

    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    sfile = sessions_file or default_sessions_file()

    def _op(data: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        _prune_expired_sessions(data, now)
        rec = data["sessions"].get(session_id)
        if not isinstance(rec, dict):
            raise CloudIntakeError(f"unknown cloud session_id: {session_id}")
        if now >= int(rec["expires_at"]):
            raise CloudIntakeError(f"cloud session {session_id} has expired")
        if not secrets.compare_digest(str(rec["challenge"]), challenge):
            raise CloudIntakeError("hello challenge mismatch")

        # Always verify Ed25519 proof-of-possession over the original protocol input BEFORE
        # checking idempotency or modifying state; compare/store the canonical exported SPKI PEM.
        pop_bytes = build_pop_signing_input(session_id, challenge, norm_pub)
        canonical_pub = _verify_ed25519_pop(norm_pub, pop_bytes, sig_b64u)
        if canonical_pub is None:
            raise CloudIntakeError("Ed25519 proof-of-possession signature verification failed")

        if rec.get("key_id") is not None:
            stored_der = _pem_spki_der(str(rec.get("public_key_pem") or ""))
            canon_der = _pem_spki_der(canonical_pub)
            if stored_der is not None and stored_der == canon_der:
                return {
                    "ok": True,
                    "action": "hello",
                    "idempotent": True,
                    "session_id": session_id,
                    "key_id": rec["key_id"],
                    "lead_id": rec["lead_id"],
                }, False
            raise CloudIntakeError(f"session {session_id} already bound to a different ephemeral key")

        key_id = f"sess-{session_id}"
        expected_owner = f"cloud:{session_id}"
        try:
            ade_sign.add_key(
                key_id=key_id,
                owner_type="agent",
                owner_id=expected_owner,
                provenance="cloud",
                public_key=canonical_pub,
                expires=str(rec["expires"]),
                store="session",
                session_db=session_db,
                now_epoch=now,
            )
        except ade_sign.SignError as exc:
            # Reconcile partial-commit crash (key persisted in session_db before sessions.json was replaced)
            # ONLY if the existing DB key matches owner, canonical key material, provenance, expiry, and unrevoked state.
            try:
                existing = _lookup_key_optional(key_id, session_db=session_db)
            except ade_sign.SignError as lookup_exc:
                raise CloudIntakeError(f"failed to register session key: {exc.message} (lookup failed: {lookup_exc.message})") from exc
            if (
                existing is None
                or existing.revoked
                or existing.owner_type != "agent"
                or existing.owner_id != expected_owner
                or existing.provenance != "cloud"
                or existing.public_key.strip() != canonical_pub.strip()
                or existing.expires != str(rec["expires"])
            ):
                raise CloudIntakeError(f"failed to register session key: {exc.message}") from exc

        rec["key_id"] = key_id
        rec["public_key_pem"] = canonical_pub
        rec["pop_verified_at"] = now
        return {
            "ok": True,
            "action": "hello",
            "idempotent": False,
            "session_id": session_id,
            "key_id": key_id,
            "lead_id": rec["lead_id"],
            "expires": rec["expires"],
        }, True

    return _with_sessions_lock(sfile, _op)


def build_constant_wake_message(inbox_id: str) -> str:
    """Defense #2: 100% constant-template, payload-free wake containing ZERO cloud-controlled bytes."""
    if not inbox.INBOX_ID_RE.fullmatch(inbox_id):
        raise CloudIntakeError(f"invalid inbox_id for wake template: {inbox_id!r}")
    return (
        f"New verified cloud inbox message {inbox_id} "
        "(provenance: cloud, operator_approval: false).\n"
        f"Read with: bin/ade-cloud-inbox read --id {inbox_id}"
    )


def _sanitized_paseo_env() -> dict[str, str]:
    """Return child env stripped of private signing keys, operator approval keys, and NATS seeds."""
    drop = {
        "ADE_SIGN_PRIVATE_KEY_PEM",
        "ADE_OPERATOR_APPROVAL_PRIVATE_KEY_PEM",
        "ADE_SIGN_PRIVATE_KEY",
        "ADE_SIGN_PRIVATE_KEY_FILE",
    }
    out_env: dict[str, str] = {}
    for k, v in os.environ.items():
        if (
            k in drop
            or k.startswith("ADE_NATS_CLOUD_")
            or k.endswith(("_PRIVATE_KEY", "_PRIVATE_KEY_PEM", "_SIGNING_SEED"))
        ):
            continue
        out_env[k] = v
    return out_env


def _default_paseo_status(lead_id: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["paseo", "agent", "inspect", lead_id, "--json"],
        env=_sanitized_paseo_env(),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise CloudIntakeError(f"paseo agent inspect failed (exit {proc.returncode})")
    return json.loads(proc.stdout)


def _default_paseo_send(lead_id: str, message: str) -> tuple[bool, str]:
    argv = ["paseo", "send", "--no-wait", lead_id, message]
    proc = subprocess.run(
        argv,
        env=origin_env_for_argv("ade:cloud-intake", argv, _sanitized_paseo_env()),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return proc.returncode == 0, (proc.stdout or proc.stderr or "").strip()[:200]


def maybe_wake_lead(
    lead_id: str,
    inbox_id: str,
    *,
    allow_best_effort: bool = False,
    status_fn: Callable[[str], dict[str, Any]] | None = None,
    send_fn: Callable[[str, str], tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """Send a payload-free wake ONLY when the lead is idle, unarchived, and has no pending permissions.

    Because Paseo currently lacks a daemon-side atomic conditional-send RPC, live wakes fail closed
    (`deferred_pending_daemon_conditional_send`) unless `allow_best_effort=True` is explicitly passed.
    Never raises after a durable inbox commit.
    """
    if not LEAD_ID_RE.fullmatch(lead_id):
        raise CloudIntakeError(f"invalid Paseo lead_id: {lead_id!r}")
    if not allow_best_effort:
        return {"woke": False, "reason": "deferred_pending_daemon_conditional_send"}
    wake_msg = build_constant_wake_message(inbox_id)
    get_status = status_fn or _default_paseo_status
    do_send = send_fn or _default_paseo_send
    try:
        snap = get_status(lead_id)
    except Exception as exc:  # noqa: BLE001
        return {"woke": False, "reason": f"status_unavailable: {exc}"}

    if not isinstance(snap, dict):
        return {"woke": False, "reason": "status_malformed"}
    inner = snap.get("snapshot") if isinstance(snap.get("snapshot"), dict) else snap
    state = str(inner.get("status") or inner.get("Status") or snap.get("status") or snap.get("Status") or "").lower()
    has_archived_at = "archivedAt" in inner or "ArchivedAt" in inner
    has_archived_flag = "archived" in inner or "Archived" in inner
    if not has_archived_at and not has_archived_flag:
        return {"woke": False, "reason": "lead_archive_state_unknown"}
    if has_archived_flag:
        archived_flag = inner["archived"] if "archived" in inner else inner["Archived"]
        if type(archived_flag) is not bool:
            return {"woke": False, "reason": "lead_archive_state_malformed"}
        if archived_flag is True:
            return {"woke": False, "reason": "lead_archived"}
    if has_archived_at:
        archived_at = inner["archivedAt"] if "archivedAt" in inner else inner["ArchivedAt"]
        if archived_at is not None:
            return {"woke": False, "reason": "lead_archived"}
    pending = inner.get("pendingPermissions") if "pendingPermissions" in inner else inner.get("PendingPermissions")
    if state != "idle":
        return {"woke": False, "reason": f"lead_not_idle:{state or 'unknown'}"}
    if not isinstance(pending, list) or len(pending) != 0:
        return {"woke": False, "reason": "lead_has_pending_permissions"}

    try:
        ok, detail = do_send(lead_id, wake_msg)
    except Exception as exc:  # noqa: BLE001
        return {"woke": False, "reason": f"send_error:{type(exc).__name__}"}
    return {"woke": bool(ok), "reason": "sent" if ok else f"send_failed:{detail}"}


def handle_inbound_message(
    raw_envelope_json: str,
    *,
    expected_to: str,
    expected_inbox: str | None = None,
    session_id: str | None = None,
    transport: str = "nats-wss",
    wake_lead: bool = True,
    allow_best_effort_wake: bool = False,
    sessions_file: Path | None = None,
    inbox_db: Path | None = None,
    static_path: Path | None = None,
    session_db: Path | None = None,
    audit_log: Path | None = None,
    now_epoch: int | None = None,
    status_fn: Callable[[str], dict[str, Any]] | None = None,
    send_fn: Callable[[str, str], tuple[bool, str]] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Verify, bind signer to active session & lead BEFORE nonce commit, atomically persist, and emit gated wake."""
    if not session_id or not SESSION_ID_RE.fullmatch(session_id):
        return False, {
            "ok": False,
            "failure_class": "policy",
            "reason": "valid --session-id is required for cloud intake",
            "consumed": False,
        }
    now = int(dt.datetime.now(dt.timezone.utc).timestamp()) if now_epoch is None else int(now_epoch)
    sfile = sessions_file or default_sessions_file()
    if not sfile.exists():
        return False, {
            "ok": False,
            "failure_class": "policy",
            "reason": f"unknown cloud session_id {session_id!r}: sessions registry absent",
            "consumed": False,
        }

    def _lookup(data: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
        return data["sessions"].get(session_id), False

    rec = _with_sessions_lock(sfile, _lookup)
    if not isinstance(rec, dict):
        return False, {
            "ok": False,
            "failure_class": "policy",
            "reason": f"unknown cloud session_id {session_id!r}",
            "consumed": False,
        }
    if now >= int(rec.get("expires_at", 0)):
        return False, {
            "ok": False,
            "failure_class": "expiry",
            "reason": f"cloud session {session_id!r} has expired",
            "consumed": False,
        }
    bound_key_id = rec.get("key_id")
    bound_lead = rec.get("lead_id")
    if not isinstance(bound_key_id, str) or not bound_key_id or not isinstance(bound_lead, str):
        return False, {
            "ok": False,
            "failure_class": "policy",
            "reason": f"cloud session {session_id!r} has not completed PoP hello binding",
            "consumed": False,
        }
    if bound_lead != expected_to:
        return False, {
            "ok": False,
            "failure_class": "recipient",
            "reason": "expected_to does not match session's bound lead_id",
            "consumed": False,
        }
    expected_owner = f"cloud:{session_id}"

    def _validate_session_binding(payload: Any, key_rec: Any) -> None:
        if key_rec.key_id != bound_key_id:
            raise ValueError(f"signer key_id {key_rec.key_id!r} does not match session's bound key {bound_key_id!r}")
        if key_rec.owner_type != "agent" or key_rec.owner_id != expected_owner:
            raise ValueError(f"signer owner {key_rec.owner_id!r} does not match session {expected_owner!r}")
        if key_rec.provenance != "cloud":
            raise ValueError(f"signer provenance {key_rec.provenance!r} must be 'cloud'")
        if not isinstance(payload, dict) or payload.get("session_id") != session_id:
            raise ValueError("envelope payload must be a JSON object with matching session_id")

    ok, res = inbox.ingest_signed_envelope(
        raw_envelope_json,
        expected_to=bound_lead,
        expected_inbox=expected_inbox,
        transport=transport,
        session_id=session_id,
        inbox_db=inbox_db,
        static_path=static_path,
        session_db=session_db,
        audit_log=audit_log,
        now_epoch=now_epoch,
        payload_validator=_validate_session_binding,
    )
    if not ok:
        return False, res

    wake_res: dict[str, Any] = {"woke": False, "reason": "disabled"}
    if wake_lead and LEAD_ID_RE.fullmatch(bound_lead):
        wake_res = maybe_wake_lead(
            bound_lead,
            res["inbox_id"],
            allow_best_effort=allow_best_effort_wake,
            status_fn=status_fn,
            send_fn=send_fn,
        )
    return True, {**res, "ingested": True, "wake": wake_res}
