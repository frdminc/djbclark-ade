"""Shared ADE NATS clipboard relay library (sender and Mac receiver, 2026-12-18).

Uses the dedicated bounded, deletable `ADE_CLIP_V1` JetStream carrier over local
`coord.sock` (never `ADE_COORD_V1` and never `coord.sqlite` outbox), with
domain-separated Ed25519 signatures (`ADE-CLIP-V1\\x00` via `bin/ade_sign.py` and
`lib/ade-sign`), static key-registry host binding (`clip-host:<sender_host>`),
TTL/future-skew checks, SQLite replay protection, at-most-once local attempt
tracking, per-tick/per-minute apply rate limits, fail-closed text validation
(refusing NUL, terminal controls, bidi controls, zero-width, and Unicode tag
characters `U+E0000`–`U+E007F`), and consent-by-paste plus a best-effort local
macOS after-delivery notification (validated metadata only, never clipboard text).
"""
from __future__ import annotations

import argparse
from collections import deque
import errno
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from typing import Any

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import ade_sign  # noqa: E402

DEFAULT_ROLE = "mac_clip"
CLIP_PAYLOAD_KIND = "clip.v1"
MAX_CLIP_BYTES = 256 * 1024  # 256 KiB raw UTF-8 cap
MAX_ENVELOPE_BYTES = 512 * 1024  # 512 KiB UTF-8 JSON envelope cap (ensure_ascii=False; well below NATS 1 MiB)
MAX_IPC_RESPONSE_BYTES = 16 * 1024 * 1024
DEFAULT_TIMEOUT_S = 15.0
DEFAULT_POLL_INTERVAL_S = 0.25
DEFAULT_TTL_S = 120
MAX_TTL_S = 120
MAX_FUTURE_SKEW_MS = 10_000
DEFAULT_RECV_LIMIT = 10
DEFAULT_RECV_INTERVAL_S = 1.0
DEFAULT_RECV_DURATION_S = 55.0
DEFAULT_MAX_PER_TICK = 3
DEFAULT_MAX_PER_MINUTE = 15
CLIP_SUBPROCESS_TIMEOUT_S = 15.0
COORD_SUBPROCESS_TIMEOUT_S = 30.0
SOCKET_IO_TIMEOUT_S = 15.0
ATTEMPTS_RETENTION_SEC = 90_000  # 25 hours

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_NO_ROUTE = 3

SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
# Forbidden terminal control characters (NUL checked separately; TAB 0x09, LF 0x0A, CR 0x0D allowed):
# C0 0x01-0x08, 0x0B-0x0C, 0x0E-0x1F (includes ESC 0x1B), DEL 0x7F, and C1 U+0080-U+009F.
FORBIDDEN_CONTROL_RE = re.compile(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f\u0080-\u009f]")
# Forbidden Unicode bidi controls, zero-width characters (operator ruling 2026-12-18, #1573 Part 2), and
# invisible Unicode tag characters U+E0000-U+E007F (#1603: language tag U+E0001, ASCII tag block
# U+E0020-U+E007E, cancel tag U+E007F, and reserved code points in the block):
# U+061C, U+200B-U+200F, U+202A-U+202E, U+2060, U+2066-U+2069, U+FEFF, U+E0000-U+E007F.
# Refused, never stripped. Note this also refuses ZWJ (U+200D) and ZWNJ (U+200C), so emoji ZWJ sequences
# and some Persian/Indic text cannot be relayed.
# `lib/ade-coord/clip-text-policy.js` (`hasForbiddenClipFormatChar`) keeps the identical set; both test suites pin it.
FORBIDDEN_FORMAT_RE = re.compile("[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
FORMAT_CHARS_REASON = "bidi_or_zero_width"
NOTIFY_TIMEOUT_S = 5.0
NOTIFY_FIELD_MAX = 64
NOTIFY_TITLE = "ADE clipboard"
NOTIFY_OSASCRIPT = "/usr/bin/osascript"

CLIP_ENVELOPE_KEYS = frozenset({
    "type",
    "v",
    "alg",
    "key_id",
    "sender_role",
    "sender_host",
    "target_role",
    "message_id",
    "issued_at_ms",
    "ttl_ms",
    "payload_hash",
    "payload",
    "sig",
})
CLIP_PAYLOAD_KEYS = frozenset({"kind", "text", "byte_len", "sha256"})

_NO_ROUTE_COORD_CODES = frozenset({
    "DAEMON_UNAVAILABLE",
    "BROKER_UNAVAILABLE",
    "CREDENTIAL_MISSING",
    "CREDENTIAL_EMPTY",
    "MANAGED_BOUNDARY_UNAVAILABLE",
    "ENROLLMENT_REQUIRED",
    "CLIP_NOT_PROVISIONED",
    "ROLE_NOT_ENROLLED",
    "ROLE_NOT_ACTIVE",
})


class ClipError(RuntimeError):
    """Operational failure (maps to exit 1)."""


class NoRouteError(ClipError):
    """Clipboard relay route unavailable (maps to exit 3)."""


class ClipUsageError(ClipError):
    """CLI argument or environment configuration usage error (maps to exit 2)."""


class ClipValidationError(ClipError):
    """Permanent message validation, auth, expiry, or replay failure (acked `rejected`)."""


class ClipTransportError(ClipError):
    """Transient transport/IPC/storage failure (never permanently rejects a message)."""


class CoordIpcError(ClipTransportError):
    def __init__(self, code: str, message: str | None = None):
        self.code = code
        super().__init__(message or code)


def safe_token(value: Any, label: str = "token") -> str:
    if not isinstance(value, str) or not SAFE_TOKEN_RE.fullmatch(value):
        raise ClipValidationError(f"invalid {label}")
    return value


def safe_log_token(value: Any, *, max_len: int = 64) -> str:
    """Sanitize untrusted identifiers/reasons for single-line bounded log output."""
    if isinstance(value, str) and len(value) <= max_len and SAFE_TOKEN_RE.fullmatch(value):
        return value
    raw = str(value)
    if len(raw) > max_len:
        raw = raw[:max_len] + "..."
    return repr(raw)


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _parse_finite_float(raw: Any, label: str, *, allow_zero: bool = False) -> float:
    try:
        val = float(raw)
    except (TypeError, ValueError) as exc:
        raise ClipUsageError(f"{label} must be a finite number") from exc
    if not math.isfinite(val):
        raise ClipUsageError(f"{label} must be finite")
    if allow_zero:
        if val < 0:
            raise ClipUsageError(f"{label} must be non-negative")
    elif val <= 0:
        raise ClipUsageError(f"{label} must be positive")
    return val


def _parse_pos_int(raw: Any, label: str, *, minimum: int = 1, maximum: int | None = None) -> int:
    if isinstance(raw, bool):
        raise ClipUsageError(f"{label} must be an integer")
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ClipUsageError(f"{label} must be an integer") from exc
    if val < minimum or (maximum is not None and val > maximum):
        bound = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
        raise ClipUsageError(f"{label} must be in {bound}")
    return val


def _read_private_json(path: Path, *, allow_root: bool = True, missing_is_no_route: bool = False) -> dict[str, Any]:
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        if missing_is_no_route:
            raise NoRouteError(f"missing {path.name}") from exc
        raise ClipError(f"missing {path.name}") from exc
    except OSError as exc:
        raise ClipError(f"cannot stat {path.name}") from exc
    uid = os.geteuid()
    allowed_uids = (0, uid) if allow_root else (uid,)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022) or st.st_uid not in allowed_uids:
        raise ClipError(f"untrusted file {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fst = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o022) or fst.st_uid not in allowed_uids:
                raise ClipError(f"untrusted file {path.name}")
            data = json.load(fh)
    except ClipError:
        raise
    except Exception as exc:
        raise ClipError(f"invalid JSON in {path.name}") from exc
    if not isinstance(data, dict):
        raise ClipError(f"expected JSON object in {path.name}")
    return data


def _merge_enrolled_registry(cfg: dict[str, Any]) -> dict[str, Any]:
    state_dir = Path(cfg["state_dir"])
    try:
        dst = os.lstat(state_dir)
    except FileNotFoundError:
        return cfg
    except OSError as exc:
        raise ClipError("cannot stat coord state_dir") from exc
    uid = os.geteuid()
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode) or (dst.st_mode & 0o022) or dst.st_uid not in (0, uid):
        raise ClipError("untrusted coord state_dir")
    reg_path = state_dir / "enrolled_registry.json"
    if not reg_path.exists() and not reg_path.is_symlink():
        return cfg
    reg = _read_private_json(reg_path, allow_root=True)
    if (
        reg.get("version") != 1
        or reg.get("generation") != cfg["generation"]
        or not all(isinstance(reg.get(k), dict) for k in ("roles", "aliases", "assignments", "claims"))
    ):
        raise ClipError("enrolled_registry.json version or generation mismatch")
    roles = dict(cfg["roles"])
    for role_id, dyn_role in reg["roles"].items():
        safe_token(role_id, "role_id")
        if not isinstance(dyn_role, dict):
            raise ClipError("malformed dynamic role entry")
        if role_id in cfg["roles"]:
            merged = {**dyn_role, **cfg["roles"][role_id]}
            for rt_k in ("owner", "state", "ownership_epoch"):
                if rt_k in dyn_role:
                    merged[rt_k] = dyn_role[rt_k]
            roles[role_id] = merged
        else:
            roles[role_id] = dict(dyn_role)
    assignments = dict(cfg["assignments"])
    for worker_id, assign_meta in reg["assignments"].items():
        safe_token(worker_id, "worker_id")
        if not isinstance(assign_meta, dict) or not isinstance(assign_meta.get("recipient_role"), str):
            raise ClipError("malformed dynamic assignment entry")
        safe_token(assign_meta["recipient_role"], "recipient_role")
        if worker_id in cfg["assignments"]:
            st_a = cfg["assignments"][worker_id]
            if st_a.get("recipient_role") != assign_meta["recipient_role"]:
                raise ClipError("dynamic assignment conflicts with static config")
        assignments[worker_id] = dict(assign_meta)
    return {**cfg, "roles": roles, "assignments": assignments}


def load_coord_config(*, include_registry: bool = True) -> dict[str, Any]:
    """Load and validate local ADE_COORD_CONFIG (or enrollment marker) with strict ownership/mode checks."""
    cfg_env = os.environ.get("ADE_COORD_CONFIG", "").strip()
    if cfg_env:
        cfg_path = Path(cfg_env).expanduser()
        if not cfg_path.is_absolute():
            raise ClipError("ADE_COORD_CONFIG must be absolute")
        if not cfg_path.exists() and not cfg_path.is_symlink():
            raise NoRouteError("ADE_COORD_CONFIG file absent")
    else:
        marker_env = os.environ.get("ADE_COORD_ENROLLMENT_MARKER", "").strip()
        marker_path = (
            Path(marker_env).expanduser()
            if marker_env
            else (Path.home() / ".local" / "state" / "ade-coord" / "enrollment.json")
        )
        if not marker_path.exists() and not marker_path.is_symlink():
            raise NoRouteError("host not enrolled in ADE NATS coord")
        marker = _read_private_json(marker_path, allow_root=True)
        raw_cfg = marker.get("config")
        if not isinstance(raw_cfg, str) or not Path(raw_cfg).is_absolute():
            raise ClipError("enrollment marker missing absolute config path")
        cfg_path = Path(raw_cfg)
        if not cfg_path.exists() and not cfg_path.is_symlink():
            raise ClipError("enrolled ADE coord config file missing")

    cfg = _read_private_json(cfg_path, allow_root=True)

    manifest_raw = cfg.get("generation_manifest")
    state_dir_raw = cfg.get("state_dir")
    generation = cfg.get("generation")
    identity = cfg.get("identity")
    if (
        not isinstance(manifest_raw, str)
        or not Path(manifest_raw).is_absolute()
        or not isinstance(state_dir_raw, str)
        or not Path(state_dir_raw).is_absolute()
        or not isinstance(generation, str)
        or not SAFE_TOKEN_RE.fullmatch(generation)
        or not isinstance(identity, dict)
        or set(identity) != {"host", "server"}
        or not all(isinstance(identity[k], str) and identity[k].strip() for k in ("host", "server"))
        or not all(isinstance(cfg.get(k), dict) for k in ("roles", "claims", "aliases", "assignments"))
    ):
        raise ClipError("invalid ADE coord config schema")

    manifest = _read_private_json(Path(manifest_raw), allow_root=True)
    if manifest.get("generation") != generation or manifest.get("reconciled") is not True:
        raise ClipError("generation_manifest mismatch or unreconciled")

    if include_registry:
        cfg = _merge_enrolled_registry(cfg)
    return cfg


def verify_coord_sock(sock_path: Path, *, allow_sticky_parent: bool = False) -> Path:
    """Verify coord.sock is a real same-UID Unix socket inside a trusted parent directory."""
    if not sock_path.is_absolute():
        raise ClipError("coord.sock path must be absolute")
    parent = sock_path.parent
    uid = os.geteuid()
    try:
        pst = os.lstat(parent)
    except FileNotFoundError as exc:
        raise NoRouteError("coord state directory absent") from exc
    except OSError as exc:
        raise ClipError("cannot stat coord state directory") from exc
    sticky_temp = allow_sticky_parent and bool(pst.st_mode & stat.S_ISVTX)
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise ClipError("untrusted coord state directory")
    if not sticky_temp and ((pst.st_mode & 0o022) != 0 or pst.st_uid != uid):
        raise ClipError("untrusted coord state directory permissions")

    try:
        sst = os.lstat(sock_path)
    except FileNotFoundError as exc:
        raise NoRouteError("coord.sock absent (CoordDaemon not running)") from exc
    except OSError as exc:
        raise ClipError("cannot stat coord.sock") from exc
    if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != uid:
        raise ClipError("untrusted coord.sock")
    return sock_path


def resolve_coord_sock(cfg: dict[str, Any], sock_override: str | None = None) -> Path:
    raw = sock_override if sock_override is not None else os.environ.get("ADE_CLIP_COORD_SOCK", "").strip()
    if raw:
        return verify_coord_sock(Path(raw).expanduser(), allow_sticky_parent=True)
    return verify_coord_sock(Path(cfg["state_dir"]) / "coord.sock", allow_sticky_parent=False)


def socket_rpc(sock_path: Path, command: str, body: dict[str, Any], *, generation: str, timeout_s: float = SOCKET_IO_TIMEOUT_S) -> Any:
    """Send one newline-delimited UTF-8 JSON command to CoordDaemon over coord.sock."""
    envelope = {"command": command, "input": {**body, "generation": generation}}
    encoded = (json.dumps(envelope, allow_nan=False, ensure_ascii=False) + "\n").encode("utf-8")
    if len(encoded) > MAX_IPC_RESPONSE_BYTES:
        raise ClipError("IPC request exceeds maximum size")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout_s)
        try:
            sock.connect(str(sock_path))
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            raise NoRouteError("coord.sock not listening (CoordDaemon not running)") from exc
        except OSError as exc:
            raise ClipTransportError("coord.sock connect failed") from exc
        sock.sendall(encoded)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_IPC_RESPONSE_BYTES:
                raise ClipTransportError("coord.sock response exceeded maximum size")
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    except (NoRouteError, ClipError):
        raise
    except TimeoutError as exc:
        raise ClipTransportError(f"coord.sock timed out on {command}") from exc
    except OSError as exc:
        raise ClipTransportError(f"coord.sock I/O error on {command}") from exc
    finally:
        sock.close()

    raw = b"".join(chunks)
    if b"\n" not in raw:
        raise ClipTransportError(f"truncated coord.sock response for {command}")
    line = raw.split(b"\n", 1)[0]
    try:
        resp = json.loads(line.decode("utf-8"))
    except Exception as exc:
        raise ClipTransportError(f"malformed coord.sock JSON for {command}") from exc
    if not isinstance(resp, dict) or "ok" not in resp:
        raise ClipTransportError(f"malformed coord.sock envelope for {command}")
    if not resp["ok"]:
        err = resp.get("error") if isinstance(resp.get("error"), dict) else {}
        code = str(err.get("code") or "UNKNOWN")
        if code in _NO_ROUTE_COORD_CODES:
            raise NoRouteError(f"coord unavailable ({code})")
        raise CoordIpcError(code, f"coord error ({code})")
    return resp.get("result")


def validate_input_bytes(raw: bytes, *, max_bytes: int = MAX_CLIP_BYTES) -> tuple[str, int, str]:
    """Validate raw clipboard bytes. Refuses (never strips) oversized input, NUL, invalid UTF-8, forbidden control bytes, bidi controls, zero-width characters, and Unicode tag characters (U+E0000-U+E007F)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ClipError("expected raw bytes")
    data = bytes(raw)
    if len(data) > max_bytes:
        raise ClipError(f"clipboard payload exceeds {max_bytes} byte cap")
    if b"\x00" in data:
        raise ClipError("clipboard payload contains NUL byte (refused, never stripped)")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ClipError("clipboard payload is not valid UTF-8") from exc
    if FORBIDDEN_CONTROL_RE.search(text):
        raise ClipError("clipboard payload contains forbidden control bytes (refused, never stripped)")
    if FORBIDDEN_FORMAT_RE.search(text):
        raise ClipError(
            "clipboard payload contains bidi control, zero-width, or Unicode tag characters (refused, never stripped)"
        )
    return text, len(data), sha256_hex(data)


def read_bounded_stdin(stream: Any, *, max_bytes: int = MAX_CLIP_BYTES) -> bytes:
    """Read raw bytes from binary stdin, stopping immediately once max_bytes + 1 is seen."""
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        chunk = stream.read(min(65536, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def clip_host_owner_id(host: str) -> str:
    return f"clip-host:{host}"


def default_private_key_path(host: str) -> Path:
    slug = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    return Path.home() / ".config" / "djbclark-ade" / "signing" / f"clip-{slug}.key"


def default_attempts_db() -> Path:
    env = os.environ.get("ADE_CLIP_ATTEMPTS_DB", "").strip()
    if env:
        return Path(env)
    return Path.home() / ".local" / "state" / "djbclark-ade" / "clip-recv" / "attempts.sqlite"


def _resolve_sender_signing_material(
    local_host: str,
    *,
    key_id_override: str | None = None,
    private_key_file: Path | None = None,
    private_key_env: str | None = None,
    static_keys_path: Path | None = None,
    now_sec: int,
) -> tuple[ade_sign.KeyRecord, str]:
    """Resolve static key registry entry bound to `clip-host:<local_host>` and matching private key PEM.

    Missing static key registry, missing host key entry, or missing default private key file
    raises NoRouteError (exit 3) so Linux `clip` degrades cleanly until keys are provisioned.
    """
    sp = static_keys_path or ade_sign.default_static_keys_path()
    if not sp.exists() and not sp.is_symlink():
        raise NoRouteError(f"signing key registry not provisioned ({sp.name})")
    try:
        static_map = ade_sign.load_static_registry(sp)
    except ade_sign.SignError as exc:
        raise ClipError(f"signing key registry invalid ({exc.failure_class}: {exc.message})") from exc

    want_owner = clip_host_owner_id(local_host)
    if key_id_override:
        rec = static_map.get(key_id_override)
        if rec is None:
            raise NoRouteError(f"signing key '{safe_log_token(key_id_override)}' not registered in static sign-keys.toml")
    else:
        candidates = [
            r
            for r in static_map.values()
            if r.owner_type == "agent"
            and r.provenance != "operator"
            and r.owner_id == want_owner
            and not r.revoked
            and ade_sign.parse_utc(r.expires) > now_sec
        ]
        if not candidates:
            raise NoRouteError(f"no active signing key registered for '{want_owner}'")
        if len(candidates) > 1:
            raise ClipError(f"multiple active signing keys for '{want_owner}'; pass --key-id or ADE_CLIP_KEY_ID")
        rec = candidates[0]

    if rec.revoked:
        raise NoRouteError(f"signing key '{safe_log_token(rec.key_id)}' is revoked")
    if ade_sign.parse_utc(rec.expires) <= now_sec:
        raise NoRouteError(f"signing key '{safe_log_token(rec.key_id)}' is expired")
    if rec.owner_type != "agent" or rec.provenance == "operator" or rec.owner_id != want_owner:
        raise ClipError(f"signing key '{safe_log_token(rec.key_id)}' is not bound to '{want_owner}'")

    if private_key_env:
        pem = os.environ.get(private_key_env, "").strip()
        if not pem:
            raise NoRouteError(f"signing private key env '{safe_log_token(private_key_env)}' is unset")
        return rec, pem

    key_path = private_key_file or default_private_key_path(local_host)
    if not key_path.exists() and not key_path.is_symlink():
        raise NoRouteError(f"per-host signing private key not provisioned ({key_path.name})")
    try:
        pem = ade_sign._load_private_key(private_key_file=key_path)
    except ade_sign.SignError as exc:
        raise ClipError(f"cannot load signing private key ({exc.failure_class}: {exc.message})") from exc
    return rec, pem


def sign_clip_envelope(
    *,
    key_rec: ade_sign.KeyRecord,
    private_key_pem: str,
    sender_role: str,
    sender_host: str,
    target_role: str,
    message_id: str,
    text: str,
    byte_len: int,
    digest_hex: str,
    issued_at_ms: int,
    ttl_ms: int,
) -> dict[str, Any]:
    """Create and locally verify a domain-separated `ADE-CLIP-V1\\x00` Ed25519 signed envelope."""
    payload = {
        "kind": CLIP_PAYLOAD_KIND,
        "text": text,
        "byte_len": byte_len,
        "sha256": digest_hex,
    }
    payload_hash = ade_sign.sha256_digest(ade_sign.canonicalize_jcs(payload))
    unsigned = {
        "type": ade_sign.CLIP_TYPE,
        "v": ade_sign.CONTRACT_VERSION,
        "alg": "ed25519",
        "key_id": key_rec.key_id,
        "sender_role": sender_role,
        "sender_host": sender_host,
        "target_role": target_role,
        "message_id": message_id,
        "issued_at_ms": issued_at_ms,
        "ttl_ms": ttl_ms,
        "payload_hash": payload_hash,
        "payload": payload,
    }
    try:
        req = ade_sign.canonicalize_jcs({"raw_object": ade_sign.canonicalize_jcs(unsigned)})
        res = ade_sign._run_node_core("sign", req, private_key_pem=private_key_pem)
        signed = res.get("signed")
        if not isinstance(signed, dict):
            raise ClipError("signing core returned invalid clip envelope")
        vreq = ade_sign.canonicalize_jcs({"raw_object": ade_sign.canonicalize_jcs(signed), "public_key": key_rec.public_key})
        vres = ade_sign._run_node_core("verify", vreq)
        if vres.get("verified") is not True:
            raise ClipError("private key does not match registered clip key_id")
    except ade_sign.SignError as exc:
        raise ClipError(f"clip signing failed ({exc.failure_class}: {exc.message})") from exc
    return signed


def resolve_sender_role(cfg: dict[str, Any], target_role: str, explicit_sender: str | None = None) -> str:
    """Resolve the local enrolled sender role ID (from --sender, local host-owned role, or `clip_<host>`)."""
    if explicit_sender is not None and explicit_sender.strip():
        sid = safe_token(explicit_sender.strip(), "sender")
        if sid == target_role:
            raise ClipError("sender role cannot equal target role")
        return sid

    local_host = cfg["identity"]["host"]
    conventional = "clip_" + re.sub(r"[^A-Za-z0-9_]", "_", local_host)
    roles = cfg.get("roles") or {}
    if conventional in roles and conventional != target_role:
        return conventional

    assignments = cfg.get("assignments") or {}
    matching = [
        sid
        for sid, meta in sorted(assignments.items())
        if isinstance(meta, dict)
        and meta.get("recipient_role") == target_role
        and SAFE_TOKEN_RE.fullmatch(sid)
        and sid != target_role
    ]
    if len(matching) == 1:
        return matching[0]
    if conventional != target_role:
        return conventional
    raise ClipError("cannot determine sender role; pass --sender or ADE_CLIP_SENDER")


def send_clipboard(
    raw: bytes,
    *,
    role_id: str = DEFAULT_ROLE,
    sender: str | None = None,
    key_id: str | None = None,
    private_key_file: Path | None = None,
    private_key_env: str | None = None,
    static_keys_path: Path | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    ttl_s: int = DEFAULT_TTL_S,
    max_bytes: int = MAX_CLIP_BYTES,
    sock_override: str | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Validate, Ed25519-sign (`ADE-CLIP-V1\\x00`), publish to `ADE_CLIP_V1` over coord.sock, and await ack."""
    role_id = safe_token(role_id, "role_id")
    max_bytes = _parse_pos_int(max_bytes, "max_bytes", minimum=1, maximum=MAX_CLIP_BYTES)
    timeout_s = _parse_finite_float(timeout_s, "timeout")
    poll_interval_s = _parse_finite_float(poll_interval_s, "poll_interval")
    ttl_s = _parse_pos_int(ttl_s, "ttl", minimum=1, maximum=MAX_TTL_S)

    text, byte_len, digest_hex = validate_input_bytes(raw, max_bytes=max_bytes)
    sha_prefix = digest_hex[:12]

    cfg = load_coord_config(include_registry=True)
    sock_path = resolve_coord_sock(cfg, sock_override=sock_override)
    generation = cfg["generation"]
    local_host = cfg["identity"]["host"]
    if not HOST_RE.fullmatch(local_host):
        raise ClipError("local coord identity host is invalid")

    sender_role = resolve_sender_role(cfg, role_id, explicit_sender=sender)

    ts_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    now_sec = ts_ms // 1000
    key_rec, priv_pem = _resolve_sender_signing_material(
        local_host,
        key_id_override=key_id,
        private_key_file=private_key_file,
        private_key_env=private_key_env,
        static_keys_path=static_keys_path,
        now_sec=now_sec,
    )

    role_snap = socket_rpc(sock_path, "role get", {"role_id": role_id}, generation=generation)
    if not isinstance(role_snap, dict) or not isinstance(role_snap.get("record"), dict):
        raise NoRouteError(f"Mac role '{role_id}' absent")
    role_state = role_snap["record"].get("state")
    if role_state != "active":
        raise NoRouteError(f"Mac role '{role_id}' not active ({safe_log_token(role_state)})")

    msg_id = f"clip-{uuid.uuid4().hex}"
    # Pre-flight check that ADE_CLIP_V1 is provisioned and supported BEFORE publishing.
    try:
        socket_rpc(sock_path, "clip status", {"role_id": role_id, "message_id": msg_id}, generation=generation)
    except CoordIpcError as exc:
        if exc.code == "INVALID":
            raise NoRouteError("CoordDaemon lacks ADE_CLIP_V1 clip commands; upgrade ade-coord runtime") from exc
        raise

    signed = sign_clip_envelope(
        key_rec=key_rec,
        private_key_pem=priv_pem,
        sender_role=sender_role,
        sender_host=local_host,
        target_role=role_id,
        message_id=msg_id,
        text=text,
        byte_len=byte_len,
        digest_hex=digest_hex,
        issued_at_ms=ts_ms,
        ttl_ms=ttl_s * 1000,
    )
    # Check UTF-8 serialized size with ensure_ascii=False so non-ASCII UTF-8 gets the full 256 KiB cap.
    encoded_env = json.dumps(signed, allow_nan=False, ensure_ascii=False).encode("utf-8")
    if len(encoded_env) > MAX_ENVELOPE_BYTES:
        raise ClipError(f"serialized clipboard envelope exceeds {MAX_ENVELOPE_BYTES} byte limit")

    socket_rpc(
        sock_path,
        "clip publish",
        {"role_id": role_id, "message_id": msg_id, "envelope": signed},
        generation=generation,
    )

    deadline = time.monotonic() + timeout_s
    while True:
        ack = socket_rpc(sock_path, "clip status", {"role_id": role_id, "message_id": msg_id}, generation=generation)
        if isinstance(ack, dict) and isinstance(ack.get("record"), dict):
            rec = ack["record"]
            disposition = rec.get("disposition")
            applied = rec.get("applied") is True
            if applied and disposition in ("processed", "applied_verify_warned"):
                return {
                    "ok": True,
                    "status": "delivered",
                    "disposition": disposition,
                    "role_id": role_id,
                    "sender": sender_role,
                    "key_id": key_rec.key_id,
                    "message_id": msg_id,
                    "bytes": byte_len,
                    "sha256_prefix": sha_prefix,
                    "ack_seq": ack.get("seq"),
                }
            raise ClipError(
                f"receiver did not apply clipboard message (disposition={safe_log_token(disposition)}, "
                f"msg={msg_id}, bytes={byte_len}, sha256={sha_prefix})"
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ClipError(
                f"timed out after {timeout_s:g}s waiting for '{role_id}' ack "
                f"(msg={msg_id}, bytes={byte_len}, sha256={sha_prefix})"
            )
        time.sleep(min(poll_interval_s, remaining))


class AttemptStore:
    """Host-local 0600 WAL SQLite store guaranteeing each clip message_id is applied at most once, ever."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        try:
            real_db = ade_sign._prepare_sqlite_file(self.db_path, failure_class="replay")
        except ade_sign.SignError as exc:
            raise ClipTransportError(f"attempt store unavailable ({exc.message})") from exc
        try:
            conn = sqlite3.connect(str(real_db), timeout=5.0, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS clip_attempts (
                    role_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    disposition TEXT NOT NULL,
                    applied INTEGER NOT NULL,
                    acked INTEGER NOT NULL DEFAULT 0,
                    recorded_at INTEGER NOT NULL,
                    PRIMARY KEY (role_id, message_id)
                )
                """
            )
            ade_sign._harden_sqlite_sidecars(real_db, failure_class="replay")
            return conn
        except (OSError, sqlite3.Error, ade_sign.SignError) as exc:
            raise ClipTransportError("attempt store initialization failed") from exc

    def get(self, role_id: str, message_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT disposition, applied, acked, recorded_at FROM clip_attempts WHERE role_id = ? AND message_id = ?",
                (role_id, message_id),
            ).fetchone()
            if row is None:
                return None
            return {
                "disposition": str(row[0]),
                "applied": bool(row[1]),
                "acked": bool(row[2]),
                "recorded_at": int(row[3]),
            }
        except sqlite3.Error as exc:
            raise ClipTransportError("attempt lookup failed") from exc
        finally:
            conn.close()

    def begin_attempt(self, role_id: str, message_id: str, now_sec: int) -> bool:
        """Atomically record message_id as attempted BEFORE running clip. Returns False if already attempted."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT 1 FROM clip_attempts WHERE role_id = ? AND message_id = ?",
                (role_id, message_id),
            ).fetchone()
            if existing is not None:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                "INSERT INTO clip_attempts (role_id, message_id, disposition, applied, acked, recorded_at) VALUES (?, ?, 'failed', 0, 0, ?)",
                (role_id, message_id, int(now_sec)),
            )
            conn.execute(
                "DELETE FROM clip_attempts WHERE recorded_at < ?",
                (int(now_sec) - ATTEMPTS_RETENTION_SEC,),
            )
            conn.execute("COMMIT")
            return True
        except sqlite3.IntegrityError:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            return False
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise ClipTransportError("attempt persist failed") from exc
        finally:
            conn.close()

    def record_outcome(self, role_id: str, message_id: str, disposition: str, applied: bool, now_sec: int) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE clip_attempts SET disposition = ?, applied = ?, recorded_at = ? WHERE role_id = ? AND message_id = ?",
                (disposition, 1 if applied else 0, int(now_sec), role_id, message_id),
            )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise ClipTransportError("attempt outcome update failed") from exc
        finally:
            conn.close()

    def mark_acked(self, role_id: str, message_id: str) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE clip_attempts SET acked = 1 WHERE role_id = ? AND message_id = ?",
                (role_id, message_id),
            )
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise ClipTransportError("attempt ack update failed") from exc
        finally:
            conn.close()


def verify_signed_clip_envelope(
    envelope: Any,
    *,
    expected_role: str,
    expected_message_id: str,
    max_bytes: int = MAX_CLIP_BYTES,
    static_keys_path: Path | None = None,
    replay_store: ade_sign.ReplayStore,
    now_ms: int | None = None,
) -> tuple[str, str, str, ade_sign.KeyRecord, bytes, str, int]:
    """Cryptographically verify a signed `ade-clip` envelope (fail closed; no payload returned on failure).

    Returns (message_id, sender_role, sender_host, key_rec, raw_utf8_bytes, sha256_hex, exp_unix).
    Raises ClipValidationError on permanent verification/policy failures and ClipTransportError on
    transient local replay-store unavailability.
    """
    if not isinstance(envelope, dict):
        raise ClipValidationError("malformed_envelope")
    if set(envelope.keys()) != CLIP_ENVELOPE_KEYS:
        raise ClipValidationError("envelope_schema_mismatch")
    if envelope.get("type") != ade_sign.CLIP_TYPE or type(envelope.get("v")) is not int or envelope.get("v") != ade_sign.CONTRACT_VERSION:
        raise ClipValidationError("unsupported_version")
    if envelope.get("alg") != "ed25519":
        raise ClipValidationError("unsupported_alg")
    if envelope.get("target_role") != expected_role:
        raise ClipValidationError("target_role_mismatch")
    msg_id = safe_token(envelope.get("message_id"), "message_id")
    if msg_id != expected_message_id:
        raise ClipValidationError("message_id_mismatch")
    sender_role = safe_token(envelope.get("sender_role"), "sender_role")
    if sender_role == expected_role:
        raise ClipValidationError("self_targeted_sender")
    sender_host = envelope.get("sender_host")
    if not isinstance(sender_host, str) or not HOST_RE.fullmatch(sender_host):
        raise ClipValidationError("invalid_sender_host")
    key_id = envelope.get("key_id")
    if not isinstance(key_id, str) or not ade_sign.KEY_ID_RE.fullmatch(key_id):
        raise ClipValidationError("invalid_key_id")
    sig = envelope.get("sig")
    if not isinstance(sig, str) or not ade_sign.SIG_B64_RE.fullmatch(sig):
        raise ClipValidationError("invalid_signature_format")

    issued_at_ms = envelope.get("issued_at_ms")
    ttl_ms = envelope.get("ttl_ms")
    if type(issued_at_ms) is not int or type(ttl_ms) is not int:
        raise ClipValidationError("invalid_timestamps")
    if ttl_ms < 1_000 or ttl_ms > MAX_TTL_S * 1000:
        raise ClipValidationError("ttl_out_of_range")

    ts_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    now_sec = ts_ms // 1000
    if issued_at_ms > ts_ms + MAX_FUTURE_SKEW_MS:
        raise ClipValidationError("future_skew")
    if ts_ms > issued_at_ms + ttl_ms:
        raise ClipValidationError("expired")

    payload = envelope.get("payload")
    if not isinstance(payload, dict) or set(payload.keys()) != CLIP_PAYLOAD_KEYS:
        raise ClipValidationError("payload_schema_mismatch")
    if payload.get("kind") != CLIP_PAYLOAD_KIND:
        raise ClipValidationError("unsupported_payload_kind")
    text = payload.get("text")
    if not isinstance(text, str):
        raise ClipValidationError("payload_text_not_string")
    if "\x00" in text:
        raise ClipValidationError("payload_contains_nul")
    if FORBIDDEN_CONTROL_RE.search(text):
        raise ClipValidationError("control_bytes")
    if FORBIDDEN_FORMAT_RE.search(text):
        raise ClipValidationError(FORMAT_CHARS_REASON)
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ClipValidationError("payload_invalid_utf8") from exc
    if len(raw) > max_bytes:
        raise ClipValidationError("payload_exceeds_cap")
    claimed_len = payload.get("byte_len")
    if type(claimed_len) is not int or claimed_len != len(raw):
        raise ClipValidationError("payload_byte_len_mismatch")
    claimed_sha = payload.get("sha256")
    if not isinstance(claimed_sha, str) or not SHA256_RE.fullmatch(claimed_sha):
        raise ClipValidationError("payload_sha256_malformed")
    actual_sha = sha256_hex(raw)
    if not hmac.compare_digest(actual_sha, claimed_sha):
        raise ClipValidationError("payload_sha256_mismatch")

    claimed_phash = envelope.get("payload_hash")
    try:
        computed_phash = ade_sign.sha256_digest(ade_sign.canonicalize_jcs(payload))
    except ade_sign.SignError as exc:
        raise ClipValidationError(f"canonicalize_failed:{exc.failure_class}") from exc
    if not isinstance(claimed_phash, str) or not hmac.compare_digest(computed_phash, claimed_phash):
        raise ClipValidationError("payload_hash_mismatch")

    # Step 3b: resolve key strictly from static sign-keys.toml and bind key_id to sender_host.
    try:
        key_rec = ade_sign.lookup_key(key_id, static_path=static_keys_path, static_only=True)
    except ade_sign.SignError as exc:
        raise ClipValidationError(f"key_rejected:{exc.failure_class}") from exc
    if key_rec.revoked:
        raise ClipValidationError("key_revoked")
    if ade_sign.parse_utc(key_rec.expires) <= now_sec:
        raise ClipValidationError("key_expired")
    if key_rec.owner_type != "agent" or key_rec.provenance == "operator":
        raise ClipValidationError("key_provenance_rejected")
    if key_rec.owner_id != clip_host_owner_id(sender_host):
        raise ClipValidationError("key_host_mismatch")

    # Replay pre-check before cryptographic verification.
    replay_scope = f"clip:{expected_role}"
    try:
        if replay_store.has_nonce(replay_scope, key_rec.key_id, msg_id):
            raise ClipValidationError("replay_detected")
    except ade_sign.SignError as exc:
        raise ClipTransportError(f"replay_store_error:{exc.message}") from exc

    # Domain-separated Ed25519 signature verification (`ADE-CLIP-V1\x00`).
    try:
        vreq = ade_sign.canonicalize_jcs({"raw_object": ade_sign.canonicalize_jcs(envelope), "public_key": key_rec.public_key})
        vres = ade_sign._run_node_core("verify", vreq)
    except ade_sign.SignError as exc:
        raise ClipValidationError(f"signature_error:{exc.failure_class}") from exc
    if vres.get("verified") is not True:
        raise ClipValidationError("bad_signature")

    exp_unix = (issued_at_ms + ttl_ms + 999) // 1000
    return msg_id, sender_role, sender_host, key_rec, raw, actual_sha, exp_unix


def resolve_clip_binary(clip_bin_override: str | None = None) -> Path:
    """Locate the local macOS `clip` executable."""
    raw = clip_bin_override if clip_bin_override is not None else os.environ.get("ADE_CLIP_BIN", "").strip()
    if raw:
        p = Path(raw).expanduser()
        if not p.is_file() or not os.access(p, os.X_OK):
            raise ClipError(f"configured clip binary is not executable: {p}")
        return p
    candidates = [
        Path.home() / "ops" / "site-private-djbclark" / "bin" / "clip",
        Path.home() / "ops" / "site-public-djbclark" / "tools" / "book-to-kb" / "bin" / "clip",
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("clip")
    if found:
        return Path(found)
    raise ClipError("clip executable not found")


def _safe_clip_env() -> dict[str, str]:
    keep = ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["LC_CTYPE"] = "UTF-8"
    return env


def _classify_clip_result(returncode: int, stderr_bytes: bytes) -> tuple[str, bool]:
    """Distinguish clean success, mojibake verify warning (pbcopy succeeded), and hard pbcopy/exec failure."""
    if returncode == 0:
        return "processed", True
    if (
        returncode == 1
        and b"clip: WARNING mojibake on the pasteboard:" in stderr_bytes
        and b"clip: pbcopy failed" not in stderr_bytes
    ):
        return "applied_verify_warned", True
    return "failed", False


def _notify_field(value: Any) -> str:
    """Printable-ASCII-only, length-capped notification field (validated token/host values only)."""
    text = value if isinstance(value, str) else ""
    text = "".join(ch for ch in text if 0x20 < ord(ch) < 0x7F)
    return text[:NOTIFY_FIELD_MAX] or "unknown"


def post_clip_notification(
    sender_host: str,
    sender_role: str,
    char_count: int,
    *,
    notify_bin_override: str | None = None,
    allow_non_darwin: bool = False,
) -> bool:
    """Post a local macOS notification after a delivery (operator ruling 2026-12-18, #1573 Part 2).

    The text comes only from the already-validated sender host and role plus the character count; clipboard
    content is never part of it. Values go to `osascript` as argv items read by `on run argv`, never through a shell
    or an AppleScript string.

    Notifier override policy (#1603): ambient `ADE_CLIP_NOTIFY_BIN` is ignored on production macOS
    (`sys.platform == "darwin"` with `allow_non_darwin=False`) so deliveries always invoke `/usr/bin/osascript`;
    `ADE_CLIP_NOTIFY_BIN` is honored only off macOS or when `allow_non_darwin=True`, while explicit
    `notify_bin_override` remains available for unit tests. Returns False on subprocess, OS, timeout, or path
    value errors so a notification failure never undoes or blocks the delivery.
    """
    env_notify_bin = (
        os.environ.get("ADE_CLIP_NOTIFY_BIN", "").strip()
        if (sys.platform != "darwin" or allow_non_darwin)
        else ""
    )
    raw = notify_bin_override.strip() if notify_bin_override is not None else env_notify_bin
    if raw:
        notify_bin = str(Path(raw).expanduser())
    elif sys.platform == "darwin" and not allow_non_darwin:
        notify_bin = NOTIFY_OSASCRIPT
    else:
        return False
    host = _notify_field(sender_host)
    role = _notify_field(sender_role)
    count = char_count if isinstance(char_count, int) and char_count >= 0 else 0
    message = f"Clipboard from {host} ({role}) — {count} chars"
    argv = [
        notify_bin,
        "-e", "on run argv",
        "-e", "display notification (item 1 of argv) with title (item 2 of argv)",
        "-e", "end run",
        message,
        NOTIFY_TITLE,
    ]
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            timeout=NOTIFY_TIMEOUT_S,
            env=_safe_clip_env(),
            check=False,
        )
    except (subprocess.SubprocessError, OSError, ValueError):
        return False
    return proc.returncode == 0


def _acquire_recv_lock(replay_db: Path, role_id: str) -> int | None:
    """Acquire a non-blocking per-role flock derived from replay_db (independent of --attempts-db)."""
    parent = replay_db.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    uid = os.geteuid()
    pst = os.lstat(parent)
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or (pst.st_mode & 0o022) or pst.st_uid != uid:
        raise ClipError("untrusted clip-recv lock directory")
    lock_path = parent / f"clip-recv-{role_id}.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise ClipError("cannot open clip-recv lock file") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_uid != uid:
            raise ClipError("untrusted clip-recv lock file")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
            return None
        raise ClipTransportError("clip-recv lock failed") from exc
    except BaseException:
        os.close(fd)
        raise


class _SocketClipClient:
    """Direct coord.sock transport for ade-clip-recv using ADE_CLIP_V1 (zero subprocesses, zero sudo-secretspec).

    Role ownership for `clip pull` and `clip ack` is enforced daemon-side in `CoordDaemon`.
    """

    def __init__(self, *, sock_override: str | None = None):
        self.cfg = load_coord_config(include_registry=True)
        self.sock_path = resolve_coord_sock(self.cfg, sock_override=sock_override)
        self.generation: str = self.cfg["generation"]

    def pull(self, role_id: str, limit: int) -> dict[str, Any]:
        res = socket_rpc(self.sock_path, "clip pull", {"role_id": role_id, "limit": limit}, generation=self.generation)
        if not isinstance(res, dict):
            raise ClipTransportError("malformed clip pull response")
        return res

    def get_role(self, role_id: str) -> dict[str, Any] | None:
        res = socket_rpc(self.sock_path, "role get", {"role_id": role_id}, generation=self.generation)
        return res if isinstance(res, dict) else None

    def ack(self, role_id: str, message_id: str, disposition: str, *, applied: bool) -> dict[str, Any]:
        body: dict[str, Any] = {
            "role_id": role_id,
            "message_id": message_id,
            "disposition": disposition,
            "applied": bool(applied),
        }
        res = socket_rpc(self.sock_path, "clip ack", body, generation=self.generation)
        return res if isinstance(res, dict) else {}


class _SubprocessClipClient:
    """Explicit `ade-coord` CLI backend (argv list + JSON stdin, used when --coord-bin is specified)."""

    def __init__(self, coord_bin: Path):
        self.coord_bin = coord_bin
        self.generation: str | None = None

    def _run(self, group: str, cmd: str, req: dict[str, Any]) -> Any:
        payload = json.dumps(req, allow_nan=False, ensure_ascii=False)
        try:
            proc = subprocess.run(
                [str(self.coord_bin), group, cmd],
                input=payload,
                capture_output=True,
                text=True,
                timeout=COORD_SUBPROCESS_TIMEOUT_S,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ClipTransportError(f"ade-coord {group} {cmd} timed out") from exc
        except OSError as exc:
            raise ClipTransportError(f"cannot execute ade-coord: {exc}") from exc
        try:
            data = json.loads(proc.stdout)
        except Exception as exc:
            raise ClipTransportError(f"malformed JSON from ade-coord {group} {cmd} (rc={proc.returncode})") from exc
        if not isinstance(data, dict) or not data.get("ok"):
            err = data.get("error") if isinstance(data, dict) and isinstance(data.get("error"), dict) else {}
            code = str(err.get("code") or "UNKNOWN")
            if code in _NO_ROUTE_COORD_CODES or code in {"ROLE_NOT_ENROLLED", "GENERATION_OR_ROLE_MISSING", "ROLE_NOT_ACTIVE"}:
                raise NoRouteError(f"coord unavailable ({code})")
            raise CoordIpcError(code, f"ade-coord error ({code})")
        return data.get("result")

    def pull(self, role_id: str, limit: int) -> dict[str, Any]:
        snap = self._run("role", "get", {"role_id": role_id})
        if isinstance(snap, dict) and isinstance(snap.get("record"), dict):
            gen = snap["record"].get("generation")
            if isinstance(gen, str) and gen:
                self.generation = gen
        res = self._run("clip", "pull", {"role_id": role_id, "limit": limit})
        if not isinstance(res, dict):
            raise ClipTransportError("malformed clip pull response")
        return res

    def get_role(self, role_id: str) -> dict[str, Any] | None:
        res = self._run("role", "get", {"role_id": role_id})
        return res if isinstance(res, dict) else None

    def ack(self, role_id: str, message_id: str, disposition: str, *, applied: bool) -> dict[str, Any]:
        req: dict[str, Any] = {
            "role_id": role_id,
            "message_id": message_id,
            "disposition": disposition,
            "applied": bool(applied),
        }
        res = self._run("clip", "ack", req)
        return res if isinstance(res, dict) else {}


def _verify_enrolled_sender_role(client: Any, sender_role: str, sender_host: str) -> None:
    """Confirm sender_role is an active enrolled role on this fleet whose owner host matches sender_host.

    Transport errors propagate as ClipTransportError (retryable, never acked `rejected`).
    """
    snap = client.get_role(sender_role)
    if not isinstance(snap, dict) or not isinstance(snap.get("record"), dict):
        raise ClipValidationError("sender_role_not_enrolled")
    rec = snap["record"]
    if rec.get("role_id") != sender_role:
        raise ClipValidationError("sender_role_mismatch")
    if rec.get("state") != "active":
        raise ClipValidationError(f"sender_role_inactive:{safe_log_token(rec.get('state'))}")
    if client.generation is not None and rec.get("generation") != client.generation:
        raise ClipValidationError("sender_role_generation_mismatch")
    owner = rec.get("owner")
    if not isinstance(owner, dict) or owner.get("host") != sender_host:
        raise ClipValidationError("sender_role_host_mismatch")


def _try_ack(
    client: Any,
    role_id: str,
    message_id: str,
    disposition: str,
    *,
    applied: bool,
    errors: list[dict[str, Any]],
    log_stream: Any,
) -> bool:
    try:
        client.ack(role_id, message_id, disposition, applied=applied)
        return True
    except ClipError as exc:
        err_msg = safe_log_token(str(exc), max_len=96)
        errors.append({"message_id": safe_log_token(message_id), "reason": f"ack_failed:{err_msg}"})
        if log_stream is not None:
            print(
                f"ade-clip-recv: ack failed msg={safe_log_token(message_id)} disposition={disposition} reason={err_msg}",
                file=log_stream,
            )
        return False


def recv_once(
    *,
    role_id: str = DEFAULT_ROLE,
    limit: int = DEFAULT_RECV_LIMIT,
    max_bytes: int = MAX_CLIP_BYTES,
    max_per_tick: int = DEFAULT_MAX_PER_TICK,
    max_per_minute: int = DEFAULT_MAX_PER_MINUTE,
    minute_window: deque[float] | None = None,
    clip_bin_override: str | None = None,
    coord_bin_override: str | None = None,
    notify_bin_override: str | None = None,
    sock_override: str | None = None,
    static_keys_path: Path | None = None,
    replay_db_path: Path | None = None,
    attempts_db_path: Path | None = None,
    allow_non_darwin: bool = False,
    now_ms: int | None = None,
    log_stream: Any = None,
) -> dict[str, Any]:
    """Pull ADE_CLIP_V1 messages, verify Ed25519 signature + host binding + text policy + replay, apply at most once (paste is consent, no per-delivery approval), ack, and post a best-effort local macOS notice on success."""
    if not allow_non_darwin and sys.platform != "darwin":
        raise NoRouteError("ade-clip-recv runs on macOS only")
    role_id = safe_token(role_id, "role_id")
    limit = _parse_pos_int(limit, "limit", minimum=1, maximum=100)
    max_bytes = _parse_pos_int(max_bytes, "max_bytes", minimum=1, maximum=MAX_CLIP_BYTES)
    max_per_tick = _parse_pos_int(max_per_tick, "max_per_tick", minimum=1, maximum=100)
    max_per_minute = _parse_pos_int(max_per_minute, "max_per_minute", minimum=1, maximum=1000)

    clip_bin = resolve_clip_binary(clip_bin_override)

    replay_path = replay_db_path or ade_sign.default_replay_db()
    attempts_path = attempts_db_path or default_attempts_db()
    lock_fd = _acquire_recv_lock(replay_path, role_id)
    if lock_fd is None:
        return {
            "ok": True,
            "role_id": role_id,
            "busy": True,
            "applied": [],
            "rejected": [],
            "failed": [],
            "deferred_count": 0,
            "errors": [],
        }

    try:
        coord_bin_raw = coord_bin_override if coord_bin_override is not None else os.environ.get("ADE_CLIP_COORD_BIN", "").strip()
        if coord_bin_raw:
            coord_path = Path(coord_bin_raw).expanduser()
            if not coord_path.is_file() or not os.access(coord_path, os.X_OK):
                raise ClipError(f"configured coord binary is not executable: {coord_path}")
            client: Any = _SubprocessClipClient(coord_path)
        else:
            client = _SocketClipClient(sock_override=sock_override)

        replay_store = ade_sign.ReplayStore(replay_path)
        attempt_store = AttemptStore(attempts_path)

        pulled = client.pull(role_id, limit)
        messages = pulled.get("messages") if isinstance(pulled.get("messages"), list) else []

        applied_list: list[dict[str, Any]] = []
        rejected_list: list[dict[str, Any]] = []
        failed_list: list[dict[str, Any]] = []
        deferred_count = 0
        errors: list[dict[str, Any]] = []

        window = minute_window if minute_window is not None else deque()
        applies_this_tick = 0

        for item in messages:
            if not isinstance(item, dict):
                errors.append({"message_id": None, "reason": "malformed_item"})
                continue
            raw_msg_id = item.get("message_id")
            envelope = item.get("envelope")
            raw_sender = envelope.get("sender_role") if isinstance(envelope, dict) else None
            raw_key_id = envelope.get("key_id") if isinstance(envelope, dict) else None

            if not isinstance(raw_msg_id, str) or not SAFE_TOKEN_RE.fullmatch(raw_msg_id):
                errors.append({"message_id": safe_log_token(raw_msg_id), "reason": "invalid_message_id"})
                continue

            # At-most-once guard: if already attempted locally (e.g. earlier ack failed), NEVER re-run clip.
            try:
                prior = attempt_store.get(role_id, raw_msg_id)
            except ClipTransportError as exc:
                errors.append({"message_id": raw_msg_id, "reason": safe_log_token(str(exc), max_len=96)})
                continue
            if prior is not None:
                if prior["acked"]:
                    # Already applied and acked previously; seeing it again in ADE_CLIP_V1 is a replay.
                    safe_sender = safe_log_token(raw_sender) if raw_sender is not None else "unknown"
                    safe_key = safe_log_token(raw_key_id) if raw_key_id is not None else "none"
                    _try_ack(client, role_id, raw_msg_id, "rejected", applied=False, errors=errors, log_stream=log_stream)
                    rejected_list.append({"message_id": raw_msg_id, "sender": safe_sender, "key_id": safe_key, "reason": "replay_detected"})
                    if log_stream is not None:
                        print(
                            f"ade-clip-recv: rejected msg={raw_msg_id} sender={safe_sender} key={safe_key} reason=replay_detected",
                            file=log_stream,
                        )
                else:
                    # Earlier ack failed transiently after clip already ran: retry ack only, never re-apply.
                    if _try_ack(
                        client,
                        role_id,
                        raw_msg_id,
                        prior["disposition"],
                        applied=prior["applied"],
                        errors=errors,
                        log_stream=log_stream,
                    ):
                        try:
                            attempt_store.mark_acked(role_id, raw_msg_id)
                        except ClipTransportError as exc:
                            errors.append({"message_id": raw_msg_id, "reason": safe_log_token(str(exc), max_len=96)})
                continue

            # Enforce per-tick and per-minute apply caps BEFORE consuming replay nonce or invoking clip.
            mono_now = time.monotonic()
            while window and (mono_now - window[0]) >= 60.0:
                window.popleft()
            if applies_this_tick >= max_per_tick or len(window) >= max_per_minute:
                deferred_count += 1
                continue

            ts_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
            now_sec = ts_ms // 1000

            try:
                if item.get("parse_error"):
                    raise ClipValidationError(f"parse_error:{safe_log_token(item['parse_error'])}")
                msg_id, sender_role, sender_host, key_rec, raw_bytes, digest_hex, exp_unix = verify_signed_clip_envelope(
                    envelope,
                    expected_role=role_id,
                    expected_message_id=raw_msg_id,
                    max_bytes=max_bytes,
                    static_keys_path=static_keys_path,
                    replay_store=replay_store,
                    now_ms=ts_ms,
                )
                _verify_enrolled_sender_role(client, sender_role, sender_host)
            except ClipValidationError as exc:
                reason = safe_log_token(str(exc), max_len=96)
                safe_sender = safe_log_token(raw_sender) if raw_sender is not None else "unknown"
                safe_key = safe_log_token(raw_key_id) if raw_key_id is not None else "none"
                _try_ack(client, role_id, raw_msg_id, "rejected", applied=False, errors=errors, log_stream=log_stream)
                entry = {"message_id": raw_msg_id, "sender": safe_sender, "key_id": safe_key, "reason": reason}
                rejected_list.append(entry)
                if log_stream is not None:
                    print(
                        f"ade-clip-recv: rejected msg={raw_msg_id} sender={safe_sender} key={safe_key} reason={reason}",
                        file=log_stream,
                    )
                continue
            except (ClipTransportError, NoRouteError) as exc:
                # Never permanently reject on transient transport/storage/broker hiccups; retry next tick.
                reason = safe_log_token(str(exc), max_len=96)
                errors.append({"message_id": raw_msg_id, "reason": f"transient:{reason}"})
                if log_stream is not None:
                    print(f"ade-clip-recv: transient error msg={raw_msg_id} reason={reason} (will retry)", file=log_stream)
                continue

            # Atomically commit cryptographic replay nonce and local attempted record BEFORE invoking clip.
            replay_scope = f"clip:{role_id}"
            try:
                replay_store.record_nonce_and_audit(
                    replay_scope,
                    key_rec.key_id,
                    key_rec.provenance,
                    msg_id,
                    exp_unix,
                    now_sec,
                )
            except ade_sign.SignError as exc:
                if exc.failure_class == "replay" and "duplicate" in exc.message:
                    _try_ack(client, role_id, msg_id, "rejected", applied=False, errors=errors, log_stream=log_stream)
                    rejected_list.append({"message_id": msg_id, "sender": sender_role, "key_id": key_rec.key_id, "reason": "replay_detected"})
                    continue
                reason = safe_log_token(exc.message, max_len=96)
                errors.append({"message_id": msg_id, "reason": f"replay_commit_error:{reason}"})
                continue

            try:
                fresh = attempt_store.begin_attempt(role_id, msg_id, now_sec)
            except ClipTransportError as exc:
                errors.append({"message_id": msg_id, "reason": safe_log_token(str(exc), max_len=96)})
                continue
            if not fresh:
                continue

            sha_prefix = digest_hex[:12]
            applies_this_tick += 1
            window.append(time.monotonic())

            # Invoke `clip` WITHOUT --quiet to keep its UTF-8 locale fix and AppKit verification.
            # Capture stderr to distinguish pbcopy failure from mojibake verify warning; never log clipboard text.
            try:
                proc = subprocess.run(
                    [str(clip_bin)],
                    input=raw_bytes,
                    capture_output=True,
                    timeout=CLIP_SUBPROCESS_TIMEOUT_S,
                    env=_safe_clip_env(),
                    check=False,
                )
                disposition, did_apply = _classify_clip_result(proc.returncode, proc.stderr or b"")
                clip_rc: int | str = proc.returncode
            except subprocess.TimeoutExpired:
                disposition, did_apply, clip_rc = "failed", False, "timeout"
            except OSError:
                disposition, did_apply, clip_rc = "failed", False, "exec_error"

            try:
                attempt_store.record_outcome(role_id, msg_id, disposition, did_apply, int(time.time()))
            except ClipTransportError as exc:
                errors.append({"message_id": msg_id, "reason": safe_log_token(str(exc), max_len=96)})

            if _try_ack(client, role_id, msg_id, disposition, applied=did_apply, errors=errors, log_stream=log_stream):
                try:
                    attempt_store.mark_acked(role_id, msg_id)
                except ClipTransportError as exc:
                    errors.append({"message_id": msg_id, "reason": safe_log_token(str(exc), max_len=96)})

            entry = {
                "message_id": msg_id,
                "sender": sender_role,
                "key_id": key_rec.key_id,
                "disposition": disposition,
                "applied": did_apply,
                "bytes": len(raw_bytes),
                "sha256_prefix": sha_prefix,
            }
            if did_apply:
                # Consent-by-paste plus notice (operator ruling 2026-12-18): no approval step; tell the operator after.
                notified = post_clip_notification(
                    sender_host,
                    sender_role,
                    len(raw_bytes.decode("utf-8")),
                    notify_bin_override=notify_bin_override,
                    allow_non_darwin=allow_non_darwin,
                )
                entry["notified"] = notified
                applied_list.append(entry)
                if log_stream is not None:
                    print(
                        f"ade-clip-recv: {disposition} msg={msg_id} sender={sender_role} key={key_rec.key_id} "
                        f"bytes={len(raw_bytes)} sha256={sha_prefix}",
                        file=log_stream,
                    )
                    if not notified:
                        print(f"ade-clip-recv: notify_failed msg={msg_id} (delivery stands)", file=log_stream)
            else:
                failed_list.append({**entry, "clip_rc": clip_rc})
                if log_stream is not None:
                    print(
                        f"ade-clip-recv: failed rc={clip_rc} msg={msg_id} sender={sender_role} key={key_rec.key_id} "
                        f"bytes={len(raw_bytes)} sha256={sha_prefix}",
                        file=log_stream,
                    )

        return {
            "ok": len(errors) == 0 and len(failed_list) == 0,
            "role_id": role_id,
            "applied": applied_list,
            "rejected": rejected_list,
            "failed": failed_list,
            "deferred_count": deferred_count,
            "errors": errors,
        }
    finally:
        os.close(lock_fd)


def recv_watch(
    *,
    role_id: str = DEFAULT_ROLE,
    limit: int = DEFAULT_RECV_LIMIT,
    max_bytes: int = MAX_CLIP_BYTES,
    max_per_tick: int = DEFAULT_MAX_PER_TICK,
    max_per_minute: int = DEFAULT_MAX_PER_MINUTE,
    interval_s: float = DEFAULT_RECV_INTERVAL_S,
    duration_s: float = DEFAULT_RECV_DURATION_S,
    clip_bin_override: str | None = None,
    coord_bin_override: str | None = None,
    notify_bin_override: str | None = None,
    sock_override: str | None = None,
    static_keys_path: Path | None = None,
    replay_db_path: Path | None = None,
    attempts_db_path: Path | None = None,
    allow_non_darwin: bool = False,
    log_stream: Any = None,
) -> dict[str, Any]:
    """Poll ADE_CLIP_V1 for `duration_s` seconds (0 = until SIGTERM/SIGINT)."""
    if not allow_non_darwin and sys.platform != "darwin":
        raise NoRouteError("ade-clip-recv runs on macOS only")
    interval_s = _parse_finite_float(interval_s, "interval")
    duration_s = _parse_finite_float(duration_s, "duration", allow_zero=True)

    stop = False

    def _handle_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    old_term = signal.signal(signal.SIGTERM, _handle_signal)
    old_int = signal.signal(signal.SIGINT, _handle_signal)
    deadline = (time.monotonic() + duration_s) if duration_s > 0 else None
    minute_window: deque[float] = deque()
    total_applied = 0
    total_rejected = 0
    total_failed = 0
    total_errors = 0
    ticks = 0
    last_no_route: str | None = None
    try:
        while not stop:
            ticks += 1
            try:
                res = recv_once(
                    role_id=role_id,
                    limit=limit,
                    max_bytes=max_bytes,
                    max_per_tick=max_per_tick,
                    max_per_minute=max_per_minute,
                    minute_window=minute_window,
                    clip_bin_override=clip_bin_override,
                    coord_bin_override=coord_bin_override,
                    notify_bin_override=notify_bin_override,
                    sock_override=sock_override,
                    static_keys_path=static_keys_path,
                    replay_db_path=replay_db_path,
                    attempts_db_path=attempts_db_path,
                    allow_non_darwin=allow_non_darwin,
                    log_stream=log_stream,
                )
                last_no_route = None
                total_applied += len(res["applied"])
                total_rejected += len(res["rejected"])
                total_failed += len(res["failed"])
                total_errors += len(res["errors"])
            except NoRouteError as exc:
                reason = safe_log_token(str(exc), max_len=96)
                if reason != last_no_route and log_stream is not None:
                    print(f"ade-clip-recv: waiting ({reason})", file=log_stream)
                last_no_route = reason
            except ClipError as exc:
                total_errors += 1
                if log_stream is not None:
                    print(f"ade-clip-recv: poll error ({safe_log_token(str(exc), max_len=96)})", file=log_stream)

            if stop:
                break
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(interval_s, remaining))
            else:
                time.sleep(interval_s)
    finally:
        signal.signal(signal.SIGTERM, old_term)
        signal.signal(signal.SIGINT, old_int)

    return {
        "ok": total_errors == 0 and total_failed == 0,
        "role_id": role_id,
        "ticks": ticks,
        "applied_count": total_applied,
        "rejected_count": total_rejected,
        "failed_count": total_failed,
        "error_count": total_errors,
    }


def main_send(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ade-clip-send",
        description="Sign (`ADE-CLIP-V1`) and send UTF-8 clipboard text from stdin to the Mac role over ADE_CLIP_V1 via coord.sock.",
    )
    parser.add_argument("--role", default=os.environ.get("ADE_CLIP_ROLE", DEFAULT_ROLE), help=f"Target Mac coord role (default: {DEFAULT_ROLE})")
    parser.add_argument("--sender", default=os.environ.get("ADE_CLIP_SENDER"), help="Local enrolled sender role ID (auto-discovered if omitted)")
    parser.add_argument("--key-id", default=os.environ.get("ADE_CLIP_KEY_ID"), help="Static sign-keys.toml key_id for this host (auto-discovered if omitted)")
    parser.add_argument("--private-key-file", default=os.environ.get("ADE_CLIP_PRIVATE_KEY_FILE"), help="0600 Ed25519 private key PEM path (default: ~/.config/djbclark-ade/signing/clip-<host>.key)")
    parser.add_argument("--private-key-env", default=os.environ.get("ADE_CLIP_PRIVATE_KEY_ENV"), help="Environment variable holding Ed25519 private key PEM")
    parser.add_argument("--timeout", default=None, help=f"Seconds to wait for receiver ack (default/env ADE_CLIP_TIMEOUT: {DEFAULT_TIMEOUT_S:g})")
    parser.add_argument("--poll-interval", default=str(DEFAULT_POLL_INTERVAL_S), help=f"Seconds between clip status polls (default: {DEFAULT_POLL_INTERVAL_S:g})")
    parser.add_argument("--ttl", default=None, help=f"Signed message TTL seconds, 1..{MAX_TTL_S} (default/env ADE_CLIP_TTL: {DEFAULT_TTL_S})")
    parser.add_argument("--max-bytes", default=str(MAX_CLIP_BYTES), help=f"Maximum raw UTF-8 payload bytes (default/max: {MAX_CLIP_BYTES})")
    parser.add_argument("--sock", default=None, help="Explicit coord.sock path override (or ADE_CLIP_COORD_SOCK)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress success status line on stderr")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit safe structured JSON result on stdout")
    args = parser.parse_args(argv)

    try:
        raw_timeout = args.timeout if args.timeout is not None else os.environ.get("ADE_CLIP_TIMEOUT", str(DEFAULT_TIMEOUT_S))
        raw_ttl = args.ttl if args.ttl is not None else os.environ.get("ADE_CLIP_TTL", str(DEFAULT_TTL_S))
        timeout_s = _parse_finite_float(raw_timeout, "timeout")
        poll_interval_s = _parse_finite_float(args.poll_interval, "poll_interval")
        ttl_s = _parse_pos_int(raw_ttl, "ttl", minimum=1, maximum=MAX_TTL_S)
        max_bytes = _parse_pos_int(args.max_bytes, "max_bytes", minimum=1, maximum=MAX_CLIP_BYTES)
        priv_file = Path(args.private_key_file).expanduser() if args.private_key_file else None
        raw = read_bounded_stdin(sys.stdin.buffer, max_bytes=max_bytes)
        res = send_clipboard(
            raw,
            role_id=args.role,
            sender=args.sender,
            key_id=args.key_id,
            private_key_file=priv_file,
            private_key_env=args.private_key_env,
            timeout_s=timeout_s,
            poll_interval_s=poll_interval_s,
            ttl_s=ttl_s,
            max_bytes=max_bytes,
            sock_override=args.sock,
        )
    except ClipUsageError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "usage", "reason": str(exc)}))
        print(f"ade-clip-send: usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except NoRouteError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "no-route", "reason": str(exc)}))
        print(f"ade-clip-send: no route: {exc}", file=sys.stderr)
        return EXIT_NO_ROUTE
    except ClipError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "error", "reason": str(exc)}))
        print(f"ade-clip-send: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.as_json:
        print(json.dumps(res))
    if not args.quiet:
        suffix = " (clip verify warned)" if res.get("disposition") == "applied_verify_warned" else ""
        print(
            f"ade-clip-send: delivered {res['bytes']} bytes (sha256:{res['sha256_prefix']}) "
            f"to {res['role_id']} (msg {res['message_id']}){suffix}",
            file=sys.stderr,
        )
    return EXIT_OK


def main_recv(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ade-clip-recv",
        description="Pull Ed25519-signed clipboard messages from ADE_CLIP_V1 on the Mac, apply at most once via clip (no per-delivery approval), and post a local macOS notice.",
    )
    parser.add_argument("--role", default=os.environ.get("ADE_CLIP_ROLE", DEFAULT_ROLE), help=f"Mac coord role to pull (default: {DEFAULT_ROLE})")
    parser.add_argument("--limit", default=str(DEFAULT_RECV_LIMIT), help=f"Max messages per pull (default: {DEFAULT_RECV_LIMIT})")
    parser.add_argument("--max-bytes", default=str(MAX_CLIP_BYTES), help=f"Maximum raw UTF-8 payload bytes (default/max: {MAX_CLIP_BYTES})")
    parser.add_argument("--max-per-tick", default=str(DEFAULT_MAX_PER_TICK), help=f"Max clip applies per poll tick (default: {DEFAULT_MAX_PER_TICK})")
    parser.add_argument("--max-per-minute", default=str(DEFAULT_MAX_PER_MINUTE), help=f"Max clip applies per 60 s sliding window (default: {DEFAULT_MAX_PER_MINUTE})")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Pull and process once then exit (default)")
    mode.add_argument("--watch", action="store_true", help="Poll repeatedly for --duration seconds")
    parser.add_argument("--interval", default=str(DEFAULT_RECV_INTERVAL_S), help=f"Poll interval seconds in --watch mode (default: {DEFAULT_RECV_INTERVAL_S:g})")
    parser.add_argument("--duration", default=str(DEFAULT_RECV_DURATION_S), help=f"Watch duration seconds; 0 runs until signal (default: {DEFAULT_RECV_DURATION_S:g})")
    parser.add_argument("--clip-bin", default=None, help="Explicit path to local clip executable (or ADE_CLIP_BIN)")
    parser.add_argument("--coord-bin", default=None, help="Explicit path to bin/ade-coord executable (or ADE_CLIP_COORD_BIN)")
    parser.add_argument("--notify-bin", default=None, help="Explicit osascript-compatible executable for the after-delivery notice (tests; env ADE_CLIP_NOTIFY_BIN is honored only off macOS or with --allow-non-darwin)")
    parser.add_argument("--sock", default=None, help="Explicit coord.sock path override (or ADE_CLIP_COORD_SOCK)")
    parser.add_argument("--allow-non-darwin", action="store_true", help="Allow running outside macOS (for unit tests)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit safe structured JSON summary on stdout")
    args = parser.parse_args(argv)

    try:
        limit = _parse_pos_int(args.limit, "limit", minimum=1, maximum=100)
        max_bytes = _parse_pos_int(args.max_bytes, "max_bytes", minimum=1, maximum=MAX_CLIP_BYTES)
        max_per_tick = _parse_pos_int(args.max_per_tick, "max_per_tick", minimum=1, maximum=100)
        max_per_minute = _parse_pos_int(args.max_per_minute, "max_per_minute", minimum=1, maximum=1000)
        if args.watch:
            interval_s = _parse_finite_float(args.interval, "interval")
            duration_s = _parse_finite_float(args.duration, "duration", allow_zero=True)
            res = recv_watch(
                role_id=args.role,
                limit=limit,
                max_bytes=max_bytes,
                max_per_tick=max_per_tick,
                max_per_minute=max_per_minute,
                interval_s=interval_s,
                duration_s=duration_s,
                clip_bin_override=args.clip_bin,
                coord_bin_override=args.coord_bin,
                notify_bin_override=args.notify_bin,
                sock_override=args.sock,
                allow_non_darwin=args.allow_non_darwin,
                log_stream=sys.stderr,
            )
        else:
            res = recv_once(
                role_id=args.role,
                limit=limit,
                max_bytes=max_bytes,
                max_per_tick=max_per_tick,
                max_per_minute=max_per_minute,
                clip_bin_override=args.clip_bin,
                coord_bin_override=args.coord_bin,
                notify_bin_override=args.notify_bin,
                sock_override=args.sock,
                allow_non_darwin=args.allow_non_darwin,
                log_stream=sys.stderr,
            )
    except ClipUsageError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "usage", "reason": str(exc)}))
        print(f"ade-clip-recv: usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except NoRouteError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "no-route", "reason": str(exc)}))
        print(f"ade-clip-recv: no route: {exc}", file=sys.stderr)
        return EXIT_NO_ROUTE
    except ClipError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "status": "error", "reason": str(exc)}))
        print(f"ade-clip-recv: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.as_json:
        print(json.dumps(res))
    return EXIT_OK if res.get("ok") else EXIT_ERROR
