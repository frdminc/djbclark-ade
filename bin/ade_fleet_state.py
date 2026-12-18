"""ade_fleet_state: authoritative interactive-host state manager, NATS coord.sock hook, and beacon validator.

Manages the local mirror at ``~/.local/state/djbclark-ade/fleet/interactive-host.json``
(mode ``0600``, atomic temp-beside + ``os.replace``, ``0700`` parent directory,
overridable via ``ADE_FLEET_STATE_DIR``), enforces strict total-order conflict
resolution by ``(hlc_ms, nats_seq, writer_host)``, provides an optional
``coord.sock`` NATS adapter with graceful degradation when NATS is unavailable,
and validates host health beacons against staleness and clock-skew bounds.
"""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import socket
import stat
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import ade_fleet_config as fleet_cfg


SCHEMA_VERSION = 1
INTERACTIVE_FILENAME = "interactive-host.json"
MAX_STATE_BYTES = 64 * 1024
MAX_BEACON_BYTES = 512 * 1024
MAX_IPC_BYTES = 4 * 1024 * 1024

_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_LEASE_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_LEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")

LEASE_TTL_MS = 45_000
LEASE_RENEW_INTERVAL_S = 15.0
BEACON_CENSUS_SKEW_MS = 2_000
LEASE_PHASES = frozenset({"launching", "spawned", "released"})


class FleetStateError(ValueError):
    """Raised on malformed, unsafe, or invalid interactive-host state."""


class FleetStateConflictError(FleetStateError):
    """Raised when a NATS CAS update conflicts with a newer remote revision."""


def default_state_dir(
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    env = environ if environ is not None else os.environ
    explicit = env.get("ADE_FLEET_STATE_DIR")
    if explicit:
        return Path(explicit).expanduser()
    return (home or Path.home()) / ".local" / "state" / "djbclark-ade" / "fleet"


def default_lw_state_dir(
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    env = environ if environ is not None else os.environ
    explicit = env.get("LW_STATE_DIR")
    if explicit:
        return Path(explicit).expanduser()
    return (home or Path.home()) / ".local" / "state" / "load-watch"


def mirror_path(
    state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    base = state_dir if state_dir is not None else default_state_dir(home=home, environ=environ)
    return Path(base) / INTERACTIVE_FILENAME


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_utc_ts(dt: datetime | None = None) -> str:
    cur = dt if dt is not None else utc_now()
    if cur.tzinfo is None:
        cur = cur.replace(tzinfo=timezone.utc)
    else:
        cur = cur.astimezone(timezone.utc)
    return cur.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc_ts(raw: Any) -> datetime:
    """Parse an ISO-8601 timezone-aware timestamp into a UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("timestamp must be a non-empty string")
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        raise ValueError("timestamp must include a timezone offset or 'Z'")
    return dt.astimezone(timezone.utc)


def _is_nonneg_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def next_hlc_ms(prev_hlc_ms: int = 0, wall_ms: int | None = None) -> int:
    """Monotonic hybrid logical clock millisecond timestamp: max(wall_ms, prev + 1)."""
    if not _is_nonneg_int(prev_hlc_ms):
        raise FleetStateError(f"prev_hlc_ms must be a non-negative integer, got {prev_hlc_ms!r}")
    now_ms = int(time.time() * 1000) if wall_ms is None else int(wall_ms)
    return max(now_ms, prev_hlc_ms + 1)


def validate_state_record(rec: Any) -> dict[str, Any]:
    """Validate and normalize an interactive-host state record (schema_version = 1)."""
    if not isinstance(rec, dict):
        raise FleetStateError("state record must be a JSON object")

    ver = rec.get("schema_version")
    if isinstance(ver, bool) or ver != SCHEMA_VERSION:
        raise FleetStateError(f"unsupported schema_version {ver!r} (expected {SCHEMA_VERSION})")

    interactive_host = rec.get("interactive_host")
    if not isinstance(interactive_host, str) or not interactive_host.strip():
        raise FleetStateError("interactive_host must be a non-empty string")
    if interactive_host != "none" and not _HOST_TOKEN_RE.fullmatch(interactive_host):
        raise FleetStateError(f"invalid interactive_host {interactive_host!r}")

    previous_host = rec.get("previous_host", "none")
    if previous_host is None:
        previous_host = "none"
    if not isinstance(previous_host, str):
        raise FleetStateError("previous_host must be a string")

    nats_seq = rec.get("nats_seq")
    if not _is_nonneg_int(nats_seq):
        raise FleetStateError(f"nats_seq must be an integer >= 0, got {nats_seq!r}")

    hlc_ms = rec.get("hlc_ms")
    if not _is_nonneg_int(hlc_ms):
        raise FleetStateError(f"hlc_ms must be an integer >= 0, got {hlc_ms!r}")

    writer_host = rec.get("writer_host")
    if not isinstance(writer_host, str) or not writer_host.strip():
        raise FleetStateError("writer_host must be a non-empty string")
    if not _HOST_TOKEN_RE.fullmatch(writer_host):
        raise FleetStateError(f"invalid writer_host {writer_host!r}")

    updated_at = rec.get("updated_at")
    try:
        parse_utc_ts(updated_at)
    except ValueError as exc:
        raise FleetStateError(f"invalid updated_at: {exc}") from exc

    updated_by = rec.get("updated_by", "")
    if not isinstance(updated_by, str):
        raise FleetStateError("updated_by must be a string")

    reason = rec.get("reason", "")
    if not isinstance(reason, str):
        raise FleetStateError("reason must be a string")

    return {
        "schema_version": SCHEMA_VERSION,
        "interactive_host": interactive_host,
        "previous_host": previous_host,
        "nats_seq": nats_seq,
        "hlc_ms": hlc_ms,
        "writer_host": writer_host,
        "updated_at": updated_at,
        "updated_by": updated_by,
        "reason": reason,
    }


def state_order_key(rec: dict[str, Any]) -> tuple[int, int, str]:
    """Total-order HLC-first tuple ``(hlc_ms, nats_seq, writer_host)`` for conflict resolution.

    Ordering by ``hlc_ms`` first ensures an offline manual switch (``nats_seq = 0`` with
    advanced ``hlc_ms``) supersedes an older online record on ``_apply-mirror``; when
    re-anchored online preserving ``hlc_ms``, ``nats_seq > 0`` strictly dominates ``0``.
    """
    norm = validate_state_record(rec)
    return (norm["hlc_ms"], norm["nats_seq"], norm["writer_host"])


def is_newer(candidate: dict[str, Any], current: dict[str, Any] | None) -> bool:
    """Return True iff candidate strictly outranks current under total ordering."""
    cand_key = state_order_key(candidate)
    if current is None:
        return True
    return cand_key > state_order_key(current)


def validate_interactive_target(
    target: str,
    config: fleet_cfg.FleetConfig | None = None,
) -> str:
    """Validate that ``target`` is 'none' or a configured interactive_candidate."""
    if not isinstance(target, str) or not target.strip():
        raise FleetStateError("interactive_host target must be a non-empty string")
    if target == "none":
        return "none"
    if not _HOST_TOKEN_RE.fullmatch(target):
        raise FleetStateError(f"invalid interactive_host target {target!r}")
    if config is not None:
        candidates = config.interactive_candidates()
        if target not in candidates:
            allowed = ", ".join([*candidates, "none"]) if candidates else "none"
            raise FleetStateError(
                f"target {target!r} is not an interactive_candidate (allowed: {allowed})"
            )
    return target


def _ensure_private_dir(path: Path) -> Path:
    path = Path(path)
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise FleetStateError(f"{path}: state directory must be a real directory, not a symlink")
    uid = os.geteuid()
    if st.st_uid != uid:
        raise FleetStateError(f"{path}: state directory owned by uid {st.st_uid} (expected {uid})")
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)
    return path


def _read_private_json(path: Path, *, max_bytes: int, check_mode: bool = True) -> dict[str, Any] | None:
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FleetStateError(f"{path}: {exc.strerror or exc}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise FleetStateError(f"{path}: refusing symlink")
    if not stat.S_ISREG(lst.st_mode):
        raise FleetStateError(f"{path}: not a regular file")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FleetStateError(f"{path}: refusing symlink (ELOOP)") from exc
        raise FleetStateError(f"{path}: {exc.strerror or exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise FleetStateError(f"{path}: not a regular file")
        if check_mode:
            if st.st_uid != os.geteuid():
                os.close(fd)
                raise FleetStateError(f"{path}: unsafe owner uid {st.st_uid}")
            if st.st_mode & 0o022:
                os.close(fd)
                raise FleetStateError(
                    f"{path}: unsafe permissions {stat.S_IMODE(st.st_mode):04o}"
                )
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except FleetStateError:
        raise
    except OSError as exc:
        raise FleetStateError(f"{path}: read failed: {exc.strerror or exc}") from exc

    if len(raw) > max_bytes:
        raise FleetStateError(f"{path}: exceeds maximum size ({max_bytes} bytes)")
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise FleetStateError(f"{path}: invalid JSON ({exc})") from exc
    if not isinstance(obj, dict):
        raise FleetStateError(f"{path}: expected JSON object")
    return obj


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    parent = _ensure_private_dir(path.parent)
    payload = (json.dumps(data, indent=2, sort_keys=False) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=f".{path.name}.")
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


@contextlib.contextmanager
def _state_lock(state_dir: Path) -> Iterator[None]:
    sdir = _ensure_private_dir(state_dir)
    lock_path = sdir / ".interactive-host.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise FleetStateError(f"{lock_path}: cannot open lock: {exc.strerror or exc}") from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def read_mirror(
    state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Read and validate local ``interactive-host.json``; return None if absent."""
    path = mirror_path(state_dir=state_dir, home=home, environ=environ)
    raw = _read_private_json(path, max_bytes=MAX_STATE_BYTES, check_mode=True)
    if raw is None:
        return None
    return validate_state_record(raw)


def apply_mirror(
    candidate: dict[str, Any],
    *,
    config: fleet_cfg.FleetConfig | None = None,
    state_dir: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Validate and atomically apply a candidate interactive-host mirror record.

    Refuses older or equal ``(hlc_ms, nats_seq, writer_host)`` records unless
    ``force=True``. Validates ``interactive_host`` against ``config`` candidates
    (or ``"none"``).
    """
    norm = validate_state_record(candidate)
    validate_interactive_target(norm["interactive_host"], config=config)

    sdir = Path(state_dir) if state_dir is not None else default_state_dir(home=home, environ=environ)
    target_path = sdir / INTERACTIVE_FILENAME

    with _state_lock(sdir):
        current = read_mirror(state_dir=sdir)
        if current is not None and not force:
            cand_key = state_order_key(norm)
            curr_key = state_order_key(current)
            if cand_key == curr_key:
                return {
                    "applied": False,
                    "status": "already_current",
                    "current": current,
                    "candidate": norm,
                }
            if cand_key < curr_key:
                return {
                    "applied": False,
                    "status": "stale",
                    "current": current,
                    "candidate": norm,
                }
        _atomic_write_json(target_path, norm)
        return {
            "applied": True,
            "status": "applied",
            "current": norm,
            "previous": current,
        }


def build_state_record(
    *,
    interactive_host: str,
    previous_host: str,
    writer_host: str,
    updated_by: str,
    reason: str = "",
    nats_seq: int = 0,
    prev_hlc_ms: int = 0,
    wall_ms: int | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Construct a validated schema_version=1 interactive-host state record."""
    rec = {
        "schema_version": SCHEMA_VERSION,
        "interactive_host": interactive_host,
        "previous_host": previous_host,
        "nats_seq": nats_seq,
        "hlc_ms": next_hlc_ms(prev_hlc_ms, wall_ms=wall_ms),
        "writer_host": writer_host,
        "updated_at": format_utc_ts(now_utc),
        "updated_by": updated_by,
        "reason": reason,
    }
    return validate_state_record(rec)


# ---------------------------------------------------------------------------
# Optional NATS coord.sock adapter (graceful degradation when unavailable)
# ---------------------------------------------------------------------------

def resolve_coord_sock(
    *,
    sock_path: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path | None:
    if sock_path is not None:
        return Path(sock_path)
    env = environ if environ is not None else os.environ
    explicit = (env.get("ADE_FLEET_COORD_SOCK") or "").strip()
    if explicit:
        return Path(explicit).expanduser()
    h = home or Path.home()
    marker = Path(env.get("ADE_COORD_ENROLLMENT_MARKER") or str(h / ".local/state/ade-coord/enrollment.json"))
    cfg_path = env.get("ADE_COORD_CONFIG")
    if not cfg_path and marker.is_file():
        try:
            cfg_path = json.loads(marker.read_text(encoding="utf-8")).get("config")
        except (OSError, ValueError, AttributeError):
            cfg_path = None
    if cfg_path:
        try:
            cfg_data = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
            st_dir = cfg_data.get("state_dir")
            if isinstance(st_dir, str) and Path(st_dir).is_absolute():
                return Path(st_dir) / "coord.sock"
        except (OSError, ValueError, AttributeError):
            pass
    default_sock = h / ".local/state/ade-coord/coord.sock"
    return default_sock if default_sock.exists() else None


def _resolve_coord_generation(
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> str | int | None:
    env = os.environ if environ is None else environ
    h = home or Path.home()
    marker = Path(env.get("ADE_COORD_ENROLLMENT_MARKER") or str(h / ".local/state/ade-coord/enrollment.json"))
    cfg_path = env.get("ADE_COORD_CONFIG")
    if not cfg_path and marker.is_file():
        try:
            cfg_path = json.loads(marker.read_text(encoding="utf-8")).get("config")
        except (OSError, ValueError, AttributeError):
            cfg_path = None
    if cfg_path:
        try:
            cfg_data = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
            gen = cfg_data.get("generation")
            if isinstance(gen, str) and gen.strip():
                return gen.strip()
            if isinstance(gen, int) and not isinstance(gen, bool):
                return gen
        except (OSError, ValueError, AttributeError):
            pass
    return None


class CoordFleetClient:
    """Lightweight client for optional fleet state/health verbs over ``coord.sock``."""

    def __init__(
        self,
        sock_path: Path | None = None,
        *,
        timeout_s: float = 5.0,
        home: Path | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self._explicit_sock = sock_path
        self._timeout_s = timeout_s
        self._home = home
        self._environ = environ

    def _call(self, command: str, body: dict[str, Any]) -> tuple[Any, str | None]:
        sock_path = resolve_coord_sock(
            sock_path=self._explicit_sock, home=self._home, environ=self._environ
        )
        if sock_path is None:
            return None, "coord_unavailable"
        try:
            pst = os.lstat(sock_path.parent)
            if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.geteuid():
                return None, "coord_socket_untrusted"
            sst = os.lstat(sock_path)
            if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != os.geteuid():
                return None, "coord_socket_untrusted"
        except FileNotFoundError:
            return None, "coord_unavailable"
        except OSError:
            return None, "coord_socket_untrusted"

        req_input = dict(body)
        if "generation" not in req_input:
            gen = _resolve_coord_generation(home=self._home, environ=self._environ)
            if gen is not None:
                req_input["generation"] = gen
        envelope = {"command": command, "input": req_input}
        encoded = (json.dumps(envelope, allow_nan=False) + "\n").encode("utf-8")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self._timeout_s)
            sock.connect(str(sock_path))
            sock.sendall(encoded)
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_IPC_BYTES:
                    return None, "coord_response_too_large"
                chunks.append(chunk)
                if b"\n" in chunk:
                    break
            raw = b"".join(chunks)
            line = raw.split(b"\n", 1)[0]
            if not raw.endswith(b"\n") or not line:
                return None, "coord_bad_response"
            data = json.loads(line.decode("utf-8"))
            if not isinstance(data, dict) or "ok" not in data:
                return None, "coord_bad_response"
            if not data["ok"]:
                code = str((data.get("error") or {}).get("code") or "UNKNOWN")
                if code in ("CAS_CONFLICT", "WRONG_LAST_SEQUENCE", "CONFLICT"):
                    raise FleetStateConflictError(f"NATS CAS conflict ({code})")
                return None, f"coord_error:{code}"
            return data.get("result"), None
        except FleetStateConflictError:
            raise
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError):
            return None, "coord_unavailable"
        except (OSError, ValueError):
            return None, "coord_error"
        finally:
            sock.close()

    def daemon_available(self) -> bool:
        """Probe a local-only daemon verb without depending on broker health."""
        result, error = self._call("daemon stats", {})
        return error is None and isinstance(result, dict) and result.get("running") is True

    def get_interactive_state(
        self,
        *,
        nats_prefix: str = "ade.fleet.v1",
    ) -> tuple[dict[str, Any] | None, str | None]:
        _ = nats_prefix  # CoordDaemon derives subject strictly from `key` (PR #1367).
        res, err = self._call("fleet state get", {"key": "interactive"})
        if err is not None:
            return None, err
        if not res:
            return None, None
        raw = res.get("record") if isinstance(res, dict) and "record" in res else res
        if not isinstance(raw, dict):
            return None, None
        merged = dict(raw)
        if isinstance(res, dict) and _is_nonneg_int(res.get("nats_seq")):
            merged["nats_seq"] = res["nats_seq"]
        elif isinstance(res, dict) and _is_nonneg_int(res.get("seq")):
            merged["nats_seq"] = res["seq"]
        try:
            return validate_state_record(merged), None
        except FleetStateError as exc:
            return None, f"coord_invalid_record:{exc}"

    def cas_interactive_state(
        self,
        record: dict[str, Any],
        *,
        expected_seq: int | None = None,
        nats_prefix: str = "ade.fleet.v1",
    ) -> tuple[dict[str, Any] | None, str | None]:
        _ = nats_prefix  # CoordDaemon derives subject strictly from `key` (PR #1367).
        norm = validate_state_record(record)
        req: dict[str, Any] = {
            "key": "interactive",
            "expected_seq": 0 if expected_seq is None else expected_seq,
            "record": norm,
        }
        res, err = self._call("fleet state cas", req)
        if err is not None:
            return None, err
        if not isinstance(res, dict):
            return None, "coord_bad_response"
        updated = dict(norm)
        seq = res.get("nats_seq", res.get("seq"))
        if _is_nonneg_int(seq):
            updated["nats_seq"] = seq
        return validate_state_record(updated), None

    def list_beacons(
        self,
        *,
        nats_prefix: str = "ade.fleet.v1",
    ) -> tuple[dict[str, dict[str, Any]] | None, str | None]:
        _ = nats_prefix
        res, err = self._call("fleet health list", {})
        if err is not None:
            return None, err
        if isinstance(res, dict):
            raw = res.get("beacons", res)
            if isinstance(raw, dict):
                out_map: dict[str, dict[str, Any]] = {}
                for k, v in raw.items():
                    if not isinstance(v, dict):
                        continue
                    # Unwrap CoordDaemon `{seq, beacon}` envelope when present (PR #1367).
                    inner = v.get("beacon") if isinstance(v.get("beacon"), dict) else v
                    out_map[str(k)] = inner
                return out_map, None
            if isinstance(raw, list):
                out: dict[str, dict[str, Any]] = {}
                for item in raw:
                    if isinstance(item, dict) and isinstance(item.get("host"), str):
                        out[item["host"]] = item
                return out, None
        return None, "coord_bad_response"

    def publish_lease(
        self,
        *,
        host: str,
        caller_host: str,
        lease_id: str,
        lease: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Publish one two-phase anti-herd lease record onto disjoint `ADE_FLEET_LEASES_V1`."""
        res, err = self._call(
            "fleet lease publish",
            {
                "host": host,
                "caller_host": caller_host,
                "lease_id": lease_id,
                "lease": lease,
            },
        )
        if err is not None:
            return None, err
        if isinstance(res, dict):
            return res, None
        return None, "coord_bad_response"

    def list_leases(
        self,
        *,
        host: str | None = None,
    ) -> tuple[list[dict[str, Any]] | None, str | None]:
        """List active/recent two-phase anti-herd leases from `ADE_FLEET_LEASES_V1`."""
        body: dict[str, Any] = {}
        if host is not None:
            body["host"] = host
        res, err = self._call("fleet lease list", body)
        if err is not None:
            return None, err
        if isinstance(res, dict) and isinstance(res.get("leases"), list):
            out: list[dict[str, Any]] = []
            for item in res["leases"]:
                if not isinstance(item, dict):
                    continue
                inner = item.get("lease") if isinstance(item.get("lease"), dict) else item
                if isinstance(inner, dict):
                    out.append(inner)
            return out, None
        return None, "coord_bad_response"


def read_effective_interactive_state(
    *,
    config: fleet_cfg.FleetConfig | None = None,
    state_dir: Path | None = None,
    coord_client: Any = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Read authoritative interactive state from NATS (if available) and local mirror.

    Returns ``{"record": dict | None, "source": str, "nats_error": str | None,
    "local_record": dict | None, "nats_record": dict | None}``.
    """
    local_rec = read_mirror(state_dir=state_dir, home=home, environ=environ)
    client = coord_client if coord_client is not None else CoordFleetClient(home=home, environ=environ)
    nats_prefix = config.nats_prefix if config is not None else "ade.fleet.v1"
    nats_rec, nats_err = client.get_interactive_state(nats_prefix=nats_prefix)

    chosen: dict[str, Any] | None = None
    source = "none"
    if nats_rec is not None and local_rec is not None:
        if is_newer(nats_rec, local_rec):
            chosen = nats_rec
            source = "nats"
        elif is_newer(local_rec, nats_rec):
            chosen = local_rec
            source = "local"
        else:
            chosen = nats_rec
            source = "nats+local"
    elif nats_rec is not None:
        chosen = nats_rec
        source = "nats"
    elif local_rec is not None:
        chosen = local_rec
        source = "local"
    elif config is not None and config.default_interactive is not None:
        source = "default"

    return {
        "record": chosen,
        "source": source,
        "nats_error": nats_err,
        "local_record": local_rec,
        "nats_record": nats_rec,
    }


# ---------------------------------------------------------------------------
# Shared beacon reader & validator
# ---------------------------------------------------------------------------

def validate_beacon(
    beacon: Any,
    now_utc: datetime,
    stale_s: float = 90.0,
    skew_s: float = 10.0,
) -> tuple[bool, str]:
    """Validate a host health beacon against staleness and clock-skew bounds.

    Valid iff ``-skew_s <= (now_utc - beacon.ts) <= stale_s`` (default ``-10 s`` to ``90 s``).
    Returns ``(ok, reason)`` where reason is ``"ok"``, ``"invalid_beacon"``,
    ``"missing_ts"``, ``"invalid_ts"``, ``"clock_skew"``, or ``"stale_beacon"``.
    """
    if not isinstance(beacon, dict):
        return False, "invalid_beacon"
    raw_ts = beacon.get("ts")
    if not isinstance(raw_ts, str) or not raw_ts.strip():
        return False, "missing_ts"
    try:
        ts_dt = parse_utc_ts(raw_ts)
    except ValueError:
        return False, "invalid_ts"
    ref = now_utc.replace(tzinfo=timezone.utc) if now_utc.tzinfo is None else now_utc.astimezone(timezone.utc)
    age_s = (ref - ts_dt).total_seconds()
    if age_s < -float(skew_s):
        return False, "clock_skew"
    if age_s > float(stale_s):
        return False, "stale_beacon"
    return True, "ok"


def beacon_age_seconds(beacon: Any, now_utc: datetime) -> float | None:
    if not isinstance(beacon, dict):
        return None
    try:
        ts_dt = parse_utc_ts(beacon.get("ts"))
    except ValueError:
        return None
    ref = now_utc.replace(tzinfo=timezone.utc) if now_utc.tzinfo is None else now_utc.astimezone(timezone.utc)
    return round((ref - ts_dt).total_seconds(), 2)


def read_local_beacon(
    lw_state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Read local ``load-watch/beacon.json`` safely; return None if absent or invalid."""
    base = lw_state_dir if lw_state_dir is not None else default_lw_state_dir(home=home, environ=environ)
    path = Path(base) / "beacon.json"
    try:
        return _read_private_json(path, max_bytes=MAX_BEACON_BYTES, check_mode=False)
    except FleetStateError:
        return None


def beacons_cache_dir(
    state_dir: Path | None = None,
    *,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    base = state_dir if state_dir is not None else default_state_dir(home=home, environ=environ)
    return Path(base) / "beacons"


def write_cached_beacon(
    host: str,
    beacon: dict[str, Any],
    *,
    state_dir: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> Path:
    if not _HOST_TOKEN_RE.fullmatch(host):
        raise FleetStateError(f"invalid host name for beacon cache: {host!r}")
    if not isinstance(beacon, dict):
        raise FleetStateError("beacon must be a JSON object")
    cdir = _ensure_private_dir(beacons_cache_dir(state_dir=state_dir, home=home, environ=environ))
    target = cdir / f"{host}.json"
    _atomic_write_json(target, beacon)
    return target


def read_cached_beacons(
    *,
    state_dir: Path | None = None,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    cdir = beacons_cache_dir(state_dir=state_dir, home=home, environ=environ)
    if not cdir.is_dir():
        return {}
    out: dict[str, dict[str, Any]] = {}
    try:
        entries = sorted(cdir.iterdir())
    except OSError:
        return {}
    for entry in entries:
        if not entry.name.endswith(".json") or entry.name.startswith("."):
            continue
        host = entry.stem
        if not _HOST_TOKEN_RE.fullmatch(host):
            continue
        try:
            obj = _read_private_json(entry, max_bytes=MAX_BEACON_BYTES, check_mode=True)
        except FleetStateError:
            continue
        if obj is not None:
            out[host] = obj
    return out


# ---------------------------------------------------------------------------
# Phase 2C: Disjoint two-phase anti-herd leases (docs/fleet-load-distribution.md §XII.C.2)
# ---------------------------------------------------------------------------

def build_lease_record(
    *,
    lease_id: str,
    host: str,
    caller_host: str,
    slice_name: str,
    phase: str,
    now_ms: int | None = None,
    created_at_ms: int | None = None,
    spawned_at_ms: int | None = None,
    agent_id: str | None = None,
    admit_reservation_id: str | None = None,
    ttl_ms: int = LEASE_TTL_MS,
) -> dict[str, Any]:
    """Build and validate a canonical two-phase anti-herd lease payload."""
    if not isinstance(host, str) or not _LEASE_HOST_RE.fullmatch(host):
        raise FleetStateError(f"invalid lease target host: {host!r}")
    if not isinstance(caller_host, str) or not _LEASE_HOST_RE.fullmatch(caller_host):
        raise FleetStateError(f"invalid lease caller_host: {caller_host!r}")
    if not isinstance(lease_id, str) or not _LEASE_ID_RE.fullmatch(lease_id):
        raise FleetStateError(f"invalid lease_id: {lease_id!r}")
    if phase not in LEASE_PHASES:
        raise FleetStateError(f"invalid lease phase: {phase!r}")
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    created = t_ms if created_at_ms is None else int(created_at_ms)
    expires = t_ms if phase == "released" else t_ms + max(1_000, int(ttl_ms))
    rec: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "lease_id": lease_id,
        "host": host,
        "caller_host": caller_host,
        "slice": str(slice_name or "")[:128],
        "phase": phase,
        "created_at_ms": created,
        "spawned_at_ms": int(spawned_at_ms) if spawned_at_ms is not None else None,
        "agent_id": str(agent_id) if isinstance(agent_id, str) and agent_id.strip() else None,
        "expires_at_ms": expires,
    }
    if isinstance(admit_reservation_id, str) and admit_reservation_id.strip():
        rec["admit_reservation_id"] = admit_reservation_id.strip()
    return rec


def lease_counts_against_host(
    lease: Any,
    beacon: dict[str, Any] | None,
    now_ms: int | None = None,
    *,
    skew_ms: int = BEACON_CENSUS_SKEW_MS,
) -> bool:
    """Return True iff `lease` must still be added to `extra_reserved_by_host` for its target host.

    Exact deduplication rule (`docs/fleet-load-distribution.md` §XII.C.2):
    count iff `phase in ("launching", "spawned")`, `now_ms <= expires_at_ms`, AND NOT
    (`phase == "spawned"` AND (`agent_id in beacon.running_agent_ids` OR
     `beacon.agent_census_ts_ms >= spawned_at_ms + skew_ms`)).
    """
    if not isinstance(lease, dict):
        return False
    phase = lease.get("phase")
    if phase not in ("launching", "spawned"):
        return False
    exp = lease.get("expires_at_ms")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        return False
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if t_ms > int(exp):
        return False
    if phase == "launching" and isinstance(beacon, dict):
        admit_rid = lease.get("admit_reservation_id")
        res_ids = beacon.get("reserved_reservation_ids")
        if isinstance(admit_rid, str) and admit_rid and isinstance(res_ids, list) and admit_rid in res_ids:
            return False
    if phase == "spawned" and isinstance(beacon, dict):
        aid = lease.get("agent_id")
        running_ids = beacon.get("running_agent_ids")
        if isinstance(aid, str) and aid and isinstance(running_ids, list) and aid in running_ids:
            return False
        census_ts = beacon.get("agent_census_ts_ms")
        spawned_at = lease.get("spawned_at_ms")
        if (
            isinstance(census_ts, (int, float))
            and not isinstance(census_ts, bool)
            and isinstance(spawned_at, (int, float))
            and not isinstance(spawned_at, bool)
            and int(census_ts) >= int(spawned_at) + int(skew_ms)
        ):
            return False
    return True


def count_active_pending_leases(
    leases: list[dict[str, Any]] | None,
    beacons: dict[str, dict[str, Any]] | None,
    *,
    now_ms: int | None = None,
    skew_ms: int = BEACON_CENSUS_SKEW_MS,
) -> dict[str, int]:
    """Sum deduplicated active pending leases per host for `ade_fleet_router.select_host_for_slice`."""
    if not leases:
        return {}
    t_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    bmap = beacons or {}
    # Deduplicate by (host, caller_host, lease_id), keeping the latest record if duplicates appear.
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in leases:
        if not isinstance(item, dict):
            continue
        h = item.get("host")
        c = item.get("caller_host")
        lid = item.get("lease_id")
        if not (isinstance(h, str) and isinstance(c, str) and isinstance(lid, str)):
            continue
        by_key[(h, c, lid)] = item
    counts: dict[str, int] = {}
    for (host, _caller, _lid), rec in by_key.items():
        if lease_counts_against_host(rec, bmap.get(host), t_ms, skew_ms=skew_ms):
            counts[host] = counts.get(host, 0) + 1
    return counts


def load_active_pending_leases(
    beacons: dict[str, dict[str, Any]] | None,
    *,
    coord_client: Any = None,
    now_ms: int | None = None,
    timeout_s: float = 1.0,
    home: Path | None = None,
    environ: dict[str, str] | None = None,
) -> dict[str, int]:
    """Best-effort bounded read of active pending leases from `coord.sock`, deduplicated against `beacons`.

    Returns `{}` when NATS/`coord.sock` is unavailable or `ADE_FLEET_LEASES_V1` is not yet provisioned.
    """
    env_map = os.environ if environ is None else environ
    if env_map.get("ADE_FLEET_DISABLE_LEASES", "").strip() == "1":
        return {}
    client = (
        coord_client
        if coord_client is not None
        else CoordFleetClient(timeout_s=timeout_s, home=home, environ=environ)
    )
    try:
        leases, err = client.list_leases()
    except Exception:  # noqa: BLE001 - anti-herd lease reads must never break route_agent planning
        return {}
    if err is not None or not leases:
        return {}
    return count_active_pending_leases(leases, beacons, now_ms=now_ms)


class ActiveLaunchLease:
    """Two-phase launch lease lifecycle helper for `ade-worker-run` (local & remote launches).

    - `start()` publishes `phase="launching"` (`expires_at_ms = now + ttl_ms`) and starts a daemon
      renewal thread refreshing every `renew_interval_s` (15 s) while launch is in progress.
    - `mark_spawned(agent_id, spawned_at_ms=...)` stops renewal and transitions to `phase="spawned"`.
    - `release_pre_spawn()` stops renewal and publishes `phase="released"` ONLY on definite pre-spawn failure.
    - `stop_uncertain()` stops renewal WITHOUT publishing `released`, retaining the lease until reconciled or TTL.
    """

    def __init__(
        self,
        *,
        host: str,
        caller_host: str,
        slice_name: str,
        lease_id: str | None = None,
        coord_client: Any = None,
        ttl_ms: int = LEASE_TTL_MS,
        renew_interval_s: float = LEASE_RENEW_INTERVAL_S,
        home: Path | None = None,
        environ: dict[str, str] | None = None,
    ) -> None:
        self.host = host
        self.caller_host = caller_host
        self.slice_name = slice_name
        self.lease_id = lease_id or f"ls-{uuid.uuid4().hex[:16]}"
        self.ttl_ms = int(ttl_ms)
        self.renew_interval_s = float(renew_interval_s)
        self._env = os.environ if environ is None else environ
        self._client = (
            coord_client
            if coord_client is not None
            else CoordFleetClient(timeout_s=1.5, home=home, environ=environ)
        )
        self._created_at_ms = int(time.time() * 1000)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._terminal = False
        self._active = False
        self._admit_reservation_id: str | None = None

    def _valid_hosts(self) -> bool:
        return (
            self._env.get("ADE_FLEET_DISABLE_LEASES", "").strip() != "1"
            and isinstance(self.host, str)
            and bool(_LEASE_HOST_RE.fullmatch(self.host))
            and isinstance(self.caller_host, str)
            and bool(_LEASE_HOST_RE.fullmatch(self.caller_host))
        )

    def _publish(
        self,
        phase: str,
        *,
        agent_id: str | None = None,
        spawned_at_ms: int | None = None,
    ) -> bool:
        if not self._valid_hosts():
            return False
        try:
            rec = build_lease_record(
                lease_id=self.lease_id,
                host=self.host,
                caller_host=self.caller_host,
                slice_name=self.slice_name,
                phase=phase,
                created_at_ms=self._created_at_ms,
                spawned_at_ms=spawned_at_ms,
                agent_id=agent_id,
                admit_reservation_id=self._admit_reservation_id if phase == "launching" else None,
                ttl_ms=self.ttl_ms,
            )
            res, err = self._client.publish_lease(
                host=self.host,
                caller_host=self.caller_host,
                lease_id=self.lease_id,
                lease=rec,
            )
            return err is None and res is not None
        except Exception:  # noqa: BLE001 - anti-herd lease publishing is best-effort
            return False

    def _renew_loop(self) -> None:
        while not self._stop.wait(self.renew_interval_s):
            with self._lock:
                if self._terminal:
                    return
                self._publish("launching")

    def start(self) -> bool:
        """Publish initial `launching` lease and start periodic renewal while launch is in flight."""
        if not self._valid_hosts():
            return False
        with self._lock:
            if self._terminal:
                return False
            self._created_at_ms = int(time.time() * 1000)
            ok = self._publish("launching")
            self._active = ok
            if ok and self.renew_interval_s > 0:
                t = threading.Thread(target=self._renew_loop, name=f"ade-lease-{self.lease_id}", daemon=True)
                self._thread = t
                t.start()
            return ok

    def _halt_renewer(self) -> None:
        self._stop.set()
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=0.5)
        self._thread = None

    def bind_admit_reservation(self, admit_reservation_id: str | None) -> bool:
        """Attach target `load-watch admit` reservation ID onto an active `launching` lease so beacons never double-count it."""
        if not isinstance(admit_reservation_id, str) or not admit_reservation_id.strip():
            return False
        with self._lock:
            if self._terminal or not self._active:
                return False
            self._admit_reservation_id = admit_reservation_id.strip()
            return self._publish("launching")

    def mark_spawned(self, agent_id: str, *, spawned_at_ms: int | None = None) -> bool:
        """Transition lease to `spawned` (retained until beacon census deduplicates or TTL expires)."""
        with self._lock:
            if self._terminal:
                return False
            self._terminal = True
            self._stop.set()
            was_active = self._active
        self._halt_renewer()
        if not was_active:
            return False
        t_spawn = int(time.time() * 1000) if spawned_at_ms is None else int(spawned_at_ms)
        return self._publish("spawned", agent_id=agent_id, spawned_at_ms=t_spawn)

    def release_pre_spawn(self) -> bool:
        """Mark lease `released` ONLY after a definite pre-spawn failure (never after spawn may have started)."""
        with self._lock:
            if self._terminal:
                return False
            self._terminal = True
            self._stop.set()
            was_active = self._active
        self._halt_renewer()
        if not was_active:
            return False
        return self._publish("released")

    def stop_uncertain(self) -> None:
        """Stop renewing on an uncertain launch outcome while RETAINING the `launching` lease until TTL/reconcile."""
        with self._lock:
            self._terminal = True
            self._stop.set()
        self._halt_renewer()
