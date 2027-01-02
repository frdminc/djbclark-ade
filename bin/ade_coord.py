"""Explicit enrolled-role adapter. No configuration means exact legacy behavior.

Config is trusted operator data, never auto-generated. A persisted claim marker
requires config even if the config file disappears. Broker errors fail closed.
"""
from __future__ import annotations
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

class CoordinationError(ValueError):
    def __init__(self, *args, role_id=None, message_id=None):
        super().__init__(*args)
        self.role_id = role_id
        self.message_id = message_id


class FleetConflict(CoordinationError):
    def __init__(self, current):
        super().__init__("CAS_CONFLICT")
        self.current = current


CLIP_RUNTIME_COMMANDS = frozenset({
    "clip publish", "clip pull", "clip ack", "clip status",
})

FLEET_RUNTIME_COMMANDS = frozenset({
    "fleet health publish", "fleet health list", "fleet state get", "fleet state cas",
    "fleet lease publish", "fleet lease list",
    "fleet lead get", "fleet lead cas", "fleet lead list",
})

CALL_COMMANDS = frozenset({
    "role get", "role create", "role transition", "role transfer", "role recover-transfer", "role retire",
    "role enroll", "role update-policy", "role assign-worker", "role bind-resources",
    "alias get", "alias bind", "assignment get", "assignment bind", "assignment rounds", "assignment unresolved", "receipt status", "claim get", "claim bind",
    "report publish", "report buffer", "report flush", "report status",
    "inbox list", "inbox read", "inbox dispose", "inbox intake", "inbox pull", "inbox ack",
    "peer-message send", "peer-message status", "peer-message list", "peer-message list-meta", "peer-message pull", "peer-message ack",
    "outbox status", "outbox reconcile",
    "operation intent", "operation inspect", "operation reconcile",
    "shared-operation intent", "shared-operation inspect", "shared-operation list", "shared-operation reconcile",
    "artifact read", "artifact upload", "doctor check", "broker provision", "daemon stats",
    "broker provision-fleet", "fleet doctor", *FLEET_RUNTIME_COMMANDS,
    "broker provision-clip", "clip doctor", *CLIP_RUNTIME_COMMANDS,
})

CLI_ONLY_COMMANDS = frozenset({
    "agent relationships",
    "handoff transfer",
    "role voluntary-retire",
    "role recover",
    "wake status",
    "wake reconcile",
    "artifact materialize",
    "job run",
    "job inspect",
    "job reconcile",
    "job bind",
    "job complete",
})

CLI_COMMANDS = CALL_COMMANDS | CLI_ONLY_COMMANDS

NO_STDIN_DEFAULT_COMMANDS = frozenset({
    "inbox pull",
    "peer-message pull",
    "daemon stats",
    "fleet doctor",
    "clip doctor",
    "fleet health list",
    "fleet lease list",
    "fleet lead list",
    "outbox status",
})

ROOT = Path(__file__).resolve().parents[1]
BUNDLE_ENV = "ADE_COORD_BUNDLE_ROOT"
DEFAULT_BUNDLE = Path(".local/share/djbclark-ade/coord/current")

def _loadable(root):
    return (root / "lib/ade-coord/cli.js").is_file() and (root / "lib/ade-coord/node_modules").is_dir()

def runtime_root():
    """Root whose lib/ade-coord and bin/ade_coord_consumer.py run the coordination CLI.

    Order: $ADE_COORD_BUNDLE_ROOT (explicit; must be loadable, else fail closed); this checkout when its
    lib/ade-coord has node_modules; the installed bundle ~/.local/share/djbclark-ade/coord/current when
    loadable; else this checkout (calls then fail closed with UNKNOWN_COORDINATION_OUTCOME)."""
    explicit = os.environ.get(BUNDLE_ENV)
    if explicit:
        root = Path(explicit)
        if not root.is_absolute() or not _loadable(root):
            raise CoordinationError("COORD_BUNDLE_UNUSABLE")
        return root
    if _loadable(ROOT):
        return ROOT
    bundle = Path.home() / DEFAULT_BUNDLE
    return bundle if _loadable(bundle) else ROOT

def _sibling(name):
    import importlib.util
    import sys
    if name not in {"ade_claims", "ade_coord_resources", "ade_coord_handoff", "ade_coord_wake", "ade_lead_succession", "ade_paseo_client"}:
        raise CoordinationError("UNSUPPORTED_SIBLING")
    path = Path(__file__).resolve().with_name(name + ".py")
    found = sys.modules.get(name)
    if found is not None and Path(found.__file__).resolve() == path:
        return found
    key = name if found is None else "_ade_sibling_" + str(path)
    if key in sys.modules: return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key,path)
    module = importlib.util.module_from_spec(spec);sys.modules[key]=module
    try: spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(key,None);raise
    return module


_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")


def _safe_token(value):
    if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
        raise CoordinationError("INVALID_TOKEN")
    return value


def _pid_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return True


@contextlib.contextmanager
def _registry_lock(state_dir):
    dir_path = Path(state_dir)
    if not dir_path.is_absolute():
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION")
    dir_path.mkdir(parents=True, mode=0o700, exist_ok=True)
    dst = os.lstat(dir_path)
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode) or (dst.st_mode & 0o022) or dst.st_uid != os.geteuid():
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION")
    lock_path = dir_path / "registry.lock"
    deadline = time.monotonic() + 5.0
    while True:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, json.dumps({"pid": os.getpid(), "ts": time.time()}).encode())
            finally:
                os.close(fd)
            break
        except FileExistsError:
            try:
                lst = os.lstat(lock_path)
                if stat.S_ISLNK(lst.st_mode):
                    raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION")
                dead = False
                if (time.time() - lst.st_mtime) > 30.0:
                    try:
                        meta = json.loads(lock_path.read_text(encoding="utf-8"))
                        if not _pid_alive(meta.get("pid")):
                            dead = True
                    except Exception:  # noqa: BLE001 - unreadable or corrupt lock metadata reads as a dead holder, unchanged
                        dead = True
                if dead:
                    with contextlib.suppress(OSError):
                        os.unlink(lock_path)
                    continue
            except CoordinationError:
                raise
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise CoordinationError("UNKNOWN") from None
            time.sleep(0.015)
    try:
        yield dir_path
    finally:
        with contextlib.suppress(OSError):
            os.unlink(lock_path)


def _merge_enrolled_registry(value):
    dir_path = Path(value["state_dir"])
    try:
        dst = os.lstat(dir_path)
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode) or (dst.st_mode & 0o022) or dst.st_uid not in (0, os.geteuid()):
            raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION")
    except FileNotFoundError:
        return value
    except CoordinationError:
        raise
    except OSError:
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION") from None
    reg_path = dir_path / "enrolled_registry.json"
    try:
        lst = os.lstat(reg_path)
    except FileNotFoundError:
        return value
    except OSError:
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION") from None
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or (lst.st_mode & 0o022) or lst.st_uid not in (0, os.geteuid()):
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION")
    fd = os.open(reg_path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o022) or fst.st_uid not in (0, os.geteuid()):
            raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            reg = json.load(fh)
    except CoordinationError:
        raise
    except Exception:  # noqa: BLE001 - coordination boundary: any failure is the opaque INVALID_ENROLLMENT_OR_GENERATION
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION") from None
    if (
        not isinstance(reg, dict)
        or reg.get("version") != 1
        or reg.get("generation") != value["generation"]
        or not all(isinstance(reg.get(k), dict) for k in ("roles", "aliases", "assignments", "claims"))
    ):
        raise ValueError()
    roles = {**value["roles"]}
    for role_id, dyn_role in reg["roles"].items():
        _safe_token(role_id)
        if not isinstance(dyn_role, dict):
            raise ValueError()
        if role_id in value["roles"]:
            st_role = value["roles"][role_id]
            merged = {**dyn_role, **st_role}
            for rt_k in ("owner", "state", "ownership_epoch"):
                if rt_k in dyn_role:
                    merged[rt_k] = dyn_role[rt_k]
            roles[role_id] = merged
        else:
            roles[role_id] = dict(dyn_role)
    aliases = {**value["aliases"]}
    for agent_id, role_id in reg["aliases"].items():
        _safe_token(agent_id)
        _safe_token(role_id)
        if agent_id in value["aliases"] and value["aliases"][agent_id] != role_id:
            raise ValueError()
        aliases[agent_id] = role_id
    assignments = {**value["assignments"]}
    for worker_id, assign_meta in reg["assignments"].items():
        _safe_token(worker_id)
        if (
            not isinstance(assign_meta, dict)
            or not isinstance(assign_meta.get("recipient_role"), str)
            or not isinstance(assign_meta.get("message_id"), str)
        ):
            raise ValueError()
        _safe_token(assign_meta["recipient_role"])
        _safe_token(assign_meta["message_id"])
        st_a = value["assignments"].get(worker_id)
        if st_a is not None:
            if st_a.get("recipient_role") != assign_meta["recipient_role"] or (
                st_a.get("message_id") and st_a["message_id"] != assign_meta["message_id"]
            ):
                raise ValueError()
        assignments[worker_id] = dict(assign_meta)
    claims = {**value["claims"]}
    ident = value.get("identity") or {}
    for claim_id, claim_meta in reg["claims"].items():
        _safe_token(claim_id)
        if (
            not isinstance(claim_meta, dict)
            or not isinstance(claim_meta.get("role_id"), str)
            or not isinstance(claim_meta.get("resources"), list)
            or not claim_meta["resources"]
            or not all(isinstance(p, str) and Path(p).is_absolute() and "\0" not in p for p in claim_meta["resources"])
        ):
            raise ValueError()
        _safe_token(claim_meta["role_id"])
        if claim_id in value["claims"] and value["claims"][claim_id].get("role_id") != claim_meta["role_id"]:
            raise ValueError()
        c_owner = claim_meta.get("owner") or roles.get(claim_meta["role_id"], {}).get("owner")
        if isinstance(c_owner, dict) and ident:
            if c_owner.get("host") != ident.get("host") or c_owner.get("server") != ident.get("server"):
                continue
        claims[claim_id] = dict(claim_meta)
    return {**value, "roles": roles, "aliases": aliases, "assignments": assignments, "claims": claims}


def config(*, include_registry=True):
    path = os.environ.get("ADE_COORD_CONFIG")
    marker = Path(os.environ.get("ADE_COORD_ENROLLMENT_MARKER") or str(Path.home() / ".local/state/ade-coord/enrollment.json"))
    if not path:
        if marker.exists():
            try:
                path = json.loads(marker.read_text())["config"]
            except Exception:  # noqa: BLE001 - coordination boundary: any failure is the opaque ENROLLMENT_MARKER_INVALID
                raise CoordinationError("ENROLLMENT_MARKER_INVALID") from None
        else:
            return None
    try:
        value = json.loads(Path(path).read_text())
        generation = json.loads(Path(value["generation_manifest"]).read_text())
        if generation["generation"] != value["generation"] or generation.get("reconciled") is not True:
            raise ValueError()
        if not all(isinstance(value[k], dict) for k in ("roles", "claims", "aliases", "assignments")):
            raise ValueError()
        if not Path(value["state_dir"]).is_absolute() or not Path(value["generation_manifest"]).is_absolute() or set(value["identity"]) != {"host", "server"}:
            raise ValueError()
        if include_registry:
            value = _merge_enrolled_registry(value)
        for binding in value["claims"].values():
            if binding["role_id"] not in value["roles"] or not binding["resources"] or not all(isinstance(path,str) and Path(path).is_absolute() for path in binding["resources"]):
                raise ValueError()
        return value
    except Exception:  # noqa: BLE001 - coordination boundary: any failure is the opaque INVALID_ENROLLMENT_OR_GENERATION
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION") from None

def metric(command, elapsed, request_bytes, response_bytes, **counts):
    path = os.environ.get("ADE_COORD_METRICS")
    if not path:
        return
    # No payloads, auth, paths or arbitrary labels in telemetry.
    value = {"command": command, "elapsed_ms": round(elapsed * 1000, 3), "request_bytes": request_bytes, "response_bytes": response_bytes, **counts}
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(value) + "\n").encode())
    finally:
        os.close(fd)

PINNED_BOUNDARIES = (
    "/usr/local/bin/sudo-secretspec",
    "/run/current-system/sw/bin/sudo-secretspec",
    "/usr/bin/sudo-secretspec",
)
MAX_IPC_BYTES = 16 * 1024 * 1024 + 1024


class _SocketUnavailable(OSError):
    pass


def _release_id():
    try:
        build = json.loads((runtime_root() / "ade-runtime-build.json").read_text())
        val = build.get("source_head")
        return val if isinstance(val, str) and val else None
    except Exception:  # noqa: BLE001 - an unreadable build record means an unknown source head
        return None


def pinned_credential_boundary(cfg):
    explicit = cfg.get("credential_boundary") if isinstance(cfg, dict) else None
    if explicit:
        path = Path(explicit)
        if not path.is_absolute():
            raise CoordinationError("MANAGED_BOUNDARY_UNAVAILABLE")
        uid = os.geteuid()
        try:
            pst = path.parent.stat()
        except OSError:
            raise CoordinationError("MANAGED_BOUNDARY_UNAVAILABLE") from None
        sticky_temp = bool(pst.st_mode & stat.S_ISVTX)
        if not sticky_temp and ((pst.st_mode & 0o022) != 0 or pst.st_uid not in (0, uid)):
            raise CoordinationError("MANAGED_BOUNDARY_UNAVAILABLE")
        if path.exists() or path.is_symlink():
            try:
                real = path.resolve(strict=True)
                st = real.stat()
                rpst = real.parent.stat()
            except OSError:
                raise CoordinationError("MANAGED_BOUNDARY_UNAVAILABLE") from None
            rsticky = bool(rpst.st_mode & stat.S_ISVTX)
            if (
                not stat.S_ISREG(st.st_mode)
                or (st.st_mode & 0o022) != 0
                or (st.st_mode & 0o111) == 0
                or st.st_uid not in (0, uid)
                or (not rsticky and ((rpst.st_mode & 0o022) != 0 or rpst.st_uid not in (0, uid)))
            ):
                raise CoordinationError("MANAGED_BOUNDARY_UNAVAILABLE")
            return str(real)
        return str(path)
    for candidate in PINNED_BOUNDARIES:
        p = Path(candidate)
        if p.exists():
            try:
                real = p.resolve(strict=True)
                st = real.stat()
                pst = real.parent.stat()
                if (
                    stat.S_ISREG(st.st_mode)
                    and st.st_uid == 0
                    and (st.st_mode & 0o022) == 0
                    and (st.st_mode & 0o111) != 0
                    and (pst.st_mode & 0o022) == 0
                ):
                    return str(real)
            except OSError:
                continue
    raise CoordinationError("MANAGED_BOUNDARY_UNAVAILABLE")


def _socket_call(state_dir, command, body, *, cfg, timeout_s):
    dir_path = Path(state_dir)
    if not dir_path.is_absolute():
        raise CoordinationError("COORD_SOCKET_UNTRUSTED")
    try:
        dst = os.lstat(dir_path)
    except FileNotFoundError:
        raise _SocketUnavailable("state directory absent") from None
    except OSError:
        raise CoordinationError("COORD_SOCKET_UNTRUSTED") from None
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode) or dst.st_uid != os.geteuid():
        raise CoordinationError("COORD_SOCKET_UNTRUSTED")
    sock_path = dir_path / "coord.sock"
    try:
        sst = os.lstat(sock_path)
    except FileNotFoundError:
        raise _SocketUnavailable("coord.sock absent") from None
    except OSError:
        raise CoordinationError("COORD_SOCKET_UNTRUSTED") from None
    if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != os.geteuid():
        raise CoordinationError("COORD_SOCKET_UNTRUSTED")

    envelope = {"command": command, "input": body}
    rel = _release_id()
    if rel:
        envelope["release_id"] = rel
    encoded = (json.dumps(envelope, allow_nan=False) + "\n").encode("utf-8")

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sent = False
    try:
        sock.settimeout(timeout_s)
        try:
            sock.connect(str(sock_path))
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            raise _SocketUnavailable(str(exc)) from None
        except OSError:
            raise CoordinationError("COORD_SOCKET_UNTRUSTED") from None
        sock.sendall(encoded)
        sent = True
        chunks = []
        total = 0
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_IPC_BYTES:
                raise CoordinationError("UNKNOWN_COORDINATION_OUTCOME")
            chunks.append(chunk)
            if b"\n" in chunk:
                break
        raw = b"".join(chunks)
        line = raw.split(b"\n", 1)[0]
        if not raw.endswith(b"\n") or not line:
            raise CoordinationError("UNKNOWN_COORDINATION_OUTCOME")
        data = json.loads(line.decode("utf-8"))
        if not isinstance(data, dict) or "ok" not in data:
            raise CoordinationError("UNKNOWN_COORDINATION_OUTCOME")
        if not data["ok"]:
            error = data.get("error", {})
            if command == "fleet state cas" and error.get("code") == "CAS_CONFLICT":
                raise FleetConflict(error.get("current"))
            raise CoordinationError(error.get("code", "UNKNOWN"))
        return data.get("result")
    except (_SocketUnavailable, CoordinationError):
        raise
    except Exception:  # noqa: BLE001 - coordination boundary: any socket failure is the opaque UNKNOWN_COORDINATION_OUTCOME (UNKNOWN before the send)
        raise CoordinationError("UNKNOWN_COORDINATION_OUTCOME" if sent else "UNKNOWN") from None
    finally:
        sock.close()


def call(command, request, *, cfg=None, _retirement_proof=False):
    if command == "broker provision-fleet" and request.get("confirm") != "ADE_FLEET_V1":
        raise CoordinationError("INVALID")
    if command == "broker provision-clip" and request.get("confirm") != "ADE_CLIP_V1":
        raise CoordinationError("INVALID")
    daemon_only = command in FLEET_RUNTIME_COMMANDS or command in CLIP_RUNTIME_COMMANDS
    cfg = cfg or (config(include_registry=False) if daemon_only else config())
    if daemon_only and not cfg:
        raise CoordinationError("DAEMON_UNAVAILABLE")
    if command == "daemon stats" and not cfg:
        return {"running": False, "enrolled": False}
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    marker = Path(os.environ.get("ADE_COORD_ENROLLMENT_MARKER") or str(Path.home() / ".local/state/ade-coord/enrollment.json"))
    if not marker.is_file():
        raise CoordinationError("EXPLICIT_ENROLLMENT_CONFIRMATION_REQUIRED")
    if not _retirement_proof and (command in ("role transfer", "role recover-transfer", "role retire") or (command == "role transition" and (request.get("state") != "draining" or "voluntary_retirement" in request))):
        raise CoordinationError("RESOURCE_RETIREMENT_PROOF_REQUIRED")
    if command not in CALL_COMMANDS:
        raise CoordinationError("INVALID_COMMAND")
    offline = {"report buffer", "outbox status", "operation intent", "operation inspect", "operation reconcile"}
    long_ops = {"artifact upload", "artifact read", "outbox reconcile", "broker provision", "broker provision-fleet", "broker provision-clip", "inbox pull", "inbox ack", "peer-message pull", "peer-message ack"}
    def invoke(action, body, network):
        payload_obj = {**body, "generation": cfg["generation"]}
        payload = json.dumps(payload_obj, allow_nan=False).encode()
        if network and action not in {"broker provision", "broker provision-fleet", "broker provision-clip"}:
            started = time.monotonic()
            timeout_s = 60.0 if action in long_ops else 20.0
            try:
                res = _socket_call(cfg["state_dir"], action, payload_obj, cfg=cfg, timeout_s=timeout_s)
                metric(action, time.monotonic() - started, len(payload), 0, via_socket=1)
                return res
            except _SocketUnavailable as exc:
                if action in FLEET_RUNTIME_COMMANDS or action in CLIP_RUNTIME_COMMANDS:
                    metric(action, time.monotonic() - started, len(payload), 0, daemon_unavailable=1)
                    raise CoordinationError("DAEMON_UNAVAILABLE") from None
                metric(action, time.monotonic() - started, len(payload), 0, ipc_fallbacks=1, fallback_reason=str(exc)[:64])
                if action == "daemon stats":
                    return {"running": False}
        elif action == "daemon stats":
            return {"running": False}
        rt = runtime_root()
        argv = [os.environ.get("ADE_COORD_NODE", "node"), str(rt / "lib/ade-coord/cli.js"), *action.split(), "--state-dir", cfg["state_dir"]]
        safe = {key: value for key, value in os.environ.items() if key in {"PATH", "HOME", "XDG_CONFIG_HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TMP", "TEMP"}}
        if cfg.get("broker_url") or os.environ.get("ADE_NATS_URL"):
            safe["ADE_NATS_URL"] = cfg.get("broker_url") or os.environ["ADE_NATS_URL"]
        if cfg.get("broker_url"):
            # The managed boundary injects its default URL afresh. Preserve this
            # explicitly selected public target through the consumer hop too.
            safe["ADE_COORD_TARGET_URL"] = cfg["broker_url"]
        if network:
            boundary = pinned_credential_boundary(cfg)
            argv = [boundary, "run", "--reason", "ADE coordination consumer", "--", sys.executable, "-I", str(rt / "bin/ade_coord_consumer.py"), *argv]
        started = time.monotonic()
        try:
            result = subprocess.run(argv, input=payload, env=safe, capture_output=True, timeout=60 if action in long_ops else 30, check=False)
            metric(action, time.monotonic() - started, len(payload), len(result.stdout))
            data = json.loads(result.stdout)
            if result.returncode or not data.get("ok"):
                raise CoordinationError(data.get("error", {}).get("code", "UNKNOWN"))
            return data.get("result")
        except CoordinationError:
            raise
        except Exception:  # noqa: BLE001 - coordination boundary: any helper failure is the opaque UNKNOWN_COORDINATION_OUTCOME
            raise CoordinationError("UNKNOWN_COORDINATION_OUTCOME") from None
    if command == "daemon stats":
        try:
            return _socket_call(cfg["state_dir"], "daemon stats", {"generation": cfg["generation"]}, cfg=cfg, timeout_s=5.0)
        except _SocketUnavailable:
            return {"running": False}
    if command == "report publish":
        # Canonical bytes are durable even when the current credential service is
        # unavailable. No network/boundary execution precedes this transaction.
        invoke("report buffer", request, False)
        return invoke("report flush", {"role_id": request["report"]["role_id"], "message_id": request["report"]["message_id"]}, True)
    return invoke(command, request, command not in offline)


def role_for(identifier, *, cfg=None):
    cfg = cfg or config()
    if not cfg:
        return None
    if identifier in cfg["roles"]:
        return identifier
    role = cfg["aliases"].get(identifier)
    if role is not None and role not in cfg["roles"]:
        raise CoordinationError("UNBOUND_ROLE_ALIAS")
    return role


def agent_relationships(request, *, cfg=None):
    """Describe configured edges only; never establish current owner/contact authority."""
    agent = request.get("agent_id")
    if not isinstance(agent, str) or not agent.strip():
        raise CoordinationError("AGENT_ID_REQUIRED")
    cfg = config() if cfg is None else cfg
    cfg = {"roles": {}, "aliases": {}, "assignments": {}} if cfg is None else cfg
    if not all(isinstance(cfg.get(key), dict) for key in ("roles", "aliases", "assignments")):
        raise CoordinationError("INVALID_RELATIONSHIP_CONFIG")
    roles, aliases, assignments = (cfg[key] for key in ("roles", "aliases", "assignments"))
    owners = {}
    for role, settings in roles.items():
        runtime = settings.get("runtime") if isinstance(settings, dict) else None
        owner = runtime.get("owner") if isinstance(runtime, dict) else None
        if (isinstance(owner, dict) and set(owner) == {"host", "server", "agent"}
                and all(isinstance(value, str) and value.strip() for value in owner.values())
                and aliases.get(owner["agent"]) == role):
            owners[role] = {key: owner[key] for key in ("host", "server", "agent")}

    edges = {}
    for worker, assignment in assignments.items():
        if not isinstance(worker, str) or not worker.strip():
            continue
        role = assignment.get("recipient_role") if isinstance(assignment, dict) else None
        if not isinstance(role, str) or role not in roles:
            edges[worker] = {"status": "unknown", "reason": "recipient_role_missing"}
        elif role not in owners:
            edges[worker] = {"status": "unknown", "reason": "configured_owner_missing_or_inconsistent",
                             "recipient_role": role}
        else:
            edges[worker] = {"status": "known", "recipient_role": role,
                             "configured_owner": owners[role]}

    # A control cycle, including a self-assignment, cannot establish a lead.
    # Keep its explicit edge as evidence, but never select a controller from it.
    cyclic = set()
    for worker in edges:
        path, seen, current = [], set(), worker
        while edges.get(current, {}).get("status") == "known":
            if current in seen:
                cyclic.update(path)
                break
            seen.add(current)
            path.append(current)
            current = edges[current]["configured_owner"]["agent"]
    for worker in cyclic:
        edges[worker] = {**edges[worker], "status": "ambiguous", "reason": "control_cycle"}

    controller = edges.get(agent, {"status": "unknown", "reason": "no_explicit_assignment"})
    owned_roles = sorted(role for role, owner in owners.items() if owner["agent"] == agent)
    workers = [
        {"agent_id": worker, **edge}
        for worker, edge in sorted(edges.items())
        if edge.get("configured_owner", {}).get("agent") == agent
    ]
    alias = aliases.get(agent)
    return {
        "agent_id": agent,
        "evidence": "local_enrollment_config",
        "controller": controller,
        "configured_owned_roles": owned_roles,
        "alias_role": alias if isinstance(alias, str) and alias in roles else None,
        "workers": workers,
        "workers_complete": False,
        "current_owner_verified": False,
        "contact_authority": False,
        "requires_online_owner_revalidation": True,
    }


def snapshot(role, *, cfg=None, active=True):
    cfg = cfg or config()
    if not cfg or role not in cfg["roles"]:
        raise CoordinationError("ROLE_NOT_ENROLLED")
    current = call("role get", {"role_id": role}, cfg=cfg)
    if not current or current["record"]["generation"] != cfg["generation"]:
        raise CoordinationError("GENERATION_OR_ROLE_MISSING")
    if active and current["record"]["state"] != "active":
        raise CoordinationError("ROLE_NOT_ACTIVE")
    return current

def authority(current):
    r = current["record"]
    return {"owner": r["owner"], "ownership_epoch": r["ownership_epoch"], "generation": r["generation"], "revision": current["revision"]}

def current_role(identifier):
    cfg = config()
    role = role_for(identifier, cfg=cfg)
    if role is None:
        return None
    return _owner_agent(snapshot(role, cfg=cfg))

def _owner_agent(current):
    """The record's owner agent id; an enrolled role with no usable owner id fails closed (None would read as "not
    enrolled" and let a caller fall back to the legacy path)."""
    agent = current["record"]["owner"]["agent"]
    if not isinstance(agent, str) or not agent.strip():
        raise CoordinationError("ROLE_OWNER_MISSING")
    return agent

MESSAGE_STATES = ("active", "draining")

def message_owner(identifier):
    owner = _message_owner(identifier)
    return owner["agent"] if owner is not None else None


def message_owner_address(identifier, *, allow_draining=True):
    owner = _message_owner(identifier, allow_draining=allow_draining)
    if owner is not None and (not isinstance(owner.get("server"), str) or not owner["server"]):
        raise CoordinationError("ROLE_OWNER_SERVER_MISSING")
    return owner


def _message_owner(identifier, *, allow_draining=True):
    """The owner a message addressed to `identifier` must reach (the send guard's lookup). Like `current_role`, but a
    draining role still has a recorded owner (owner, epoch and bindings survive the drain until its native archive,
    docs/nats-coordination.md), and the lead must be able to tell a drained owner to archive (2026-11-29: the QA-soak
    drain left the bigmac owner unreachable). A retired role raises ROLE_RETIRED explicitly; any other non-active state
    raises ROLE_NOT_ACTIVE. Reaching a draining owner is best-effort; trade-offs in docs/archived-send-guard.md."""
    cfg = config()
    role = role_for(identifier, cfg=cfg)
    if role is None:
        return None
    current = snapshot(role, cfg=cfg, active=False)
    if current["record"]["state"] == "retired":
        raise CoordinationError("ROLE_RETIRED")
    allowed = MESSAGE_STATES if allow_draining else ("active",)
    if current["record"]["state"] not in allowed:
        raise CoordinationError("ROLE_NOT_ACTIVE")
    _owner_agent(current)
    return current["record"]["owner"]

def authorize_claim(claim, actor=None):
    cfg = config()
    marked = "coordination" in claim
    marker = claim.get("coordination")
    binding = cfg["claims"].get(claim["id"]) if cfg else None
    if not marked and binding is None:
        # Enrollment binds resources as well as claim IDs. A replacement ID
        # must not turn the same workspace (or an overlapping scope) legacy.
        if cfg and claim.get("path"):
            path = Path(claim["path"]).resolve()
            for enrolled in cfg["claims"].values():
                for resource in enrolled["resources"]:
                    bound = Path(resource).resolve()
                    if path == bound or path in bound.parents or bound in path.parents:
                        raise CoordinationError("ENROLLED_RESOURCE_REQUIRES_CONFIGURED_CLAIM")
        return None
    if not cfg or not binding or (marked and marker != {"role_id": binding["role_id"], "generation": cfg["generation"]}):
        raise CoordinationError("ENROLLED_CLAIM_CONFIG_MISSING_OR_CHANGED")
    current = snapshot(binding["role_id"], cfg=cfg)
    record = current["record"]
    path = str(Path(claim["path"]).resolve())
    if path not in binding["resources"] or not set(binding["resources"]).issubset(set(record["bindings"])):
        raise CoordinationError("CLAIM_RESOURCES_NOT_BOUND")
    expected = cfg["identity"]
    if record["owner"]["host"] != expected["host"] or record["owner"]["server"] != expected["server"] or record["owner"]["agent"] != (actor or claim["owner"]["agent"]):
        raise CoordinationError("STALE_CLAIM_OWNER")
    return {"role_id": binding["role_id"], "generation": cfg["generation"]}

def _assignment_matches(report, assignment, expected_role):
    if not isinstance(assignment, dict) or assignment.get("recipient_role") != expected_role:
        return False
    pa = report.get("producer_assignment")
    if not isinstance(pa, dict):
        return False
    is_dynamic = "assignment_revision" in assignment or "ownership_epoch" in assignment
    if is_dynamic and assignment.get("message_id") and assignment["message_id"] != report.get("message_id"):
        return False
    if pa == assignment:
        return True
    if pa.get("recipient_role") != expected_role or pa.get("message_id") != report.get("message_id"):
        return False
    if assignment.get("message_id") and pa.get("message_id") != assignment.get("message_id"):
        return False
    dynamic_keys = {"recipient_role", "message_id", "assignment_revision", "ownership_epoch"}
    for k, v in pa.items():
        if k not in dynamic_keys and k not in assignment:
            return False
        if k in assignment and assignment[k] != v:
            return False
    return True


def notice(requester, sender, *, title, detail, report, msg_id):
    cfg = config()
    role = role_for(requester, cfg=cfg)
    if cfg and role is None:
        # A predecessor who handed off before enrollment has no broker alias.
        succession = _sibling("ade_lead_succession")
        if requester and succession.UUID_RE.fullmatch(requester):
            try:
                current_lead = succession.chain(requester)[-1]
            except succession.SuccessionError:
                raise CoordinationError("INVALID_LEAD_SUCCESSION") from None
            role = role_for(current_lead, cfg=cfg)
    if role is None:
        return None
    assignment = cfg["assignments"].get(sender)
    if (not assignment or assignment.get("recipient_role") != role) and _pending_assignments_path(cfg).is_file():
        with contextlib.suppress(CoordinationError):
            flush_pending_assignments(cfg)
            cfg = config()
            assignment = cfg["assignments"].get(sender)
    static_cfg = config(include_registry=False)
    is_static = sender in (static_cfg or {}).get("assignments", {})
    if assignment and (
        assignment.get("recipient_role") != role or
        (not is_static and msg_id and assignment.get("message_id") and assignment["message_id"] != msg_id)
    ):
        assignment = None
    if not assignment and not is_static:
        # A broker lookup cannot override static policy.
        with contextlib.suppress(CoordinationError):
            assignment = _remote_assignment_entry(role, sender, cfg, message_id=msg_id)
    if not assignment:
        raise CoordinationError("PRODUCER_ASSIGNMENT_REQUIRED")
    msg_id = msg_id or assignment.get("message_id")
    if not msg_id:
        raise CoordinationError("PERSISTED_MESSAGE_ID_REQUIRED")
    artifacts = []
    if report:
        artifacts = [{"base64": base64.b64encode(Path(report).read_bytes()).decode(), "media_type": "text/markdown"}]
    envelope = {"role_id": role, "message_id": msg_id, "producer_assignment": assignment, "payload": {"sender": sender, "title": title, "detail": detail}}
    try:
        accepted = call("report publish", {"report": envelope, "artifacts": artifacts}, cfg=cfg)
        return {"status": "broker-accepted", "msg_id": msg_id, "role_id": role, "revision": accepted["revision"]}
    except CoordinationError as error:
        if str(error) == "IMMUTABLE":
            raise
        # Verify durable buffering before reporting that claim; do not infer it
        # from a failed command or create another message identity.
        rows = call("outbox status", {}, cfg=cfg)
        found = next((r for r in rows if r["role"] == role and r["id"] == msg_id), None)
        if not found:
            raise
        return {"status": found["stage"], "msg_id": msg_id, "role_id": role, "error": found["error"] or "UNKNOWN"}

def intake(worker, message_id):
    started = time.monotonic()
    cfg = config(); actor = os.environ.get("PASEO_AGENT_ID", "")
    role = role_for(actor, cfg=cfg)
    if role is None:
        return None
    current = snapshot(role, cfg=cfg)
    if current["record"]["owner"] != {**cfg["identity"], "agent": actor}:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    request = {"snapshot": current, "authority": authority(current)}
    if message_id is None:
        reports = call("inbox list", request, cfg=cfg)
        matches = [
            report["message_id"]
            for item in reports
            if (report := item["record"]["report"])["payload"]["sender"] == worker
        ]
        if not matches:
            raise CoordinationError("REPORT_NOT_FOUND")
        if len(matches) != 1:
            raise CoordinationError("REPORT_SENDER_AMBIGUOUS")
        message_id = matches[0]
    message_id = _safe_token(message_id)
    record = call("report status", {"role_id": role, "message_id": message_id}, cfg=cfg)
    if not record or record["record"]["report"]["payload"]["sender"] != worker:
        raise CoordinationError("REPORT_SENDER_MISMATCH")
    _validate_report_or_fetch_assignment(record["record"]["report"], role, cfg)
    call("inbox intake", {**request, "message_id": message_id}, cfg=cfg)
    metric("inbox intake", time.monotonic() - started, 0, 0, prompt_ack_suppressed=1)
    return {"status": "ADE-inbox-recorded", "worker": worker, "msg_id": message_id, "routes": ["ADE-inbox"], "processed": False}


def remember_enrollment():
    cfg = config()
    if not cfg or not os.environ.get("ADE_COORD_CONFIG"):
        raise CoordinationError("EXPLICIT_CONFIG_REQUIRED")
    marker = Path(os.environ.get("ADE_COORD_ENROLLMENT_MARKER") or str(Path.home() / ".local/state/ade-coord/enrollment.json"))
    marker.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    import tempfile
    fd, temp = tempfile.mkstemp(dir=marker.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump({"config": str(Path(os.environ["ADE_COORD_CONFIG"]).resolve())}, stream)
            stream.flush(); os.fsync(stream.fileno())
        os.replace(temp, marker)
    finally:
        if os.path.exists(temp): os.unlink(temp)
    return {"enrolled": True, "generation": cfg["generation"]}

def pump(role):
    cfg = config(); current = snapshot(role, cfg=cfg)
    expected = {**cfg["identity"], "agent": current["record"]["owner"]["agent"]}
    if current["record"]["owner"] != expected:
        raise CoordinationError("REMOTE_OWNER_REQUIRES_REMOTE_CONTROLLER")
    request = {"snapshot": current, "authority": authority(current)}
    reports = call("inbox list", request, cfg=cfg)
    count = 0
    for item in reports:
        _validate_report_or_fetch_assignment(item["record"]["report"], role, cfg)
        call("inbox intake", {**request, "message_id": item["record"]["report"]["message_id"]}, cfg=cfg)
        count += 1
    notification = _sibling("ade_coord_wake").wake(cfg,role)
    return {"role_id": role, "ADE_inbox_recorded": count, "processed": False, "wake": notification}


def validate_assignment(report, cfg):
    sender = report.get("payload", {}).get("sender")
    assignment = cfg["assignments"].get(sender)
    if not _assignment_matches(report, assignment, report["role_id"]):
        raise CoordinationError("REPORT_ASSIGNMENT_MISMATCH")


def run_managed(request):
    read_claim = _sibling("ade_claims").read_claim
    Resources = _sibling("ade_coord_resources").Resources
    run_job = _sibling("ade_coord_resources").run_job
    cfg = config(); claim = read_claim(request["claim"])
    if not claim:
        raise CoordinationError("BOUND_CLAIM_REQUIRED")
    marker = authorize_claim(claim, os.environ.get("PASEO_AGENT_ID"))
    if marker is None:
        raise CoordinationError("ENROLLED_CLAIM_REQUIRED")
    current = snapshot(marker["role_id"], cfg=cfg)
    resources = Resources(Path(cfg["state_dir"]) / "jobs", admission_directory=Path(cfg["state_dir"]))
    try:
        import re
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", request["job_id"]):
            raise CoordinationError("INVALID_JOB_ID")
        log = Path(cfg["state_dir"]) / "jobs" / (request["job_id"] + ".log")
        fd = os.open(log, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        def online_authorize(*_):
            authorize_claim(claim, os.environ.get("PASEO_AGENT_ID"))
            fresh = snapshot(marker["role_id"], cfg=cfg)
            if authority(fresh) != authority(current):
                raise CoordinationError("LAUNCH_AUTHORITY_CHANGED")
        child_env = {**os.environ, "PATH": str(ROOT / "libexec/agent-bin") + os.pathsep + os.environ.get("PATH", ""), "ADE_CLAIM_ID": claim["id"], "ADE_COORD_ROLE": marker["role_id"]}
        with os.fdopen(fd, "wb") as output:
            code = run_job(resources, job=request["job_id"], claim=claim["id"], authority=authority(current), argv=request["argv"], authorize=online_authorize, output=output, env=child_env)
        return {"job_id": request["job_id"], "exit_code": code, "output": str(log)}
    finally:
        resources.close()


def job_status(request, command):
    Resources = _sibling("ade_coord_resources").Resources
    cfg = config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    resources = Resources(Path(cfg["state_dir"]) / "jobs", admission_directory=Path(cfg["state_dir"]))
    try:
        row = resources.get(request["job_id"])
        binding = cfg["claims"].get(row["claim"])
        if not binding:
            raise CoordinationError("BOUND_JOB_CLAIM_REQUIRED")
        if command != "job inspect":
            current = snapshot(binding["role_id"], cfg=cfg, active=False)
            if os.environ.get("PASEO_AGENT_ID") and current["record"]["owner"]["agent"] != os.environ["PASEO_AGENT_ID"]:
                raise CoordinationError("CURRENT_JOB_RECONCILIATION_OWNER_REQUIRED")
            if current["record"]["owner"]["host"] != cfg["identity"]["host"] or current["record"]["owner"]["server"] != cfg["identity"]["server"]:
                raise CoordinationError("REMOTE_JOB_RECONCILIATION_UNSUPPORTED")
            if command == "job reconcile":
                resources.reconcile_not_started(request["job_id"], request["evidence"])
            elif command == "job bind":
                if not request.get("evidence"):
                    raise CoordinationError("ENDPOINT_IDENTITY_EVIDENCE_REQUIRED")
                resources.spawned(request["job_id"], request["pid"])
            elif command == "job complete":
                resources.complete(request["job_id"], request["result"])
            else:
                raise CoordinationError("INVALID_JOB_COMMAND")
        return resources.get(request["job_id"])
    finally:
        resources.close()


def materialize(request):
    import re
    import tempfile
    cfg = config(); ref = request["artifact"]
    data = call("artifact read", {"artifact": ref}, cfg=cfg)
    content = base64.b64decode(data["base64"], validate=True)
    sha = hashlib.sha256(content).hexdigest()
    if not re.fullmatch(r"[a-f0-9]{64}", ref["sha256"]) or sha != ref["sha256"] or len(content) != ref["size"]:
        raise CoordinationError("ARTIFACT_DIGEST_MISMATCH")
    directory = Path(cfg["state_dir"]) / "artifacts"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink():
        raise CoordinationError("ARTIFACT_CACHE_MUST_BE_REAL_DIRECTORY")
    os.chmod(directory, 0o700)
    target = directory / sha
    if target.exists():
        if target.is_symlink() or target.read_bytes() != content:
            raise CoordinationError("IMMUTABLE_ARTIFACT_CACHE_CONFLICT")
    else:
        fd, temp = tempfile.mkstemp(dir=directory)
        try:
            with os.fdopen(fd,"wb") as output:
                output.write(content); output.flush(); os.fsync(output.fileno())
            try: os.link(temp,target)
            except FileExistsError as exc:
                if target.is_symlink() or target.read_bytes() != content:
                    raise CoordinationError("IMMUTABLE_ARTIFACT_CACHE_CONFLICT") from exc
        finally: os.unlink(temp)
    os.chmod(target, 0o600)
    directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(directory_fd)
    finally: os.close(directory_fd)
    return {"path":str(target),"sha256":sha,"size":len(content)}


def _pending_assignments_path(cfg):
    return Path(cfg["state_dir"]) / "pending_assignments.json"


def _atomic_write_private(path, payload_text):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload_text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            with contextlib.suppress(OSError):
                os.unlink(temp)


def _verify_private_regular_file(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022) or st.st_uid not in (0, os.geteuid()):
        raise CoordinationError("INVALID_ENROLLMENT_OR_GENERATION")
    return True


def queue_pending_assignment(cfg, role_id, worker_id, message_id):
    _safe_token(role_id)
    _safe_token(worker_id)
    _safe_token(message_id)
    with _registry_lock(cfg["state_dir"]):
        path = _pending_assignments_path(cfg)
        items = []
        if _verify_private_regular_file(path):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    items = raw
            except Exception:  # noqa: BLE001 - an unreadable or malformed ledger reads as empty
                items = []
        if not any(
            isinstance(e, dict)
            and e.get("role_id") == role_id
            and e.get("worker_id") == worker_id
            and e.get("message_id") == message_id
            for e in items
        ):
            items.append({
                "role_id": role_id,
                "worker_id": worker_id,
                "message_id": message_id,
                "queued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            })
        _atomic_write_private(path, json.dumps(items, indent=2) + "\n")
    return {"status": "queued", "role_id": role_id, "worker_id": worker_id, "message_id": message_id}


def flush_pending_assignments(cfg):
    path = _pending_assignments_path(cfg)
    if not _verify_private_regular_file(path):
        return 0
    with _registry_lock(cfg["state_dir"]):
        if not _verify_private_regular_file(path):
            return 0
        try:
            items = json.loads(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - an unreadable or malformed ledger counts as zero entries
            return 0
        if not isinstance(items, list) or not items:
            return 0
        snapshot_items = list(items)
    done_keys = set()
    flushed = 0
    for entry in snapshot_items:
        role_id = entry.get("role_id") if isinstance(entry, dict) else None
        worker_id = entry.get("worker_id") if isinstance(entry, dict) else None
        msg_id = entry.get("message_id") if isinstance(entry, dict) else None
        key = (role_id, worker_id, msg_id)
        if not role_id or not worker_id or not msg_id:
            done_keys.add(key)
            continue
        try:
            assign_worker(role_id, worker_id, msg_id, cfg=cfg, allow_queue=False)
            done_keys.add(key)
            flushed += 1
        except CoordinationError as exc:
            if str(exc) in {"IMMUTABLE", "CONFLICT", "INVALID"}:
                done_keys.add(key)
    if done_keys:
        with _registry_lock(cfg["state_dir"]):
            try:
                latest = json.loads(path.read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001 - an unreadable or malformed record reads as absent
                latest = None
            if isinstance(latest, list):
                next_items = [
                    e for e in latest
                    if (e.get("role_id"), e.get("worker_id"), e.get("message_id")) not in done_keys
                ]
                _atomic_write_private(path, json.dumps(next_items, indent=2) + "\n")
    return flushed


def enroll_role(request, *, cfg=None):
    explicit_cfg = cfg
    cfg = cfg or config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    role_id = _safe_token(request.get("role_id"))
    owner = request.get("owner")
    if isinstance(owner, str):
        owner = {**cfg["identity"], "agent": _safe_token(owner)}
    elif isinstance(owner, dict):
        owner = {
            "host": _safe_token(owner.get("host") or cfg["identity"]["host"]),
            "server": _safe_token(owner.get("server") or cfg["identity"]["server"]),
            "agent": _safe_token(owner.get("agent")),
        }
    else:
        raise CoordinationError("INVALID_OWNER")
    payload = {
        "role_id": role_id,
        "owner": owner,
        "controller": bool(request.get("controller", False)),
        "wake": bool(request.get("wake", False)),
        "controlled_pilot": bool(request.get("controlled_pilot", False)),
        "resource_free": bool(request.get("resource_free", False)),
        "bindings": request.get("bindings", []),
        "successors": request.get("successors", []),
    }
    result = call("role enroll", payload, cfg=cfg)
    result["worker_rebind"] = rebind_chain_workers(
        role_id, os.environ.get("PASEO_AGENT_ID"), cfg=explicit_cfg,
    )
    return result


def _list_chain_agents(home):
    result = subprocess.run(
        ["paseo", "--home", str(home), "--json", "agent", "ls", "-g"],
        capture_output=True, text=True, check=True, timeout=30,
    )
    return json.loads(result.stdout)


def _read_disk_agent_labels(home, agent_id):
    """Fallback for Paseo builds whose `agent ls -g` omits labels: read `$PASEO_HOME/agents/*/<id>.json` symlink-safely."""
    if not home:
        return {}
    agents_dir = Path(home) / "agents"
    try:
        if agents_dir.is_symlink() or not agents_dir.is_dir():
            return {}
        base = agents_dir.resolve()
        for child in agents_dir.iterdir():
            if child.is_symlink() or not child.is_dir():
                continue
            cand = child / f"{agent_id}.json"
            if cand.is_symlink() or not cand.is_file():
                continue
            resolved = cand.resolve()
            if not resolved.is_relative_to(base):
                continue
            data = json.loads(resolved.read_text(encoding="utf-8"))
            raw = data.get("labels", data.get("Labels")) if isinstance(data, dict) else None
            if isinstance(raw, dict):
                return raw
    except (OSError, ValueError):
        return {}
    return {}


def _is_recent_launch(row, *, window_s=15.0):
    """True if row carries an ISO `created` timestamp within `window_s` seconds of now."""
    raw = row.get("created", row.get("createdAt", row.get("CreatedAt")))
    if not isinstance(raw, str) or not raw:
        return False
    try:
        from datetime import datetime, timezone
        ts = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - ts).total_seconds()
        return -5.0 <= age < window_s
    except ValueError:
        return False


def _live_agent_labels(rows, uuid_re, *, home=None):
    """Use the non-archived Paseo listing (with disk-label fallback) and exclude terminal rows."""
    live = {}
    recent = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        agent = row.get("id", row.get("Id"))
        labels = row.get("labels", row.get("Labels"))
        status = row.get("status", row.get("Status"))
        if not (isinstance(agent, str) and uuid_re.fullmatch(agent)
                and isinstance(status, str) and status.lower() not in {"", "closed", "error", "archived"}
                and row.get("archived", row.get("Archived", False)) is False):
            continue
        if not isinstance(labels, dict) or not labels:
            labels = _read_disk_agent_labels(home, agent)
        if not isinstance(labels, dict) or labels.get("ade.retired"):
            continue
        live[agent] = labels
        if _is_recent_launch(row):
            recent.add(agent)
    return live, recent


def _pending_rebind_ids(cfg, role_id):
    """Retain IDs already printed in enrolled workers' dispatch footers."""
    path = _pending_assignments_path(cfg)
    if not _verify_private_regular_file(path):
        return {}
    with _registry_lock(cfg["state_dir"]):
        if not _verify_private_regular_file(path):
            return {}
        rows = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rows, list):
        raise CoordinationError("INVALID_PENDING_ASSIGNMENTS")
    pending = {}
    for row in rows:
        if not isinstance(row, dict):
            raise CoordinationError("INVALID_PENDING_ASSIGNMENTS")
        worker = _safe_token(row.get("worker_id"))
        key = (row.get("role_id") == role_id, _safe_token(row.get("message_id")))
        pending.setdefault(worker, set()).add(key)
    return pending


def rebind_chain_workers(role_id, actor, *, cfg=None, state_dir=None, home=None, list_agents=None):
    """Backfill missing producers after enrollment or a committed local handoff."""
    result = {"bound": [], "skipped": {}, "warnings": []}
    succession = _sibling("ade_lead_succession")
    home = home or succession.default_home()
    try:
        cfg = cfg or config()
        if not cfg or not actor:
            raise CoordinationError("CURRENT_OWNER_REQUIRED")
        current = snapshot(role_id, cfg=cfg)["record"]
        if current["owner"] != {**cfg["identity"], "agent": actor}:
            raise CoordinationError("CURRENT_OWNER_REQUIRED")
        epoch = current["ownership_epoch"]
        static = (config(include_registry=False) or cfg)["assignments"]
    except (CoordinationError, KeyError, TypeError):
        result["warnings"].append("Cannot verify active local role owner or static policy")
        return result
    try:
        if succession.successor_of(actor, state_dir, home):
            raise succession.SuccessionError("Owner has already handed off")
        lineage = succession.lineage(actor, state_dir, home)
    except succession.SuccessionError:
        result["warnings"].append("Cannot verify active lead succession")
        return result
    try:
        rows = list_agents() if list_agents is not None else _list_chain_agents(home)
        if not isinstance(rows, list):
            raise ValueError("Expected agent list")
        live, recent = _live_agent_labels(rows, succession.UUID_RE, home=home)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        result["warnings"].append("Cannot list live Paseo agents")
        return result
    if actor not in live:
        result["warnings"].append("Role owner is absent from the live Paseo listing")
        return result
    try:
        pending = _pending_rebind_ids(cfg, role_id)
    except (OSError, ValueError):
        result["warnings"].append("Cannot read pending producer assignments")
        return result
    skipped = result["skipped"]
    for worker, labels in sorted(live.items()):
        lead = labels.get("ade.lead")
        if (worker in lineage or not isinstance(lead, str) or lead not in lineage
                or labels.get("ade.box") == "LEAD" or labels.get("ade.role") or labels.get("ade.predecessor")):
            continue
        if labels.get("ade.kind") == "external-review":
            skipped[worker] = "external-review"
            continue
        if worker in static:
            skipped[worker] = ("static" if static[worker].get("recipient_role") == role_id
                               else "static-other-role")
            continue
        known = cfg["assignments"].get(worker)
        if known and known.get("recipient_role") != role_id:
            skipped[worker] = "assigned-to-other-role"
            continue
        try:
            existing = call("assignment get", {
                "role_id": role_id, "worker_id": worker, "include_revoked": True,
            }, cfg=cfg)
            if existing is not None:
                skipped[worker] = "revoked" if existing["record"].get("revoked") else "already-assigned"
                continue
            pending = _pending_rebind_ids(cfg, role_id)
            queued = pending.get(worker, set())
            if not queued and lead == actor and worker in recent:
                skipped[worker] = "launch-in-flight"
                continue
            if len(queued) > 1 or any(not same_role for same_role, _ in queued):
                skipped[worker] = "conflicting-pending-assignment"
                continue
            message_id = next(iter(queued))[1] if queued else str(uuid.uuid5(
                uuid.NAMESPACE_URL, f"ade-coord/chain-worker/{cfg['generation']}/{role_id}/{worker}"
            ))
            assign_worker(role_id, worker, message_id, cfg=cfg, expected_owner=actor,
                          expected_epoch=epoch)
            result["bound"].append(worker)
        except CoordinationError as exc:
            if str(exc) in {"CONFLICT", "IMMUTABLE"}:
                skipped[worker] = str(exc)
                continue
            result["warnings"].append(f"Could not verify or bind producer for {worker}")
            break
        except (KeyError, TypeError, OSError, ValueError):
            result["warnings"].append(f"Invalid broker or pending-assignment state for producer {worker}")
            break
    return result


def update_role_policy(request, *, cfg=None):
    explicit_cfg = cfg
    cfg = cfg or config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    static_cfg = config(include_registry=False) if explicit_cfg is None else explicit_cfg
    role_id = _safe_token(request.get("role_id"))
    current = snapshot(role_id, cfg=cfg)
    owner = current["record"]["owner"]
    if owner["host"] != cfg["identity"]["host"] or owner["server"] != cfg["identity"]["server"]:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    actor = os.environ.get("PASEO_AGENT_ID")
    if actor and owner["agent"] != actor:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    patch = {k: v for k, v in request.items() if k in {"controller", "wake", "controlled_pilot", "resource_free", "bindings", "successors"}}
    if isinstance(static_cfg.get("roles"), dict) and role_id in static_cfg["roles"]:
        for protected in ("controller", "wake", "controlled_pilot", "resource_free", "successors"):
            if protected in patch:
                raise CoordinationError("STATIC_POLICY_IMMUTABLE")
    return call("role update-policy", {"snapshot": current, **patch}, cfg=cfg)


def assign_worker(
    role_id, worker_id, message_id=None, *, cfg=None, allow_queue=False, expected_owner=None, new_round=False,
    expected_epoch=None,
):
    cfg = cfg or config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    _safe_token(role_id)
    _safe_token(worker_id)
    if type(new_round) is not bool or (new_round and allow_queue):
        raise CoordinationError("INVALID")
    msg_id = _safe_token(message_id or str(uuid.uuid4()))
    try:
        current = snapshot(role_id, cfg=cfg)
        owner = current["record"]["owner"]
        if owner["host"] != cfg["identity"]["host"] or owner["server"] != cfg["identity"]["server"]:
            raise CoordinationError("REMOTE_OWNER_REQUIRES_REMOTE_ASSIGNMENT")
        actor = expected_owner or os.environ.get("PASEO_AGENT_ID")
        if (actor or new_round) and owner["agent"] != actor:
            raise CoordinationError("CURRENT_OWNER_REQUIRED")
        if expected_epoch is not None and current["record"]["ownership_epoch"] != expected_epoch:
            raise CoordinationError("STALE_OWNER_EPOCH")
        request = {"snapshot": current, "worker_id": worker_id, "message_id": msg_id}
        if new_round:
            request.update(new_round=True, actor=actor)
        return call("role assign-worker", request, cfg=cfg)
    except CoordinationError as exc:
        transient = {"UNKNOWN", "UNKNOWN_COORDINATION_OUTCOME", "MANAGED_BOUNDARY_UNAVAILABLE", "CREDENTIAL_MISSING"}
        if allow_queue and str(exc) in transient:
            return queue_pending_assignment(cfg, role_id, worker_id, msg_id)
        raise


def bind_resources(role_id, claim_id, resources, *, cfg=None, revoked=False):
    cfg = cfg or config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    _safe_token(role_id)
    _safe_token(claim_id)
    current = snapshot(role_id, cfg=cfg)
    owner = current["record"]["owner"]
    if owner["host"] != cfg["identity"]["host"] or owner["server"] != cfg["identity"]["server"]:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    actor = os.environ.get("PASEO_AGENT_ID")
    if actor and owner["agent"] != actor:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    return call(
        "role bind-resources",
        {"snapshot": current, "claim_id": claim_id, "resources": list(resources), "revoked": bool(revoked)},
        cfg=cfg,
    )


def _resolve_local_role_snapshot(request, cfg):
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    actor = os.environ.get("PASEO_AGENT_ID", "")
    role_id = request.get("role_id") or os.environ.get("ADE_COORD_ROLE") or (role_for(actor, cfg=cfg) if actor else None)
    if not role_id:
        raise CoordinationError("ROLE_ID_REQUIRED")
    current = snapshot(_safe_token(role_id), cfg=cfg)
    owner = current["record"]["owner"]
    if owner["host"] != cfg["identity"]["host"] or owner["server"] != cfg["identity"]["server"]:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    if actor and owner["agent"] != actor:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    return role_id, current


def _remote_assignment_entry(role_id, worker_id, cfg, *, message_id=None):
    if not worker_id:
        return None
    request = {"role_id": role_id, "worker_id": worker_id}
    if message_id is not None:
        request["message_id"] = message_id
    remote = call("assignment get", request, cfg=cfg)
    if isinstance(remote, dict) and isinstance(remote.get("record"), dict) and not remote["record"].get("revoked"):
        rec = remote["record"]
        if rec.get("recipient_role") != role_id or (message_id is not None and rec.get("message_id") != message_id):
            return None
        return {
            "recipient_role": rec["recipient_role"],
            "message_id": rec["message_id"],
            "assignment_revision": remote.get("revision"),
            "ownership_epoch": rec.get("ownership_epoch"),
        }
    return None


def _validate_report_or_fetch_assignment(report, role_id, cfg):
    try:
        validate_assignment(report, cfg)
    except CoordinationError:
        sender = report.get("payload", {}).get("sender")
        static_cfg = config(include_registry=False)
        if sender in (static_cfg or {}).get("assignments", {}):
            raise
        entry = _remote_assignment_entry(role_id, sender, cfg, message_id=report["message_id"])
        if not entry:
            raise
        validate_assignment(report, {**cfg, "assignments": {**cfg["assignments"], sender: entry}})


def inbox_pull(request, *, cfg=None):
    cfg = cfg or config()
    role_id, current = _resolve_local_role_snapshot(request, cfg)
    auth = authority(current)
    res = call(
        "inbox pull",
        {"snapshot": current, "authority": auth, "limit": request.get("limit"), "dry_run": bool(request.get("dry_run"))},
        cfg=cfg,
    )
    cfg = config() or cfg
    for item in res.get("messages", []):
        _validate_report_or_fetch_assignment(item["record"]["report"], role_id, cfg)
    return {**res, "authority": auth}


def inbox_ack(request, *, cfg=None):
    cfg = cfg or config()
    role_id, current = _resolve_local_role_snapshot(request, cfg)
    msg_id = _safe_token(request.get("message_id"))
    disposition = request.get("disposition") or "processed"
    if not isinstance(disposition, str) or not disposition.strip():
        raise CoordinationError("DISPOSITION_REQUIRED")
    record = call("report status", {"role_id": role_id, "message_id": msg_id}, cfg=cfg)
    if not record:
        raise CoordinationError("REPORT_NOT_FOUND")
    if disposition != "rejected":
        _validate_report_or_fetch_assignment(record["record"]["report"], role_id, cfg)
    return call("inbox ack", {"snapshot": current, "authority": authority(current), "message_id": msg_id, "disposition": disposition}, cfg=cfg)


PEER_MESSAGE_SCHEMA = "ade.peer_message.v1"
PEER_MESSAGE_SCHEMA_VERSION = 1
MAX_PEER_MESSAGE_BODY_BYTES = 64 * 1024
MAX_PEER_MESSAGE_SUBJECT_BYTES = 256
MAX_PEER_RECEIPT_NOTE_BYTES = 512
PEER_DISPOSITIONS = frozenset({"handled", "rejected"})
PEER_DELIVERY_CLASSES = frozenset({1, 2, 3})
_SINGLE_LINE_FORBIDDEN_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")


def _validate_single_line_text(value, max_bytes, code="INVALID"):
    if not isinstance(value, str) or not value.strip() or _SINGLE_LINE_FORBIDDEN_RE.search(value):
        raise CoordinationError(code)
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise CoordinationError(code) from None
    if len(encoded) > max_bytes:
        raise CoordinationError(code)
    return value


def resolve_peer_role(identifier, *, cfg=None, state_dir=None, home=None):
    """Resolve an enrolled destination role ID from a role name, alias, or completed local predecessor.

    Returns None when the host is unenrolled or the identifier is not mapped to an enrolled role.
    Fails closed on corrupt enrollment config or cyclic local handoff chains.
    """
    cfg = config() if cfg is None else cfg
    if not cfg or not isinstance(identifier, str) or not identifier.strip():
        return None
    role = role_for(identifier, cfg=cfg)
    if role is not None:
        return role
    succession = _sibling("ade_lead_succession")
    if succession.UUID_RE.fullmatch(identifier):
        try:
            current_lead = succession.chain(identifier, state_dir, home)[-1]
        except succession.SuccessionError:
            raise CoordinationError("INVALID_LEAD_SUCCESSION") from None
        if current_lead != identifier:
            return role_for(current_lead, cfg=cfg)
    return None


def _resolve_local_peer_owner_snapshot(request, cfg):
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    actor = (os.environ.get("PASEO_AGENT_ID") or "").strip()
    if not actor:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    _safe_token(actor)
    role_id = request.get("role_id") or os.environ.get("ADE_COORD_ROLE") or role_for(actor, cfg=cfg)
    if not role_id:
        raise CoordinationError("ROLE_ID_REQUIRED")
    current = snapshot(_safe_token(role_id), cfg=cfg)
    caller_owner = {**cfg["identity"], "agent": actor}
    if current["record"]["owner"] != caller_owner:
        raise CoordinationError("CURRENT_OWNER_REQUIRED")
    return role_id, current, caller_owner


MAX_PEER_SEND_INTENT_BYTES = 1024 * 1024


def _record_peer_send_intent(cfg, role_id, message_id, msg_digest):
    """Persist metadata-only send intent (no body/subject) before publish so ambiguous outcomes are reconcilable."""
    state_dir = cfg.get("state_dir")
    if not state_dir:
        return
    root = Path(state_dir)
    try:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        path = root / "peer-send-intents.jsonl"
        try:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return
            if st.st_size >= MAX_PEER_SEND_INTENT_BYTES:
                rotated = root / "peer-send-intents.jsonl.1"
                try:
                    os.replace(path, rotated)
                except OSError:
                    pass
        except FileNotFoundError:
            pass
        entry = json.dumps(
            {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "role_id": role_id,
                "message_id": message_id,
                "digest": msg_digest,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, entry)
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def peer_message_send(request, *, cfg=None):
    """Publish a typed durable peer-to-lead message independent of destination session liveness."""
    cfg = cfg or config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    if not isinstance(request, dict):
        raise CoordinationError("INVALID")
    role_id = _safe_token(request.get("role_id"))
    message_id = _safe_token(request.get("message_id") or str(uuid.uuid4()))
    body = request.get("body")
    if not isinstance(body, str) or not body.strip() or "\x00" in body:
        raise CoordinationError("INVALID")
    try:
        body_bytes = body.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise CoordinationError("INVALID") from None
    if len(body_bytes) > MAX_PEER_MESSAGE_BODY_BYTES:
        raise CoordinationError("INVALID")
    delivery_class = 2 if request.get("delivery_class") is None else request.get("delivery_class")
    if type(delivery_class) is not int or delivery_class not in PEER_DELIVERY_CLASSES:
        raise CoordinationError("INVALID")

    env_actor = (os.environ.get("PASEO_AGENT_ID") or "").strip()
    if not env_actor:
        raise CoordinationError("SENDER_AGENT_REQUIRED")
    env_actor = _safe_token(env_actor)
    raw_sender = request.get("sender")
    if raw_sender is None:
        s_agent = env_actor
        sender = {
            "agent": s_agent,
            "host": _safe_token(cfg["identity"]["host"]),
            "server": _safe_token(cfg["identity"]["server"]),
        }
        sender_role = role_for(s_agent, cfg=cfg)
        if sender_role is not None:
            sender["role_id"] = sender_role
    elif isinstance(raw_sender, dict):
        if not set(raw_sender).issubset({"agent", "host", "server", "role_id"}):
            raise CoordinationError("INVALID")
        s_agent = _safe_token(raw_sender.get("agent") or env_actor)
        if s_agent != env_actor:
            raise CoordinationError("SENDER_MISMATCH")
        s_host = _safe_token(raw_sender.get("host") or cfg["identity"]["host"])
        s_server = _safe_token(raw_sender.get("server") or cfg["identity"]["server"])
        if s_host != cfg["identity"]["host"] or s_server != cfg["identity"]["server"]:
            raise CoordinationError("SENDER_IDENTITY_MISMATCH")
        sender = {"agent": s_agent, "host": s_host, "server": s_server}
        if raw_sender.get("role_id") is not None:
            s_role = _safe_token(raw_sender["role_id"])
            if role_for(s_agent, cfg=cfg) != s_role:
                raise CoordinationError("SENDER_ROLE_MISMATCH")
            sender["role_id"] = s_role
    else:
        raise CoordinationError("INVALID")

    message = {
        "schema": PEER_MESSAGE_SCHEMA,
        "schema_version": PEER_MESSAGE_SCHEMA_VERSION,
        "kind": "peer_message",
        "role_id": role_id,
        "message_id": message_id,
        "sender": sender,
        "body": body,
        "delivery_class": delivery_class,
    }
    if request.get("subject") is not None:
        message["subject"] = _validate_single_line_text(request["subject"], MAX_PEER_MESSAGE_SUBJECT_BYTES)
    if request.get("reply_to") is not None:
        raw_reply = request["reply_to"]
        if not isinstance(raw_reply, dict) or not set(raw_reply).issubset({"role_id", "agent", "server"}):
            raise CoordinationError("INVALID")
        reply_to = {
            k: _safe_token(raw_reply[k])
            for k in ("role_id", "agent", "server")
            if raw_reply.get(k) is not None
        }
        if not reply_to:
            raise CoordinationError("INVALID")
        message["reply_to"] = reply_to

    msg_digest = hashlib.sha256(
        json.dumps(message, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    # Persist metadata-only send intent BEFORE publish so any ambiguous outcome exposes a reconcilable ID.
    _record_peer_send_intent(cfg, role_id, message_id, msg_digest)
    try:
        res = call("peer-message send", {"message": message}, cfg=cfg)
    except CoordinationError as exc:
        raise CoordinationError(str(exc), role_id=role_id, message_id=message_id) from None
    return {
        "status": res.get("status", "broker-accepted"),
        "accepted": bool(res.get("accepted", True)),
        "handled": bool(res.get("handled", False)),
        "duplicate": bool(res.get("duplicate", False)),
        "role_id": res["role_id"],
        "message_id": res["message_id"],
        "revision": res["revision"],
        "digest": res["digest"],
    }


def peer_message_status(request, *, cfg=None):
    """Query durable peer-message acceptance vs handled status (metadata only, no payload)."""
    cfg = cfg or config()
    if not cfg:
        raise CoordinationError("ENROLLMENT_REQUIRED")
    if not isinstance(request, dict):
        raise CoordinationError("INVALID")
    role_id = _safe_token(request.get("role_id"))
    message_id = _safe_token(request.get("message_id"))
    return call("peer-message status", {"role_id": role_id, "message_id": message_id}, cfg=cfg)


def peer_message_pull(request, *, cfg=None):
    """Pull bounded retained unhandled peer messages under verified current local role ownership."""
    cfg = cfg or config()
    if not isinstance(request, dict):
        raise CoordinationError("INVALID")
    limit = request.get("limit")
    if limit is not None and (type(limit) is not int or limit <= 0 or limit > 100):
        raise CoordinationError("INVALID")
    max_bytes = request.get("max_bytes")
    if max_bytes is not None and (type(max_bytes) is not int or max_bytes <= 0 or max_bytes > 4 * 1024 * 1024):
        raise CoordinationError("INVALID")
    after_seq = request.get("after_seq")
    if after_seq is not None and (type(after_seq) is not int or after_seq < 0):
        raise CoordinationError("INVALID")
    _, current, caller_owner = _resolve_local_peer_owner_snapshot(request, cfg)
    auth = authority(current)
    payload = {
        "snapshot": current,
        "authority": auth,
        "caller_owner": caller_owner,
        "limit": limit,
        "dry_run": bool(request.get("dry_run")),
    }
    if max_bytes is not None:
        payload["max_bytes"] = max_bytes
    if after_seq is not None:
        payload["after_seq"] = after_seq
    return call("peer-message pull", payload, cfg=cfg)


def peer_message_ack(request, *, cfg=None):
    """Explicitly mark a peer message handled (or rejected) under verified current local ownership."""
    cfg = cfg or config()
    if not isinstance(request, dict):
        raise CoordinationError("INVALID")
    _, current, caller_owner = _resolve_local_peer_owner_snapshot(request, cfg)
    msg_id = _safe_token(request.get("message_id"))
    disposition = "handled" if request.get("disposition") is None else request.get("disposition")
    if not isinstance(disposition, str) or disposition not in PEER_DISPOSITIONS:
        raise CoordinationError("INVALID")
    payload = {
        "snapshot": current,
        "authority": authority(current),
        "caller_owner": caller_owner,
        "message_id": msg_id,
        "disposition": disposition,
    }
    if request.get("note") is not None:
        payload["note"] = _validate_single_line_text(request["note"], MAX_PEER_RECEIPT_NOTE_BYTES)
    return call("peer-message ack", payload, cfg=cfg)
