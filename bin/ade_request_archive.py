"""Request or sweep clean non-forced Paseo agent archives for finishing sessions (2026-11-23).

A running Paseo agent cannot archive itself and `/quit` in a Paseo composer is plain text.
A finishing session runs `bin/ade-request-archive` right before ending its turn: it validates
its own Paseo UUID, refuses if it holds the standing load-watcher role, resolves a live archiver
target (explicit `--to`, owning lead via `--lead` / `ade.lead` / `ParentAgentId` followed through
`ade_lead_succession.effective_lead`, standing watcher from `load-watch watcher show --json`, or
`supervisor/lead`), checks `Archived: false` on the target (fail closed), atomically records the
request (`0o600`, `schema_version: 1`), and sends an archive request via `paseo send --json --no-wait --behavior queue`.

The target lead or standing watcher fulfills pending requests with `bin/ade-request-archive sweep`
(observe-only unless `--apply`), guarding against `getpaseo/paseo#9668` (`paseo ls -g --json` exact
ID presence), checking `Status` in (`idle`, `closed`), `Archived: false`, and `PendingPermissions == []`,
running `paseo agent archive <id> --json` without `--force`, verifying `Archived: true` readback, and
atomically updating the request record to `status: "archived"`.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sqlite3
from contextlib import closing
import subprocess
import sys
import tempfile
from typing import Any, Callable
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ade_claims  # noqa: E402
import ade_coord  # noqa: E402
import ade_empty_workspace as empty_ws  # noqa: E402
import ade_lead_succession as succ  # noqa: E402

SCHEMA_VERSION = 1
UUID_RE = succ.UUID_RE
MAX_RECORD_BYTES = 262144
MAX_REASON_CHARS = 500
TAIL_LIMIT = 512

ARCHIVE_REQUEST_DIR_ENV = "ADE_ARCHIVE_REQUEST_DIR"
LW_STATE_DIR_ENV = "LW_STATE_DIR"
SUPERVISOR_STATE_ENV = "ADE_SUPERVISOR_STATE_DIR"
WORKER_RUN_STATE_ENV = "ADE_WORKER_RUN_STATE"
HERDR_PANE_ENV = "HERDR_PANE_ID"
HERDR_BIN_ENV = "ADE_HERDR_BIN"
HERDR_TERMINAL_LABEL = "ade.herdr-terminal"
DEFAULT_ARCHIVE_REQUEST_REL = Path(".local/state/djbclark-ade/archive-requests")
DEFAULT_LW_STATE_REL = Path(".local/state/load-watch")
DEFAULT_SUPERVISOR_STATE_REL = Path(".local/state/djbclark-ade/supervisor")
DEFAULT_WORKER_RUN_STATE_REL = Path(".local/state/djbclark-ade/worker-run")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_REFUSED = 4

SWEEP_ARCHIVEABLE_STATUSES = frozenset({"idle", "closed"})
ACTIVE_HERDR_STATUSES = frozenset({"idle", "running", "initializing"})


class ArchiveRequestError(RuntimeError):
    """Operational error (Paseo failure, send failure, I/O error)."""


class ArchiveRequestUsageError(ArchiveRequestError):
    """Invalid CLI arguments or malformed caller/target UUID."""


class ArchiveRequestRefused(ArchiveRequestError):
    """Fail-closed policy refusal (standing watcher, self-target, archived target, no target)."""


class AgentNotFoundError(LookupError):
    """Paseo reported the requested agent ID does not exist."""


class PaseoUnavailableError(ArchiveRequestError):
    """Paseo CLI failed, timed out, or returned unreadable output."""


def default_request_dir(env: dict[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    raw = e.get(ARCHIVE_REQUEST_DIR_ENV)
    return Path(raw) if raw else Path.home() / DEFAULT_ARCHIVE_REQUEST_REL


def default_lw_state_dir(env: dict[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    raw = e.get(LW_STATE_DIR_ENV)
    return Path(raw) if raw else Path.home() / DEFAULT_LW_STATE_REL


def default_supervisor_state_dir(env: dict[str, str] | None = None) -> Path:
    e = os.environ if env is None else env
    raw = e.get(SUPERVISOR_STATE_ENV)
    return Path(raw) if raw else Path.home() / DEFAULT_SUPERVISOR_STATE_REL


def default_worker_run_state_dir(env: dict[str, str] | None = None) -> Path:
    from_env = (env.get(WORKER_RUN_STATE_ENV) or "") if env is not None else ""
    raw = (from_env or os.environ.get(WORKER_RUN_STATE_ENV) or "").strip()
    return Path(raw) if raw else Path.home() / DEFAULT_WORKER_RUN_STATE_REL


def default_load_watch_bin() -> Path:
    return Path(__file__).resolve().with_name("load-watch")


def validate_uuid(raw: str | None, label: str = "agent id") -> str:
    """Return canonical lowercase UUID or raise ArchiveRequestUsageError."""
    if not isinstance(raw, str):
        raise ArchiveRequestUsageError(f"{label} is missing")
    val = raw.strip()
    if not val or not UUID_RE.fullmatch(val):
        raise ArchiveRequestUsageError(f"{label} must be a canonical lowercase UUID, got {val!r}")
    return val


def sanitize_reason(reason: str | None) -> str:
    """Single-line printable bounded reason string."""
    if not reason:
        return "session finished"
    cleaned = "".join(c if c.isprintable() and c not in "\r\n\t" else " " for c in str(reason))
    collapsed = " ".join(cleaned.split())
    if not collapsed:
        return "session finished"
    return collapsed[:MAX_REASON_CHARS]


def bounded_text(text: Any, limit: int = TAIL_LIMIT) -> str:
    raw = "".join(c if c.isprintable() or c in "\n\t" else "?" for c in str(text or ""))
    raw = raw.strip()
    if len(raw) <= limit:
        return raw
    return "..." + raw[-(limit - 3):]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_regular_bytes(path: Path, max_bytes: int = MAX_RECORD_BYTES) -> bytes | None:
    """Read a small regular file owned by euid and not group/world-writable without following symlinks."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o022):
                return None
            raw = os.read(fd, max_bytes + 1)
        finally:
            os.close(fd)
    except OSError:
        return None
    if len(raw) > max_bytes:
        return None
    return raw


def read_regular_json(path: Path, max_bytes: int = MAX_RECORD_BYTES) -> dict[str, Any] | None:
    raw = read_regular_bytes(path, max_bytes=max_bytes)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def coordination_config():
    marker = Path(os.environ.get("ADE_COORD_ENROLLMENT_MARKER")
                  or Path.home() / ".local/state/ade-coord/enrollment.json")
    if os.path.lexists(marker):
        if not ade_coord._verify_private_regular_file(marker):
            raise ValueError("enrollment marker unreadable")
        marker_data = read_regular_json(marker)
        if not marker_data or not isinstance(marker_data.get("config"), str) or not marker_data["config"]:
            raise ValueError("enrollment marker invalid")
    cfg = ade_coord.config()
    if cfg is None and any(os.path.lexists(path) for path in (
        marker, marker.with_name("enrolled_registry.json"),
    )):
        raise ValueError("enrollment configuration unavailable")
    return cfg


def archive_claim_lock():
    """Serialize the final empty-workspace check and archive with local claim writers."""
    return ade_claims._claims_lock()


def active_archive_claims():
    """Read local claims, retaining enrolled projections regardless of expiry or local state."""
    directory = ade_claims.claims_dir()
    try:
        entries = list(directory.iterdir())
    except FileNotFoundError:
        if os.path.lexists(directory):
            raise ValueError("claims directory cannot be read") from None
        return []
    except OSError as exc:
        raise ValueError(f"claims directory {directory} cannot be read") from exc
    claims = []
    for path in entries:
        if path.suffix != ".json" or path.name.startswith("."):
            continue
        claim = read_regular_json(path)
        if not claim:
            raise ValueError(f"unreadable claim: {path.name}")
        claim = ade_claims._sanitize(claim, path.stem)
        if "coordination" in claim or ade_claims.claim_state_active(claim):
            claims.append(claim)
    return claims


def workspace_claim_reason(cwd):
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        return "workspace cwd unknown"
    try:
        claims = active_archive_claims()
        resources = [claim.get("path") for claim in claims]
        cfg = coordination_config()
        if cfg:
            resources.extend(p for binding in cfg["claims"].values() for p in binding["resources"])
        root = Path(cwd).resolve()
        for resource in resources:
            if not isinstance(resource, str) or not os.path.isabs(resource):
                return "claim path unknown"
            other = Path(resource).resolve()
            if root.is_relative_to(other) or other.is_relative_to(root):
                return "active or enrolled claim on workspace cwd"
    except (OSError, ValueError, RuntimeError, TypeError, KeyError):
        return "claim or coordination registry unreadable"
    return None


def _archive_db(path):
    if not ade_coord._verify_private_regular_file(path):
        raise ValueError("coordination database unavailable")
    return closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=3))


def _processed_report(cfg, db, agent, role, message_id):
    row = db.execute(
        "SELECT record FROM intake WHERE role=? AND id=? AND stage='processed'", (role, message_id)
    ).fetchone()
    if row is None:
        return False
    receipt = json.loads(row[0])
    rec = receipt["record"]
    if (type(receipt["revision"]) is not int or receipt["revision"] <= 0
            or rec["generation"] != cfg["generation"] or rec["role_id"] != role
            or rec["message_id"] != message_id or rec["stage"] != "processed"
            or rec["disposition"] != "processed"):
        return False
    report = ade_coord.call("report status", {"role_id": role, "message_id": message_id}, cfg=cfg)
    return bool(report and report["record"]["report"]["payload"]["sender"] == agent
                and report["record"]["report"]["message_id"] == message_id
                and report["record"]["report"]["role_id"] == role)


def _role_transition_proven(record, agent):
    epoch = record["ownership_epoch"]
    owner = record["owner"]["agent"]
    if record["state"] == "retired":
        proof, prior_epoch = record.get("retirement"), epoch
    elif record["state"] == "active" and owner != agent:
        handoff = record.get("handoff") or {}
        proofs = (handoff.get("quiescence"), record.get("recovery"))
        return any(p and p.get("prior_epoch") == epoch - 1 and p["prior_owner"]["agent"] == agent
                   and p.get("operations_reconciled") is True and p.get("processes_stopped") is True
                   and p.get("jobs_stopped") is True for p in proofs)
    else:
        return False
    return bool(proof and proof["prior_owner"]["agent"] == agent and proof["prior_epoch"] == prior_epoch
                and proof.get("operations_reconciled") is True and proof.get("processes_stopped") is True
                and proof.get("jobs_stopped") is True)


def coordination_archive_reason(agent, records=()):
    """Guard native cascades as well as the directly requested archive."""
    try:
        cfg = coordination_config()
        if cfg is None:
            return None
        children: dict[str, set[str]] = {}
        for row in records:
            if not isinstance(row, dict) or row.get("_bad"):
                return "NATS archive cascade membership unknown"
            if row.get("Archived") is True or row.get("archived") is True or row.get("archivedAt"):
                continue
            labels = row.get("Labels", row.get("labels")) or {}
            parent = labels.get("paseo.parent-agent-id") or row.get("parentAgentId")
            if parent:
                children.setdefault(parent, set()).add(row["id"])
        checked = set()
        pending = [agent]
        while pending:
            aid = pending.pop()
            if aid in checked:
                continue
            checked.add(aid)
            if (reason := _coordinated_agent_reason(aid, cfg)):
                return reason if aid == agent else f"NATS cascade child {aid}: {reason}"
            pending.extend(children.get(aid, []))
        return None
    except (OSError, ValueError, RuntimeError, sqlite3.Error, TypeError, KeyError, AttributeError):
        return "NATS archive state unavailable or corrupt"


def _coordinated_agent_reason(agent, cfg):
    static = ade_coord.config(include_registry=False)
    pending = Path(cfg["state_dir"]) / "pending_assignments.json"
    if ade_coord._verify_private_regular_file(pending):
        rows = json.loads(pending.read_text())
        if not isinstance(rows, list):
            raise ValueError("invalid pending assignments")
        if any(row["worker_id"] == agent for row in rows):
            return "NATS assignment pending publication"

    aliases = set()
    if agent in cfg["aliases"]:
        aliases.add(cfg["aliases"][agent])
    for role, policy in cfg["roles"].items():
        owners = (policy.get("owner"), (policy.get("runtime") or {}).get("owner"))
        if any(owner and owner.get("agent") == agent for owner in owners):
            aliases.add(role)
    assignment = cfg["assignments"].get(agent)
    # A projection can omit retired or revoked bindings. Query the broker before trusting
    # a negative cache lookup, including historic assignments on currently known roles.
    if not aliases:
        alias = ade_coord.call("alias get", {"agent_id": agent, "include_revoked": True}, cfg=cfg)
        if alias is not None:
            aliases.add(alias["record"]["role_id"])
    if assignment is None:
        for role in cfg["roles"]:
            bound = ade_coord.call("assignment get", {"role_id": role, "worker_id": agent,
                                                     "include_revoked": True}, cfg=cfg)
            if bound is not None:
                assignment = bound["record"]
                break
    if not aliases and assignment is None:
        return None

    roles = set(aliases)
    if assignment is not None:
        roles.add(assignment["recipient_role"])
    for role in sorted(roles):
        current = ade_coord.snapshot(role, cfg=cfg, active=False)
        record = current["record"]
        if role in aliases and not _role_transition_proven(record, agent):
            return "NATS role needs handoff transfer, retirement or recovery proof"
        if record["state"] not in ("active", "retired"):
            return "NATS role transition in progress"
        operations = ade_coord.call("shared-operation list", {"role_id": role}, cfg=cfg)
        if not isinstance(operations, list) or any(item["record"]["state"] not in ("SUCCEEDED", "NOT_APPLIED")
                                                   for item in operations):
            return "NATS unresolved shared operation"
    state = Path(cfg["state_dir"])
    wakes = state / "wakes.sqlite"
    if ade_coord._verify_private_regular_file(wakes):
        with _archive_db(wakes) as db:
            if any(db.execute(
                "SELECT 1 FROM wakes WHERE role=? AND (status IS NULL OR status NOT IN ('ACCEPTED','NOT_APPLIED','REARMED_NOT_APPLIED')) LIMIT 1",
                (role,),
            ).fetchone() for role in roles):
                return "NATS unresolved wake"
    with _archive_db(state / "coord.sqlite") as db:
        if db.execute("PRAGMA user_version").fetchone() != (1,):
            raise ValueError("coordination receipt schema unknown")
        if any(db.execute(
            "SELECT 1 FROM outbox WHERE role=? AND (stage IS NULL OR stage!='broker-accepted') LIMIT 1", (role,)
        ).fetchone() for role in roles):
            return "NATS local-buffered outbox"
        if assignment is None:
            # Role transitions prove closure of the runtime, but do not prove processing a report.
            return "NATS role has no exact completion receipt binding"
        # Dynamic enrollments support newer rounds that are not enumerated by assignment get
        # or the local registry. An older processed receipt cannot authorize the current round.
        exact = static["assignments"].get(agent)
        if not exact or exact.get("message_id") != assignment.get("message_id"):
            return "NATS current assignment round cannot be verified"
        role, msg = exact["recipient_role"], exact["message_id"]
        if not _processed_report(cfg, db, agent, role, msg):
            return "NATS durable processed receipt missing"
    return None

def write_atomic_json(path: Path, payload: dict[str, Any], mode: int = 0o600) -> None:
    """Atomically write JSON to `path` with `mode` (default 0o600), refusing a symlink target."""
    if path.is_symlink():
        raise ArchiveRequestError(f"refusing to overwrite symlink: {path}")
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp_name: str | None = None
    fd: int | None = None
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
        os.fchmod(fd, mode)
        fh = os.fdopen(fd, "wb")
        fd = None
        with fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise ArchiveRequestError(f"failed to write {path}: {exc}") from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None and os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def parse_send_status(stdout: str, rc: int) -> str:
    """Extract `.status` from `paseo send --json --no-wait --behavior queue` stdout."""
    try:
        parsed = json.loads(stdout or "")
    except (ValueError, TypeError):
        return "accepted" if rc == 5 else "unknown"
    if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict):
        parsed = parsed["data"]
    if isinstance(parsed, dict):
        st = parsed.get("status")
        if isinstance(st, str) and st:
            return st
    return "accepted" if rc == 5 else "unknown"


def parse_error_code(*streams: str) -> str | None:
    for text in streams:
        s = (text or "").strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            err = obj.get("error")
            if isinstance(err, dict) and isinstance(err.get("code"), str) and err["code"]:
                return err["code"]
            if isinstance(obj.get("code"), str) and obj["code"]:
                return obj["code"]
    return None


def build_archive_message(self_id: str, request_id: str, reason: str, record_path: Path) -> str:
    """Build the archive request prompt sent to the target archiver."""
    return (
        f"Archive request ({request_id}) from {self_id} (reason: {reason}): "
        f"this session is finishing and ending its turn to go idle. "
        f"Once `paseo agent inspect {self_id} --json` reads `Status == \"idle\"` (or `\"closed\"`) "
        f"and `PendingPermissions == []`, please archive {self_id} without `--force` "
        f"via `~/src/djbclark-ade/bin/ade-request-archive sweep --apply` "
        f"to apply the archive checks, verify `Archived: true`, and mark `{record_path}` fulfilled.\n"
        f"Please reply: ack {self_id} {request_id}"
    )


class ArchiveRequestService:
    """Core logic for requesting and sweeping clean non-forced Paseo agent archives."""

    def __init__(
        self,
        *,
        state_dir: Path | None = None,
        paseo_home: Path | None = None,
        self_session_state: Path | None = None,
        lw_state_dir: Path | None = None,
        supervisor_state_dir: Path | None = None,
        paseo_bin: str = "paseo",
        herdr_bin: str | None = None,
        load_watch_bin: Path | str | None = None,
        env: dict[str, str] | None = None,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        clock: Callable[[], str] | None = None,
        uuid_factory: Callable[[], str] | None = None,
    ) -> None:
        self.env = dict(os.environ if env is None else env)
        self.state_dir = (state_dir or default_request_dir(self.env)).expanduser().resolve()
        self.home = (paseo_home or succ.default_home(self.env)).expanduser().resolve()
        self.self_session_state = (
            (self_session_state or succ.default_state_dir(self.env)).expanduser().resolve()
        )
        self.lw_state_dir = (lw_state_dir or default_lw_state_dir(self.env)).expanduser().resolve()
        self.supervisor_state_dir = (
            (supervisor_state_dir or default_supervisor_state_dir(self.env)).expanduser().resolve()
        )
        self.paseo_bin = paseo_bin
        self.herdr_bin = herdr_bin or (self.env.get(HERDR_BIN_ENV) or "").strip() or "herdr"
        self.load_watch_bin = (
            Path(load_watch_bin) if load_watch_bin is not None else default_load_watch_bin()
        )
        self.runner = runner or subprocess.run
        self.clock = clock or utc_now
        self.uuid_factory = uuid_factory or (lambda: str(uuid.uuid4()))

    def _paseo_env(self) -> dict[str, str]:
        e = dict(self.env)
        e["PASEO_HOME"] = str(self.home)
        return e

    def _run_cmd(
        self,
        argv: list[str],
        *,
        env: dict[str, str],
        timeout: int = 30,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return self.runner(
                argv,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise PaseoUnavailableError(f"command timed out: {argv[0]}") from exc
        except OSError as exc:
            raise PaseoUnavailableError(f"command failed to execute ({argv[0]}): {exc}") from exc

    def inspect_agent(self, agent_id: str) -> dict[str, Any]:
        """Run `paseo agent inspect <id> --json`; raise AgentNotFoundError or PaseoUnavailableError."""
        aid = validate_uuid(agent_id, "agent id")
        proc = self._run_cmd(
            [self.paseo_bin, "agent", "inspect", aid, "--json"],
            env=self._paseo_env(),
            timeout=30,
        )
        if proc.returncode != 0:
            code = (parse_error_code(proc.stderr, proc.stdout) or "").upper()
            combined = (proc.stderr + "\n" + proc.stdout).lower()
            if code == "AGENT_NOT_FOUND" or "not found" in combined or "no agent" in combined:
                raise AgentNotFoundError(aid)
            detail = bounded_text(proc.stderr or proc.stdout)
            raise PaseoUnavailableError(
                f"paseo agent inspect {aid} exited {proc.returncode}"
                + (f": {detail}" if detail else "")
            )
        try:
            data = json.loads(proc.stdout or "")
        except ValueError as exc:
            raise PaseoUnavailableError(f"paseo agent inspect {aid} returned invalid JSON") from exc
        if not isinstance(data, dict) or data.get("Id") != aid:
            raise PaseoUnavailableError(f"paseo agent inspect {aid} returned mismatched identity")
        return data

    def list_live_agents(self) -> list[dict[str, Any]]:
        """Return exact live agent rows (no `-a`: guards against paseo#9668)."""
        proc = self._run_cmd(
            [self.paseo_bin, "ls", "-g", "--json"],
            env=self._paseo_env(),
            timeout=30,
        )
        if proc.returncode != 0:
            detail = bounded_text(proc.stderr or proc.stdout)
            raise PaseoUnavailableError(
                f"paseo ls -g --json exited {proc.returncode}"
                + (f": {detail}" if detail else "")
            )
        try:
            rows = json.loads(proc.stdout or "")
        except ValueError as exc:
            raise PaseoUnavailableError("paseo ls -g --json returned invalid JSON") from exc
        if not isinstance(rows, list):
            raise PaseoUnavailableError("paseo ls -g --json did not return a list")
        if any(not isinstance(row, dict) or not isinstance(row.get("id"), str) for row in rows):
            raise PaseoUnavailableError("paseo ls -g --json returned a malformed agent row")
        return rows

    def list_live_agent_ids(self) -> set[str]:
        return {row["id"] for row in self.list_live_agents()}

    def _coordination_records(self, live_rows):
        yield from live_rows
        for path in (self.home / "agents").glob("*/*.json"):
            yield read_regular_json(path)

    def _agent_workspace_id(
        self,
        agent_id: str,
        *,
        info: dict[str, Any] | None = None,
        live_row: dict[str, Any] | None = None,
    ) -> str | None:
        for source in (live_row, info):
            if not isinstance(source, dict):
                continue
            for key in ("workspaceId", "WorkspaceId"):
                val = source.get(key)
                if isinstance(val, str) and empty_ws.WKS_RE.fullmatch(val):
                    return val
        for path in sorted((self.home / "agents").glob(f"*/{agent_id}.json")):
            rec = read_regular_json(path)
            if isinstance(rec, dict):
                val = rec.get("workspaceId")
                if isinstance(val, str) and empty_ws.WKS_RE.fullmatch(val):
                    return val
            if empty_ws.WKS_RE.fullmatch(path.parent.name):
                return path.parent.name
        return None

    def _maybe_archive_emptied_workspace(
        self,
        wks: str,
        *,
        watcher_ids: set[str],
    ) -> dict[str, Any]:
        """Event trigger (Part C addendum): check a workspace emptied by an agent archive and archive it if safe."""
        def _run_paseo(argv: list[str]) -> tuple[int, str, str]:
            try:
                proc = self._run_cmd(
                    [self.paseo_bin, *argv],
                    env=self._paseo_env(),
                    timeout=30,
                )
                return proc.returncode, proc.stdout or "", proc.stderr or ""
            except PaseoUnavailableError as exc:
                return -1, "", str(exc)

        return empty_ws.try_archive_empty_workspace(
            wks,
            trigger="ade-request-archive:sweep",
            paseo_home=self.home,
            self_session_state=self.self_session_state,
            worker_run_state=default_worker_run_state_dir(self.env),
            run_paseo=_run_paseo,
            watcher_ids=watcher_ids,
            watcher_error=None,
            claim_lock=archive_claim_lock,
            claim_reason=workspace_claim_reason,
            audit_path=empty_ws.empty_archive_log_path(env=self.env),
            env=self.env,
            clock=self.clock,
        )


    def _effective_lead(self, lead_id: str) -> str:
        try:
            resolved = succ.effective_lead(lead_id, state_dir=self.self_session_state, home=self.home)
        except succ.SuccessionError as exc:
            raise ArchiveRequestRefused(f"cyclic lead succession ledger for {lead_id}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - fail closed on coordination errors
            raise ArchiveRequestRefused(f"unable to resolve lead succession for {lead_id}: {exc}") from exc
        if not isinstance(resolved, str) or not UUID_RE.fullmatch(resolved):
            raise ArchiveRequestRefused(f"lead succession returned invalid agent id for {lead_id}")
        return resolved

    def _follow_lead_chain(self, lead_id: str) -> list[str]:
        """Follow completed handoffs (`effective_lead`) and fresh live `ACKNOWLEDGED` hops
        (matching `ade_send_guard._follow`), returning all visited IDs with the current holder last."""
        current = self._effective_lead(lead_id)
        visited = [lead_id]
        if current != lead_id:
            visited.append(current)
        seen = set(visited)
        while True:
            nxt = succ.successor_of(
                current,
                state_dir=self.self_session_state,
                home=self.home,
                statuses=succ.ACKNOWLEDGED,
            )
            if nxt is None:
                return visited
            try:
                live = self.inspect_agent(nxt)
            except (AgentNotFoundError, PaseoUnavailableError):
                return visited
            if live.get("Archived") is not False:
                return visited
            end = self._effective_lead(nxt)
            if end != nxt:
                try:
                    end_live = self.inspect_agent(end)
                except (AgentNotFoundError, PaseoUnavailableError):
                    return visited
                if end_live.get("Archived") is not False:
                    return visited
            if nxt in seen or end in seen:
                raise ArchiveRequestRefused(f"cyclic lead succession ledger for {lead_id}")
            visited.append(nxt)
            if end != nxt:
                visited.append(end)
            seen.update((nxt, end))
            current = end

    def _follow_lead(self, lead_id: str) -> str:
        return self._follow_lead_chain(lead_id)[-1]

    def read_ade_lead_label(self, agent_id: str) -> str | None:
        """Read `labels['ade.lead']` from `${PASEO_HOME}/agents/*/<agent_id>.json`."""
        agents_root = self.home / "agents"
        if not agents_root.is_dir():
            return None
        for path in sorted(agents_root.glob(f"*/{agent_id}.json")):
            data = read_regular_json(path)
            if not data:
                continue
            labels = data.get("labels")
            if isinstance(labels, dict):
                val = labels.get("ade.lead")
                if isinstance(val, str) and UUID_RE.fullmatch(val.strip()):
                    return val.strip()
        return None

    def read_watcher_id(self) -> str | None:
        """Resolve the standing watch/unstick Paseo agent ID via `load-watch watcher show --json`,
        failing closed if `$LW_STATE_DIR/watcher.json` exists but is corrupt, unreadable, a symlink,
        or has an invalid Paseo target/home."""
        lw_env = dict(self.env)
        lw_env[LW_STATE_DIR_ENV] = str(self.lw_state_dir)
        watcher_file = self.lw_state_dir / "watcher.json"
        data: dict[str, Any] | None = None
        if self.load_watch_bin and os.access(self.load_watch_bin, os.X_OK):
            proc = self._run_cmd(
                [str(self.load_watch_bin), "watcher", "show", "--json"],
                env=lw_env,
                timeout=30,
            )
            if proc.returncode == 0:
                try:
                    parsed = json.loads(proc.stdout or "")
                except ValueError as exc:
                    raise PaseoUnavailableError("load-watch watcher show --json returned invalid JSON") from exc
                if not isinstance(parsed, dict):
                    raise PaseoUnavailableError("load-watch watcher show --json did not return an object")
                data = parsed
            elif proc.returncode == 1:
                # load-watch exits 1 for missing, retired relay, OR corrupt/unreadable watcher.json.
                # Verify disk state so corrupt/symlinked/malformed watcher.json fails closed.
                if not os.path.lexists(watcher_file):
                    return None
                disk = read_regular_json(watcher_file)
                if disk is None:
                    raise PaseoUnavailableError(
                        f"watcher record exists but is corrupt, unreadable, non-regular, or a symlink: {watcher_file}"
                    )
                if disk.get("channel") != "paseo":
                    return None
                raise PaseoUnavailableError(
                    f"watcher record has channel 'paseo' but invalid or missing target: {watcher_file}"
                )
            else:
                detail = bounded_text(proc.stderr or proc.stdout)
                raise PaseoUnavailableError(
                    f"load-watch watcher show exited {proc.returncode}"
                    + (f": {detail}" if detail else "")
                )
        else:
            if not os.path.lexists(watcher_file):
                return None
            data = read_regular_json(watcher_file)
            if data is None:
                raise PaseoUnavailableError(
                    f"watcher record exists but is corrupt, unreadable, non-regular, or a symlink: {watcher_file}"
                )

        if data.get("channel") != "paseo":
            return None
        target = data.get("target")
        if not isinstance(target, str) or not UUID_RE.fullmatch(target.strip()):
            raise PaseoUnavailableError(f"watcher record has invalid paseo target: {target!r}")
        w_home = data.get("paseo_home")
        if w_home is not None:
            if not isinstance(w_home, str):
                raise PaseoUnavailableError("watcher record has non-string paseo_home")
            if w_home.strip():
                try:
                    resolved_w_home = Path(w_home).expanduser().resolve()
                except (OSError, RuntimeError, ValueError) as exc:
                    raise PaseoUnavailableError(f"watcher record has invalid paseo_home: {exc}") from exc
                if resolved_w_home != self.home:
                    return None
        return target.strip()

    def read_supervisor_lead_id(self) -> str | None:
        """Read first line of `${ADE_SUPERVISOR_STATE_DIR:-~/.local/state/djbclark-ade/supervisor}/lead`."""
        path = self.supervisor_state_dir / "lead"
        raw = read_regular_bytes(path, max_bytes=4096)
        if raw is None:
            return None
        text = raw.decode("utf-8", "replace")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped:
                return stripped if UUID_RE.fullmatch(stripped) else None
        return None

    def _is_standing_watcher(self, agent_id: str) -> tuple[bool, str | None]:
        """Return (is_watcher, resolved_watcher_id_or_None), covering completed and fresh ACKNOWLEDGED handoffs."""
        raw_watcher = self.read_watcher_id()
        if raw_watcher is None:
            return False, None
        chain = self._follow_lead_chain(raw_watcher)
        return (agent_id in chain), chain[-1]

    def _check_live_target(self, target_id: str, label: str, *, strict: bool) -> tuple[bool, str]:
        """Inspect `target_id`; return (is_live, reason_if_not). Raises on Paseo outage or strict refusal."""
        try:
            info = self.inspect_agent(target_id)
        except AgentNotFoundError:
            msg = f"{label} {target_id} was not found in Paseo"
            if strict:
                raise ArchiveRequestRefused(msg) from None
            return False, msg
        if info.get("Archived") is not False:
            msg = f"{label} {target_id} is archived (refusing to un-archive a retired agent)"
            if strict:
                raise ArchiveRequestRefused(msg)
            return False, msg
        return True, ""

    def _resolve_bound_herdr_caller(self, pane_id: str) -> str:
        """Fail-closed lookup of a single live Paseo binding for a bound Herdr agent pane.

        Never creates a new binding and never guesses when multiple live bindings match.
        """
        try:
            # `herdr agent list` takes no flags (`usage: herdr agent list`, herdr 0.9.5: `--json` exits 2) and always prints JSON.
            herdr_proc = self._run_cmd([self.herdr_bin, "agent", "list"], env=self.env, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ArchiveRequestRefused(
                f"caller has {HERDR_PANE_ENV}={pane_id} but no PASEO_AGENT_ID, and herdr lookup failed: {exc}"
            ) from None
        if herdr_proc.returncode != 0:
            detail = bounded_text(herdr_proc.stderr or herdr_proc.stdout)
            raise ArchiveRequestRefused(
                f"caller has {HERDR_PANE_ENV}={pane_id} but no PASEO_AGENT_ID, and `herdr agent list` "
                f"exited {herdr_proc.returncode}" + (f": {detail}" if detail else "")
            )
        try:
            herdr_parsed = json.loads(herdr_proc.stdout)
        except ValueError:
            raise ArchiveRequestRefused(
                f"caller has {HERDR_PANE_ENV}={pane_id} but `herdr agent list` returned non-JSON output"
            ) from None
        result_obj = herdr_parsed.get("result") if isinstance(herdr_parsed, dict) else None
        raw_agents = result_obj.get("agents") if isinstance(result_obj, dict) else None
        if not isinstance(raw_agents, list):
            raise ArchiveRequestRefused(
                f"caller has {HERDR_PANE_ENV}={pane_id} but `herdr agent list` returned an unexpected shape"
            )
        matches = [
            row
            for row in raw_agents
            if isinstance(row, dict) and str(row.get("pane_id") or "").strip() == pane_id
        ]
        if not matches:
            raise ArchiveRequestRefused(
                f"caller has {HERDR_PANE_ENV}={pane_id} with no live Herdr agent (plain shell or unknown pane)"
            )
        if len(matches) > 1:
            raise ArchiveRequestRefused(
                f"ambiguous Herdr agent list for pane {pane_id} ({len(matches)} matches); refusing to guess"
            )
        agent_kind = str(matches[0].get("agent") or "").strip()
        terminal_id = str(matches[0].get("terminal_id") or "").strip()
        if (
            not agent_kind
            or not terminal_id
            or terminal_id.startswith("-")
            or any(c.isspace() or c in "=," for c in terminal_id)
        ):
            raise ArchiveRequestRefused(
                f"Herdr pane {pane_id} has incomplete or invalid agent metadata "
                f"(agent={agent_kind!r}, terminal_id={terminal_id!r}); refusing to guess"
            )
        expected_provider = "herdr-pi" if agent_kind == "pi" else "herdr-generic"

        try:
            ls_proc = self._run_cmd(
                [self.paseo_bin, "ls", "-g", "--label", f"{HERDR_TERMINAL_LABEL}={terminal_id}", "--json"],
                env=self._paseo_env(),
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PaseoUnavailableError(f"paseo ls for Herdr binding failed: {exc}") from None
        if ls_proc.returncode != 0:
            detail = bounded_text(ls_proc.stderr or ls_proc.stdout)
            raise PaseoUnavailableError(
                f"paseo ls for Herdr terminal {terminal_id} exited {ls_proc.returncode}"
                + (f": {detail}" if detail else "")
            )
        try:
            rows = json.loads(ls_proc.stdout)
        except ValueError:
            raise PaseoUnavailableError("paseo ls for Herdr binding returned non-JSON output") from None
        if not isinstance(rows, list):
            raise PaseoUnavailableError("paseo ls for Herdr binding did not return a JSON list")

        candidates: list[str] = []
        seen: set[str] = set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            aid = str(row.get("id") or "").strip()
            if not aid or aid in seen:
                continue
            if row.get("archived") is True:
                continue
            row_status = str(row.get("status") or "").strip().lower()
            if row_status not in ACTIVE_HERDR_STATUSES:
                continue
            row_provider = str(row.get("provider") or "").strip()
            if row_provider.split("/", 1)[0] != expected_provider:
                continue
            row_labels = row.get("labels")
            if not isinstance(row_labels, dict) or str(row_labels.get(HERDR_TERMINAL_LABEL) or "").strip() != terminal_id:
                continue
            seen.add(aid)
            candidates.append(aid)

        if not candidates:
            raise ArchiveRequestRefused(
                f"Herdr pane {pane_id} (terminal {terminal_id}) has no active Paseo {expected_provider} binding"
            )
        if len(candidates) > 1:
            refs = ", ".join(f"{c[:7]} ({c})" for c in candidates)
            raise ArchiveRequestRefused(
                f"ambiguous Paseo binding for Herdr pane {pane_id} (terminal {terminal_id}): "
                f"{len(candidates)} live {expected_provider} agents ({refs}); refusing to guess"
            )
        return validate_uuid(candidates[0], "bound herdr caller agent id")

    def resolve_caller(self, explicit_self: str | None = None) -> str:
        raw = explicit_self if explicit_self is not None else self.env.get("PASEO_AGENT_ID")
        if raw and raw.strip():
            return validate_uuid(raw, "caller agent id")
        if explicit_self is None:
            herdr_pane = (self.env.get(HERDR_PANE_ENV) or "").strip()
            if herdr_pane:
                return self._resolve_bound_herdr_caller(herdr_pane)
        raise ArchiveRequestRefused(
            "caller is not a Paseo agent: PASEO_AGENT_ID is not set (pass --self ID only for testing)"
        )

    def resolve_target(
        self,
        self_id: str,
        self_info: dict[str, Any],
        *,
        explicit_to: str | None = None,
        explicit_lead: str | None = None,
        watcher_id: str | None = None,
    ) -> tuple[str, str]:
        """Resolve `(target_id, target_kind)` in deterministic order and verify `Archived: false`."""
        reasons: list[str] = []

        # 1. Explicit --to <target-id>
        if explicit_to is not None:
            target = validate_uuid(explicit_to, "--to target id")
            if target == self_id:
                raise ArchiveRequestRefused(f"refusing self-target: --to {target} is the caller itself")
            self._check_live_target(target, "explicit target", strict=True)
            return target, "explicit"

        # 2. Owning LEAD: --lead, else ade.lead label, else ParentAgentId, followed through succession + fresh ACKNOWLEDGED
        if explicit_lead is not None:
            raw_lead = validate_uuid(explicit_lead, "--lead id")
            resolved_lead = self._follow_lead(raw_lead)
            if resolved_lead == self_id:
                raise ArchiveRequestRefused(
                    f"refusing self-target: --lead {raw_lead} resolved to caller {self_id}"
                )
            self._check_live_target(resolved_lead, "owning lead", strict=True)
            return resolved_lead, "lead"

        discovered_lead = self.read_ade_lead_label(self_id)
        if discovered_lead is None:
            parent = self_info.get("ParentAgentId")
            if isinstance(parent, str) and UUID_RE.fullmatch(parent.strip()):
                discovered_lead = parent.strip()

        if discovered_lead is not None:
            resolved_lead = self._follow_lead(discovered_lead)
            if resolved_lead == self_id:
                reasons.append(f"owning lead {discovered_lead} resolved to caller itself")
            else:
                live, why = self._check_live_target(resolved_lead, "owning lead", strict=False)
                if live:
                    return resolved_lead, "lead"
                reasons.append(why)

        # 3a. Standing watch/unstick agent
        if watcher_id is not None:
            if watcher_id == self_id:
                raise ArchiveRequestRefused(
                    f"caller {self_id} is the standing watcher and cannot request its own archive"
                )
            live, why = self._check_live_target(watcher_id, "standing watcher", strict=False)
            if live:
                return watcher_id, "watcher"
            reasons.append(why)
        else:
            reasons.append("no standing watcher registered")

        # 3b. Fallback: supervisor/lead (only if watcher absent/archived and supervisor/lead != self)
        raw_sup = self.read_supervisor_lead_id()
        if raw_sup is not None:
            resolved_sup = self._follow_lead(raw_sup)
            if resolved_sup == self_id:
                reasons.append(f"supervisor/lead {resolved_sup} is the caller itself")
            else:
                live, why = self._check_live_target(resolved_sup, "supervisor lead", strict=False)
                if live:
                    return resolved_sup, "supervisor"
                reasons.append(why)
        else:
            reasons.append("no supervisor/lead configured")

        detail = "; ".join(reasons) if reasons else "no live target available"
        raise ArchiveRequestRefused(f"no live archiver target found ({detail})")

    def request_archive(
        self,
        *,
        explicit_self: str | None = None,
        explicit_to: str | None = None,
        explicit_lead: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Validate caller, check standing-watcher guard, resolve live target, persist record, and send."""
        self_id = self.resolve_caller(explicit_self)

        # Verify caller is a real, non-archived Paseo agent (fail closed on missing/non-bool Archived).
        try:
            self_info = self.inspect_agent(self_id)
        except AgentNotFoundError:
            raise ArchiveRequestRefused(
                f"caller {self_id} is not a known Paseo agent"
            ) from None
        if self_info.get("Archived") is True:
            raise ArchiveRequestRefused(f"caller {self_id} is already archived")
        if self_info.get("Archived") is not False:
            raise ArchiveRequestRefused(f"caller {self_id} Archived status is unknown (expected false)")

        # Never allow a standing watcher to request its own archive.
        is_watcher, resolved_watcher = self._is_standing_watcher(self_id)
        if is_watcher:
            raise ArchiveRequestRefused(
                f"caller {self_id} is the registered standing watcher; "
                "hand off or transfer the watcher role before finishing (skills/loose/SKILL.md Rule 4)"
            )

        target_id, target_kind = self.resolve_target(
            self_id,
            self_info,
            explicit_to=explicit_to,
            explicit_lead=explicit_lead,
            watcher_id=resolved_watcher,
        )

        clean_reason = sanitize_reason(reason)
        request_id = self.uuid_factory()
        requested_at = self.clock()
        record_path = self.state_dir / f"{self_id}.json"

        record: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "agent_id": self_id,
            "target_id": target_id,
            "target_kind": target_kind,
            "request_id": request_id,
            "reason": clean_reason,
            "requested_at": requested_at,
            "home": str(self.home),
            "status": "pending",
        }
        write_atomic_json(record_path, record, mode=0o600)

        message = build_archive_message(self_id, request_id, clean_reason, record_path)
        argv = [self.paseo_bin, "send", "--json", "--no-wait", "--behavior", "queue", "--", target_id, message]
        send_env = self._paseo_env()
        send_env["PASEO_AGENT_ID"] = self_id
        proc = self._run_cmd(argv, env=send_env, timeout=60)
        if proc.returncode not in (0, 5):
            err_detail = bounded_text(proc.stderr or proc.stdout)
            record["send_status"] = "failed"
            record["send_rc"] = proc.returncode
            if err_detail:
                record["send_error"] = err_detail
            write_atomic_json(record_path, record, mode=0o600)
            raise ArchiveRequestError(
                f"paseo send to {target_id} exited {proc.returncode}"
                + (f": {err_detail}" if err_detail else "")
            )

        send_st = parse_send_status(proc.stdout, proc.returncode)
        record["send_status"] = send_st
        record["send_rc"] = proc.returncode
        write_atomic_json(record_path, record, mode=0o600)

        return {
            "record_path": str(record_path),
            "record": record,
        }

    def _owns_target(self, target_id: str, caller_id: str) -> bool:
        if target_id == caller_id:
            return True
        return self._follow_lead(target_id) == caller_id

    def sweep(
        self,
        *,
        apply: bool = False,
        all_requests: bool = False,
        explicit_self: str | None = None,
    ) -> dict[str, Any]:
        """Inspect (and with `apply=True`, fulfill) pending archive requests in `self.state_dir`."""
        caller_id: str | None = None
        if explicit_self is not None or self.env.get("PASEO_AGENT_ID"):
            caller_id = self.resolve_caller(explicit_self)
        elif not all_requests:
            if (self.env.get(HERDR_PANE_ENV) or "").strip():
                caller_id = self.resolve_caller(None)
            else:
                raise ArchiveRequestRefused(
                    "sweep requires PASEO_AGENT_ID (or --self ID) to check target ownership; pass --all only as the watch lead"
                )

        # Fail closed if the standing watcher record or its succession ledger is broken/cyclic.
        watcher_ids: set[str] = set()
        raw_watcher = self.read_watcher_id()
        if raw_watcher is not None:
            watcher_ids.update(self._follow_lead_chain(raw_watcher))

        results: list[dict[str, Any]] = []
        errors = 0

        if not self.state_dir.is_dir():
            return {
                "apply": apply,
                "all": all_requests,
                "caller_id": caller_id,
                "state_dir": str(self.state_dir),
                "results": results,
                "errors": errors,
            }

        try:
            entries = sorted(self.state_dir.iterdir())
        except OSError as exc:
            raise ArchiveRequestError(f"failed to list {self.state_dir}: {exc}") from exc

        for path in entries:
            if not path.name.endswith(".json") or path.name.startswith("."):
                continue
            stem = path.stem
            if not UUID_RE.fullmatch(stem):
                continue
            record = read_regular_json(path)
            if record is None:
                results.append({"file": path.name, "agent_id": stem, "action": "skip", "reason": "unreadable-record"})
                continue
            if record.get("schema_version") != SCHEMA_VERSION:
                results.append({"file": path.name, "agent_id": stem, "action": "skip", "reason": "unsupported-schema"})
                continue
            agent_id = record.get("agent_id")
            target_id = record.get("target_id")
            if agent_id != stem or not isinstance(target_id, str) or not UUID_RE.fullmatch(target_id):
                results.append({"file": path.name, "agent_id": stem, "action": "skip", "reason": "malformed-record"})
                continue

            rec_home = record.get("home")
            if not isinstance(rec_home, str) or not os.path.isabs(rec_home):
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": "malformed-record"})
                continue
            try:
                if Path(rec_home).resolve() != self.home:
                    results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": "other-home"})
                    continue
            except (OSError, RuntimeError, ValueError):
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": "malformed-record"})
                continue

            status = record.get("status")
            if status == "archived":
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": "already-archived"})
                continue
            if status != "pending":
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": f"status:{status}"})
                continue

            if not all_requests:
                assert caller_id is not None
                try:
                    owned = self._owns_target(target_id, caller_id)
                except ArchiveRequestRefused as exc:
                    errors += 1
                    results.append(
                        {
                            "file": path.name,
                            "agent_id": agent_id,
                            "target_id": target_id,
                            "action": "error",
                            "reason": bounded_text(exc),
                        }
                    )
                    continue
                if not owned:
                    results.append(
                        {
                            "file": path.name,
                            "agent_id": agent_id,
                            "target_id": target_id,
                            "action": "skip",
                            "reason": "other-target",
                        }
                    )
                    continue

            if caller_id is not None and agent_id == caller_id:
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": "self-skip"})
                continue
            if agent_id in watcher_ids:
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": "standing-watcher"})
                continue

            # Inspect agent live state.
            try:
                info = self.inspect_agent(agent_id)
            except AgentNotFoundError:
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": "not-found"})
                continue
            except PaseoUnavailableError as exc:
                errors += 1
                results.append(
                    {"file": path.name, "agent_id": agent_id, "action": "error", "reason": bounded_text(exc)}
                )
                continue

            if info.get("Archived") is True:
                if apply:
                    record["status"] = "archived"
                    record.setdefault("archived_at", self.clock())
                    record.setdefault("archived_by", caller_id or "already-archived")
                    try:
                        write_atomic_json(path, record, mode=0o600)
                    except ArchiveRequestError as exc:
                        errors += 1
                        results.append(
                            {
                                "file": path.name,
                                "agent_id": agent_id,
                                "action": "error",
                                "reason": f"record-write-failed:{bounded_text(exc)}",
                            }
                        )
                        continue
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "already-archived",
                        "reason": "already-archived-in-paseo",
                    }
                )
                continue

            if info.get("Archived") is not False:
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "skip",
                        "reason": "archived-unknown",
                    }
                )
                continue

            agent_status = str(info.get("Status") or "").strip().lower()
            if agent_status not in SWEEP_ARCHIVEABLE_STATUSES:
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "skip",
                        "reason": f"status:{agent_status or 'unknown'}",
                    }
                )
                continue

            perms = info.get("PendingPermissions")
            if not isinstance(perms, list) or len(perms) != 0:
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "skip",
                        "reason": "pending-permissions",
                    }
                )
                continue

            # Guard against getpaseo/paseo#9668: require exact ID in `paseo ls -g --json` (no `-a`).
            try:
                live_rows = self.list_live_agents()
            except PaseoUnavailableError as exc:
                errors += 1
                results.append(
                    {"file": path.name, "agent_id": agent_id, "action": "error", "reason": bounded_text(exc)}
                )
                continue
            live_row = next((row for row in live_rows if row.get("id") == agent_id), None)
            if live_row is None:
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "skip",
                        "reason": "LISTING_GAP",
                    }
                )
                continue
            agent_wks = self._agent_workspace_id(agent_id, info=info, live_row=live_row)

            reason = coordination_archive_reason(agent_id, self._coordination_records(live_rows))
            if reason:
                results.append({"file": path.name, "agent_id": agent_id, "action": "skip", "reason": reason})
                continue

            if not apply:
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "target_id": target_id,
                        "action": "would-archive",
                        "agent_status": agent_status,
                    }
                )
                continue

            # Apply: non-forced exact-ID archive, NEVER --force, NEVER workspace archive.
            proc = self._run_cmd(
                [self.paseo_bin, "agent", "archive", agent_id, "--json"],
                env=self._paseo_env(),
                timeout=30,
            )
            if proc.returncode != 0:
                errors += 1
                code = parse_error_code(proc.stderr, proc.stdout)
                detail = bounded_text(proc.stderr or proc.stdout)
                reason_str = code or detail or f"archive exited {proc.returncode}"
                results.append(
                    {"file": path.name, "agent_id": agent_id, "action": "error", "reason": reason_str}
                )
                continue

            try:
                receipt = json.loads(proc.stdout or "")
            except ValueError:
                receipt = None
            if not isinstance(receipt, dict) or receipt.get("agentId") != agent_id:
                errors += 1
                archived_id = receipt.get("agentId") if isinstance(receipt, dict) else None
                if isinstance(archived_id, str) and archived_id and archived_id != agent_id:
                    reason_str = f"ARCHIVED_OTHER_AGENT:{bounded_text(archived_id, 64)}"
                else:
                    reason_str = "ARCHIVE_RECEIPT_UNREADABLE"
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "error",
                        "reason": reason_str,
                    }
                )
                continue

            # Verify Archived: true readback before marking fulfilled.
            try:
                after = self.inspect_agent(agent_id)
            except (AgentNotFoundError, PaseoUnavailableError) as exc:
                errors += 1
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "error",
                        "reason": f"readback-failed:{bounded_text(exc)}",
                    }
                )
                continue

            if after.get("Archived") is not True:
                errors += 1
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "error",
                        "reason": "archive-unconfirmed",
                    }
                )
                continue

            record["status"] = "archived"
            record["archived_at"] = self.clock()
            record["archived_by"] = caller_id or "sweep"
            try:
                write_atomic_json(path, record, mode=0o600)
            except ArchiveRequestError as exc:
                errors += 1
                results.append(
                    {
                        "file": path.name,
                        "agent_id": agent_id,
                        "action": "error",
                        "reason": f"record-write-failed:{bounded_text(exc)}",
                    }
                )
                continue
            entry: dict[str, Any] = {
                "file": path.name,
                "agent_id": agent_id,
                "target_id": target_id,
                "action": "archived",
                "archived_at": record["archived_at"],
            }
            if agent_wks is not None:
                entry["workspace_archive"] = self._maybe_archive_emptied_workspace(
                    agent_wks,
                    watcher_ids=watcher_ids,
                )
            results.append(entry)

        return {
            "apply": apply,
            "all": all_requests,
            "caller_id": caller_id,
            "state_dir": str(self.state_dir),
            "results": results,
            "errors": errors,
        }
