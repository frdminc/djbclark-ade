"""Broadcast through local leads, sweep idle Paseo agents across boxes, or coordinate workspace transfers.

Solves: stop new agent dispatches and reach safe idle points without interrupting
active work or spending model tokens on fleet monitoring.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
from functools import cached_property
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import stat
import struct
import subprocess
import sys
import tempfile
from threading import Lock
import time
import uuid
from urllib.parse import urlsplit

import ade_coord
import ade_fleet_config
from ade_gh_app_token import GhAppTokenError, ss_get_secret_bytes
from ade_fleet_router import local_host_name
import ade_lead_of
import ade_host_parity
from ade_send_origin import origin_env_for_argv
import ade_lead_succession as succession
import ade_send_guard
import ade_ws_names as ws_names
from ade_venice_guard import check_venice_launch, labels_dann_role
import pi_defaults
import route_agent as router
from ade_paseo_client import DaemonError, PaseoClient, resolve_paseo_home, snapshot_to_inspect_dict
from paseo_identity import PaseoIdentityAmbiguousError, resolve_paseo_agent_id

LATEST = "latest.json"
STATE_ENV = "ADE_TELL_ALL_LOCAL_STATE"
IDLE_DELAY_SECONDS = 10.0
# A send takes a moment to show as running; until then it still occupies a --max-running slot.
SEND_SETTLE_SECONDS = 60.0
QUOTA_CACHE_TTL_SECONDS = 60.0
QUOTA_READ_LOCK = Lock()
DANN_HOSTS = {"dann", "techno-euphora"}
PLAN_COMMAND = re.compile(r"^[/\$](loose|steps)(?=\s|$)", re.IGNORECASE)
ACTIVE = {"running", "starting", "initializing"}
PROVEN_INACTIVE = {"idle", "closed", "error"}
KNOWN_STATUSES = ACTIVE | PROVEN_INACTIVE
UNKNOWN_STATUS = "unknown"
LIVE = {"idle", *ACTIVE}


def _normalize_status(value):
    return value if isinstance(value, str) and value in KNOWN_STATUSES else UNKNOWN_STATUS
ANSI = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-_])|\x9b[0-?]*[ -/]*[@-~]")
PROVIDERS = {
    "agy", "amp", "antigravity", "claude", "codex", "cursor-agent", "gemini",
    "hermes", "kiro-cli", "omp", "opencode", "pi", "qwen",
}
PROCESS_AGENT = re.compile(r"(?:^|\s)PASEO_AGENT_ID=([a-fA-F0-9-]{36})(?=\s|$)")
QUIET = (
    "Gracefully quiesce local work. Halt new dispatches and waves now. Finish the current coherent "
    "unit cleanly and stop at a safe idle point, preserving work and handoffs. If you own the covered "
    "agents, coordinate this with them without replacing a running turn or clearing pending cards. "
    "Keep standing leads and WATCH all unarchived."
)


def clean(value, limit=240, *, multiline=False):
    if not isinstance(value, str):
        return ""
    value = ANSI.sub("", value)
    return "".join(
        char if char.isprintable() or (multiline and char == "\n") else " "
        for char in value
    ).strip()[:limit]


def excerpt(value, limit=240, depth=4):
    """Bound daemon excerpts, including nested permission and tool data."""
    if isinstance(value, (dict, list)) and depth == 0:
        return "[truncated]"
    if isinstance(value, dict):
        return {clean(key, 80): excerpt(item, limit, depth - 1)
                for key, item in list(value.items())[:20]}
    if isinstance(value, list):
        return [excerpt(item, limit, depth - 1) for item in value[:20]]
    return clean(value, limit, multiline=True) if isinstance(value, str) else value


def mapping(value):
    return value if isinstance(value, dict) else {}


def agent_id(value):
    return value.lower() if isinstance(value, str) and succession.UUID_RE.fullmatch(value) else ""


def local_row(row, server):
    return (not row.get("serverId") or row.get("serverId") == server) and row.get("isLocal") is not False


def local_workspaces(client, server):
    """Normalize MCP summaries and the daemon's full WebSocket descriptors."""
    windows = {}
    for row in client.list_workspaces(include_background=True):
        wid = row.get("workspaceId") or row.get("id")
        ws_status = row.get("status")
        if (isinstance(wid, str) and local_row(row, server)
                and not row.get("archivedAt") and not row.get("archivingAt")
                and row.get("archived") is not True
                and (ws_status is None or (isinstance(ws_status, str) and ws_status not in {"archived", "archiving"}))):
            isolation = row.get("isolation")
            kind = row.get("workspaceKind") or row.get("kind")
            if isolation is None and kind in {"directory", "local_checkout", "worktree"}:
                isolation = "worktree" if kind == "worktree" else "local"
            windows[wid] = row | {"workspaceId": wid, "isolation": isolation,
                                  "cwd": row.get("cwd") or row.get("workspaceDirectory")}
    return windows


def coordination():
    """Use the generation-checked enrolled registry with the repo's existing reader."""
    try:
        return ade_coord.config() or {}
    except ade_coord.CoordinationError:
        return {}


def assignment_owners(config, *, server=None):
    roles = mapping(config.get("roles"))
    identity = mapping(config.get("identity"))
    owners = {}
    for worker, assignment in mapping(config.get("assignments")).items():
        assignment = mapping(assignment)
        role_id = assignment.get("recipient_role")
        if not agent_id(worker) or not isinstance(role_id, str) or assignment.get("revoked"):
            continue
        role = mapping(roles.get(role_id))
        owner = mapping(role.get("owner"))
        owner_is_local = all(identity.get(key) and owner.get(key) == identity[key] for key in ("host", "server"))
        if server is not None:
            owner_is_local = bool(owner.get("host")) and owner.get("server") == server
        if role.get("state") != "active" or not owner_is_local:
            continue
        epoch = assignment.get("ownership_epoch")
        if epoch is not None and epoch != role.get("ownership_epoch"):
            continue
        if agent_id(owner.get("agent")):
            owners[worker] = agent_id(owner["agent"])
    return owners


HERALD_HELPER_TITLE = "Herald summary"
RESUMABLE_DELIVERY_STATUSES = {"acknowledged", "queued", "sent", "completed"}
RESUME_MAX_AGE_INTERVALS = 3
RESUME_MIN_MAX_AGE_SECONDS = 1800.0
RESUME_FUTURE_SKEW_SECONDS = 60.0


def is_ambiguous_delivery_status(status):
    return isinstance(status, str) and safe_text(status, 120) and status.startswith("send outcome unknown")


def is_resumable_delivery_status(status):
    return isinstance(status, str) and (
        status in RESUMABLE_DELIVERY_STATUSES or is_ambiguous_delivery_status(status)
    )


def is_in_flight_status(status):
    return isinstance(status, str) and (
        status in {"queued", "sent", "completed"} or is_ambiguous_delivery_status(status)
    )


def resume_max_age_seconds(args):
    explicit = getattr(args, "resume_max_age", None)
    if explicit is not None:
        return float(explicit)
    interval = float(getattr(args, "interval", 180) or 180)
    return max(RESUME_MAX_AGE_INTERVALS * interval, RESUME_MIN_MAX_AGE_SECONDS)


def _row_labels(row):
    return mapping(row.get("labels") if isinstance(row.get("labels"), dict) else row.get("Labels"))


def is_herald_summarizer(row, labels=None):
    """Match Herald TTS summarizer helpers per docs/ref-labels.md Part B.1."""
    if labels is None:
        labels = _row_labels(row)
    if "herald.role" in labels:
        return labels.get("herald.role") == "summarizer"
    title = row.get("title")
    if not isinstance(title, str) or not title:
        title = row.get("name")
    if title != HERALD_HELPER_TITLE:
        return False
    return any(
        isinstance(parent, str) and bool(parent.strip())
        for parent in (
            labels.get("paseo.parent-agent-id"),
            row.get("parentAgentId"),
            row.get("ParentAgentId"),
        )
    )


def message_digest(message):
    return hashlib.sha256(message.encode("utf-8")).hexdigest() if isinstance(message, str) else ""


@dataclass
class Snapshot:
    agents: dict
    windows: dict
    permissions: dict
    caller: str
    excluded_helpers: dict = dataclass_field(default_factory=dict)
    agents_read_at: float = float("-inf")

    @classmethod
    def read(cls, client, server, caller, *, clock=time.monotonic):
        agents_read_at = clock()
        agents = {}
        excluded_helpers = {}
        for raw_row in client.list_agents(include_background=True, include_archived=False):
            if not isinstance(raw_row, dict):
                continue
            row = dict(raw_row)
            row["status"] = _normalize_status(row.get("status"))
            ident = agent_id(row.get("id"))
            if ident and local_row(row, server) and row.get("archivedAt") is None:
                if is_herald_summarizer(row):
                    excluded_helpers[ident] = row
                else:
                    agents[ident] = row
        windows = local_workspaces(client, server)
        return cls(
            agents,
            windows,
            permissions_by_agent(client, server),
            caller,
            excluded_helpers,
            agents_read_at=agents_read_at,
        )

    def verified_status(self, ident):
        row = self.agents.get(ident)
        if not isinstance(row, dict):
            return None
        status = row.get("status")
        return status if isinstance(status, str) and status in KNOWN_STATUSES else None

    def status(self, ident):
        if ident not in self.agents:
            return "unavailable"
        raw = self.agents[ident].get("status")
        return raw if isinstance(raw, str) else UNKNOWN_STATUS

    def describe(self, ident, *, row=None):
        if row is None:
            row = self.agents.get(ident, {})
        workspace = clean(row.get("workspaceId")) or "?"
        raw_status = row.get("status", "unavailable") if row else self.status(ident)
        status = raw_status if isinstance(raw_status, str) else UNKNOWN_STATUS
        return {
            "id": ident, "short_id": ident[:7], "workspace_id": workspace,
            "window": clean(self.windows.get(workspace, {}).get("name")) or "?",
            "tab": clean(row.get("title") or row.get("name")) or "?",
            "status": clean(status),
            "provider": clean(row.get("provider")) or "?",
        }

    def inspect(self, ident):
        if ident not in self.agents:
            raise LookupError(ident)
        return snapshot_to_inspect_dict(self.agents[ident])


def permissions_by_agent(client, server):
    permissions = defaultdict(list)
    rows = (
        client.list_pending_permissions(include_archived=False)
        if isinstance(PaseoClient, type) and isinstance(client, PaseoClient)
        else client.list_pending_permissions()
    )
    for row in rows:
        if not local_row(row, server):
            continue
        ident = agent_id(row.get("agentId"))
        if not ident:
            raise DaemonError("unattributed local Paseo permission request")
        permissions[ident].append(row)
    return permissions


def designation(agent):
    return (f'{agent["short_id"]} ({agent["id"]}), {agent["workspace_id"]}, '
            f'{agent["window"]}, {agent["tab"]}')


def truthy_label(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() not in {"", "0", "false", "no", "off"}
    return False


def helper_reason(row, labels):
    """Exclude service and retired sessions regardless of worker selection."""
    if row.get("internal") is True:
        return "internal (internal=true)"
    if truthy_label(labels.get("ade.internal")):
        return "internal (label ade.internal)"
    if truthy_label(labels.get("baton-writer")):
        return "helper (label baton-writer)"
    herald_role = clean(labels.get("herald.role"), 40)
    if herald_role:
        return f"helper (label herald.role={herald_role})"
    if is_herald_summarizer(row, labels):
        return "helper (Herald summary)"
    if truthy_label(labels.get("ade.retired")):
        return "retired (label ade.retired)"
    return ""


def worker_reason(ident, row, assignments):
    """Classify real workers from structured placement and ownership metadata."""
    if row.get("background") is True:
        return "worker (background=true)"
    labels = _row_labels(row)
    box = str(labels.get("ade.box") or "").strip().upper()
    if box in {"WORKER", "WORKERS"}:
        return f"worker (label ade.box={box})"
    placement = str(labels.get("ade.placement") or "").strip().lower()
    if placement in {"worker", "workers"}:
        return f"worker (label ade.placement={placement})"
    # Explicitly marked LEAD boxes and human-interactive child sessions (not WORKER/internal/retired)
    # stay eligible even when launched with a slice/parent/lead provenance link.
    if box == "LEAD" or truthy_label(labels.get("ade.interactive")):
        return ""
    if isinstance(labels.get("slice"), str) and labels["slice"].strip():
        return "worker (label slice)"
    for key, value in (
        ("ade.lead", labels.get("ade.lead")),
        ("paseo.parent-agent-id", labels.get("paseo.parent-agent-id")),
        ("parentAgentId", row.get("parentAgentId") or row.get("ParentAgentId")),
    ):
        if isinstance(value, str) and value.strip():
            norm = value.strip().lower()
            if norm != ident:
                return f"worker ({key})"
    assigned_owner = assignments.get(ident)
    if assigned_owner and assigned_owner != ident:
        return "worker (coordination assignment)"
    return ""


def broadcast_exclusion_reason(ident, row, assignments, non_worker):
    labels = _row_labels(row)
    reason = helper_reason(row, labels)
    if not reason and non_worker:
        return worker_reason(ident, row, assignments)
    return reason


class Routing:
    def __init__(self, snapshot, assignments):
        self.snapshot = snapshot
        self.assignments = assignments
        self.repo_leads = {}
        self.edges = {}
        self.successors = {}

    def follow(self, candidate):
        if candidate not in self.successors:
            try:
                lead = ade_send_guard._follow(candidate, self.snapshot.inspect, None, None)
            except (ade_coord.CoordinationError, succession.SuccessionError, OSError):
                lead = None
            self.successors[candidate] = lead
        return self.successors[candidate]

    def owning_edge(self, ident):
        snapshot = self.snapshot
        row = snapshot.agents[ident]
        labels = mapping(row.get("labels"))
        for candidate in dict.fromkeys(agent_id(value) for value in (
            labels.get("ade.lead"), labels.get("paseo.parent-agent-id"), row.get("parentAgentId"),
        )):
            if not candidate or candidate == ident:
                continue
            lead = self.follow(candidate)
            if lead and lead != ident and snapshot.status(lead) in LIVE:
                return lead, "label/parent"
        lead = self.assignments.get(ident)
        if lead and lead != ident and snapshot.status(lead) in LIVE:
            return lead, "coordination"
        repo = ade_lead_of.infer_repo_from_agent(row)
        if repo:
            if repo not in self.repo_leads:
                try:
                    result = ade_lead_of.resolve_repo_lead(
                        repo, inspect=snapshot.inspect, list_agents=lambda: list(snapshot.agents.values()),
                        list_workspaces=lambda: list(snapshot.windows.values()),
                    )
                except (ade_coord.CoordinationError, succession.SuccessionError, OSError):
                    result = {}
                self.repo_leads[repo] = result.get("lead") if result.get("verified") is True else None
            lead = self.repo_leads[repo]
            if lead and lead != ident and snapshot.status(lead) in LIVE:
                return lead, "verified repo"
        successor = self.follow(ident)
        if successor and successor != ident and snapshot.status(successor) in LIVE:
            return successor, "succession"
        return ident, "direct"

    def target(self, ident):
        path = set()
        current, reason = ident, "direct"
        while current != self.snapshot.caller and current in self.snapshot.agents:
            if current in path:
                return ident, "direct (ownership cycle)"
            path.add(current)
            if current not in self.edges:
                self.edges[current] = self.owning_edge(current)
            lead, via = self.edges[current]
            if lead == current:
                break
            if current == ident:
                reason = via
            current = lead
        return current, reason


@dataclass
class Process:
    pid: int
    parent: int
    name: str


def ps_rows(*args):
    try:
        return subprocess.run(
            ["ps", *args], capture_output=True, text=True, errors="replace", timeout=3, check=False,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


BUILD_WRITERS = {
    "bgrun", "make", "gmake", "ninja", "cmake", "meson", "just", "cargo", "rustc",
    "cc", "gcc", "clang", "swift", "swiftc", "xcodebuild", "gradle", "gradlew",
    "mvn", "javac", "npm", "pnpm", "yarn", "uv", "pytest", "nix", "nix-build",
    "bazel", "go", "tsc", "esbuild", "docker", "podman",
}


def process_table(*, strict=False):
    argv = ("-axww", "-o", "pid=,ppid=,comm=,args=")
    if strict:
        result = subprocess.run(["ps", *argv], capture_output=True, text=True,
                                errors="replace", timeout=3, check=True)
        rows = result.stdout
        if not rows.strip() or result.stderr:
            raise OSError("ps returned incomplete process data")
    else:
        rows = ps_rows(*argv)
    processes = {}
    for line in rows.splitlines():
        fields = line.split(None, 3)
        if len(fields) != 4 or not all(field.isdigit() for field in fields[:2]):
            continue
        pid, parent = map(int, fields[:2])
        executable = Path(fields[2]).name
        # Some providers run through Node, Bun, or a shell wrapper.
        if executable in {"node", "bun", "bash", "zsh", "sh", "python", "python3"}:
            argv = fields[3].split()[:4]
            for arg in argv[1:]:
                name = Path(arg).name.removesuffix(".js").removesuffix(".mjs")
                if name in PROVIDERS or (strict and name in BUILD_WRITERS) or name in {"bgrun", "gh-pr-wait"}:
                    executable = name
                    break
                if not arg.startswith("-"):
                    break
        if _is_hermes_gateway(executable, parent, fields[3]):
            executable = "hermes-gateway"
        processes[pid] = Process(pid, parent, clean(executable, 80))
    return processes


def _is_hermes_gateway(executable, parent, args_text):
    """True for the PID-1 `hermes gateway` background service, not interactive Hermes TUIs."""
    if executable != "hermes" or parent != 1:
        return False
    tokens = args_text.split()[:6]
    for idx, tok in enumerate(tokens):
        if Path(tok).name == "hermes":
            return idx + 1 < len(tokens) and tokens[idx + 1] == "gateway"
    return False


def _parse_kern_procargs2_agent_id(raw):
    # KERN_PROCARGS2 layout: int32 argc, exec_path\0, alignment \0s,
    # argc NUL-terminated argv strings, then NUL-terminated envp strings.
    # Retain only the validated PASEO_AGENT_ID; never return or log raw env.
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 4:
        return ""
    (argc,) = struct.unpack_from("=i", raw, 0)
    if argc < 0 or argc > 100_000:
        return ""
    pos = raw.find(b"\x00", 4)
    if pos == -1:
        return ""
    size = len(raw)
    while pos < size and raw[pos] == 0:
        pos += 1
    for _ in range(argc):
        end = raw.find(b"\x00", pos)
        if end == -1:
            return ""
        pos = end + 1
    while pos < size and raw[pos] == 0:
        pos += 1
    for entry in raw[pos:].split(b"\x00"):
        if not entry:
            break
        if entry.startswith(b"PASEO_AGENT_ID="):
            return agent_id(entry.split(b"=", 1)[1].decode("utf-8", "replace"))
    return ""


def macos_process_agent_id(pid):
    # macOS `ps eww -o command=` can omit the environment for some processes;
    # fall back to KERN_PROCARGS2 envp, keeping only the validated agent ID.
    if sys.platform != "darwin":
        return ""
    try:
        pid_int = int(pid)
        if pid_int <= 0:
            return ""
        libc = ctypes.CDLL(None, use_errno=True)
        libc.sysctl.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        libc.sysctl.restype = ctypes.c_int
        mib = (ctypes.c_int * 3)(1, 49, pid_int)  # CTL_KERN, KERN_PROCARGS2
        size = ctypes.c_size_t(0)
        if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
            return ""
        if not 0 < size.value <= 1_000_000:
            return ""
        buf = ctypes.create_string_buffer(size.value)
        if libc.sysctl(mib, 3, buf, ctypes.byref(size), None, 0) != 0:
            return ""
        return _parse_kern_procargs2_agent_id(buf.raw[:size.value])
    except (OSError, ValueError, TypeError, OverflowError):
        return ""


def process_agent(pid):
    # ps environment output can contain credentials. Retain only the validated agent ID.
    match = PROCESS_AGENT.search(ps_rows("eww", "-p", str(pid), "-o", "command="))
    if match:
        return agent_id(match[1])
    return agent_id(macos_process_agent_id(pid))


def process_cwds(pids):
    if not pids:
        return {}
    try:
        result = subprocess.run(
            ["lsof", "-a", "-d", "cwd", "-p", ",".join(map(str, pids)), "-Fn"],
            capture_output=True, text=True, errors="replace", timeout=3, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    cwd, pid = {}, None
    for line in result.stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            pid = int(line[1:])
        elif line.startswith("n") and pid in pids:
            cwd[pid] = clean(line[1:], 512)
    return cwd


def standalone_tuis(processes, agent_for_pid):
    visible = []
    for pid, proc in processes.items():
        if proc.name not in PROVIDERS:
            continue
        ancestors = set()
        cursor = pid
        while cursor in processes and cursor not in ancestors:
            ancestors.add(cursor)
            cursor = processes[cursor].parent
        if not any(processes[parent].name in PROVIDERS for parent in ancestors - {pid}) and not agent_for_pid(pid):
            visible.append({"pid": pid, "provider": proc.name})
    return visible


def process_diagnostics(processes, ident, info, agent_for_pid):
    roots = {pid for pid in processes if agent_for_pid.get(pid) == ident}
    children = defaultdict(list)
    for proc in processes.values():
        children[proc.parent].append(proc.pid)
    found = set()
    pending = sorted(roots)
    while pending:
        pid = pending.pop()
        if pid not in found:
            found.add(pid)
            pending.extend(children[pid])
    selected = sorted(found, key=lambda pid: (
        processes[pid].name not in {"bgrun", "gh-pr-wait"}, pid,
    ))[:30]
    cwds = process_cwds(selected)
    return {
        "cwd": clean(info.get("Cwd"), 512),
        "processes": [
            {"pid": pid, "parent_pid": processes[pid].parent, "command": processes[pid].name,
             "cwd": cwds.get(pid, "?")}
            for pid in selected
        ],
    }


@contextmanager
def state_directory(directory, *, create=False):
    if create:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


def open_latest(directory_fd):
    fd = os.open(LATEST, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError("latest.json must be a regular file")
    return os.fdopen(fd, encoding="utf-8")


def check_latest(directory_fd):
    try:
        with open_latest(directory_fd):
            pass
    except FileNotFoundError:
        pass


def write_report(directory, directory_fd, report):
    check_latest(directory_fd)
    fd, path = tempfile.mkstemp(prefix=".latest-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            os.fchmod(out.fileno(), 0o600)
            name = Path(path).name
            if not os.path.samestat(os.fstat(out.fileno()), os.stat(name, dir_fd=directory_fd, follow_symlinks=False)):
                raise OSError("report directory changed during write")
            json.dump(report, out, ensure_ascii=True, indent=2)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        check_latest(directory_fd)
        os.replace(name, LATEST, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
    finally:
        Path(path).unlink(missing_ok=True)


def is_codex_provider(provider):
    if not isinstance(provider, str):
        return False
    norm = provider.strip().lower()
    return norm in {"codex", "openai"} or norm.startswith(("codex/", "codex-", "openai/", "openai-"))


@dataclass
class Delivery:
    target: str
    covered: set
    message_id: str
    status: str
    plan_mode: str = ""
    ack_sender: str = ""
    sent_at: float | None = None


@dataclass
class DeferredFallback:
    target: str
    covered: set
    failed_service: str
    excluded: frozenset[str]
    fleet_latch_published: bool
    failed_model: str = ""
    failed_updated_at: float = 0.0
    require_live_workspace: bool = False
    workspace_id: str | None = None
    switched_model: str | None = None
    pending_switch_model: str | None = None
    expected_cwd: str | None = None
    expected_labels: dict | None = None


def _parse_epoch_seconds(
    value,
    *,
    min_value=None,
    max_value=None,
    min_inclusive=True,
    max_inclusive=True,
):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if min_value is not None:
            if min_inclusive and value < min_value:
                return None
            if not min_inclusive and value <= min_value:
                return None
        if max_value is not None:
            if max_inclusive and value > max_value:
                return None
            if not max_inclusive and value >= max_value:
                return None
        try:
            parsed = float(value)
        except OverflowError:
            return None
        return parsed if math.isfinite(parsed) else None
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if min_value is not None:
            if min_inclusive and value < min_value:
                return None
            if not min_inclusive and value <= min_value:
                return None
        if max_value is not None:
            if max_inclusive and value > max_value:
                return None
            if not max_inclusive and value >= max_value:
                return None
        return value
    return None


def _serialize_delivery(delivery, *, default_sender=""):
    sender = delivery.ack_sender or default_sender
    return {
        "target": delivery.target,
        "covered": sorted(delivery.covered),
        "message_id": delivery.message_id,
        "status": delivery.status,
        **({"ack_sender": sender} if sender else {}),
        **({"plan_mode": delivery.plan_mode} if delivery.plan_mode else {}),
        **({"sent_at": round(delivery.sent_at, 3)} if delivery.sent_at is not None else {}),
    }


def _serialize_deferred_fallback(fb):
    data = {
        "target": fb.target,
        "covered": sorted(fb.covered),
        "failed_service": fb.failed_service,
        "excluded": sorted(fb.excluded),
        "fleet_latch_published": bool(fb.fleet_latch_published),
        "failed_model": fb.failed_model,
        "failed_updated_at": round(fb.failed_updated_at, 6) if fb.failed_updated_at else 0.0,
        "require_live_workspace": bool(fb.require_live_workspace),
    }
    if fb.workspace_id is not None:
        data["workspace_id"] = fb.workspace_id
    if fb.switched_model is not None:
        data["switched_model"] = fb.switched_model
    if fb.pending_switch_model is not None:
        data["pending_switch_model"] = fb.pending_switch_model
    if fb.expected_cwd is not None:
        data["expected_cwd"] = fb.expected_cwd
    if fb.expected_labels is not None:
        data["expected_labels"] = dict(fb.expected_labels)
    return data


def _record_host_label(host_labels, entry):
    if not isinstance(entry, dict):
        return
    box_server = entry.get("server_id")
    host = entry.get("host")
    if isinstance(box_server, str) and box_server and isinstance(host, str) and host.strip():
        host_labels.setdefault(box_server, clean(host, 120))


def load_resume_state(
    directory_fd,
    *,
    mode,
    server=None,
    leads=(),
    message_sha256="",
    fleet=False,
    max_age=RESUME_MIN_MAX_AGE_SECONDS,
    now=None,
):
    """Read and validate deliveries and deferred fallbacks from latest.json for --resume."""
    empty = ({}, {}, {}) if fleet else ([], [])
    try:
        saved, file_stat = _bounded_json_with_stat(LATEST, MAX_MANIFEST, dir_fd=directory_fd)
    except FileNotFoundError:
        return empty
    except ValueError:
        return empty
    current_time = time.time() if now is None else float(now)
    max_written = current_time + RESUME_FUTURE_SKEW_SECONDS
    min_written = current_time - max_age
    if "written_at" in saved:
        written_at = saved["written_at"]
        if (isinstance(written_at, bool)
                or not isinstance(written_at, (int, float))
                or (isinstance(written_at, float) and not math.isfinite(written_at))):
            raise ValueError(
                "latest.json has an invalid written_at timestamp; rerun without --resume to start fresh"
            )
        if written_at > max_written:
            if isinstance(written_at, int) and written_at > int(max_written) + 10**12:
                delta = "far"
            else:
                delta = f"{float(written_at) - current_time:.0f}s"
            raise ValueError(
                f"latest.json timestamp is {delta} in the future "
                f"(skew limit {int(RESUME_FUTURE_SKEW_SECONDS)}s); rerun without --resume to start fresh"
            )
        if written_at < min_written:
            if isinstance(written_at, int) and written_at < int(min_written) - 10**12:
                detail = "far too old"
            else:
                detail = f"age {int(current_time - float(written_at))}s > max {int(max_age)}s"
            raise ValueError(
                f"latest.json is too old to --resume ({detail}); "
                "rerun without --resume to start fresh or raise --resume-max-age"
            )
        try:
            recorded_at = float(written_at)
        except OverflowError:
            raise ValueError(
                "latest.json has an invalid written_at timestamp; rerun without --resume to start fresh"
            ) from None
    else:
        recorded_at = float(file_stat.st_mtime)
        if recorded_at > max_written:
            raise ValueError(
                f"latest.json timestamp is {recorded_at - current_time:.0f}s in the future "
                f"(skew limit {int(RESUME_FUTURE_SKEW_SECONDS)}s); rerun without --resume to start fresh"
            )
        if recorded_at < min_written:
            raise ValueError(
                f"latest.json is too old to --resume (age {int(current_time - recorded_at)}s > max {int(max_age)}s); "
                "rerun without --resume to start fresh or raise --resume-max-age"
            )
    if saved.get("mode") != mode:
        return empty
    if fleet:
        if saved.get("scope") != "fleet":
            return empty
    else:
        if saved.get("scope") == "fleet":
            return empty
        saved_server = saved.get("server_id")
        if saved_server is not None and server is not None and saved_server != server:
            return empty
        saved_leads = saved.get("leads")
        if saved_leads is not None or leads:
            if not isinstance(saved_leads, list) or not all(isinstance(item, str) for item in saved_leads):
                return empty
            if sorted(saved_leads) != sorted(leads):
                return empty
    if mode != "quiet":
        saved_digest = saved.get("message_sha256")
        if saved_digest is not None and message_sha256 and saved_digest != message_sha256:
            return empty
    saved_caller = saved.get("caller")
    if saved_caller is not None:
        if not isinstance(saved_caller, str) or (saved_caller != "" and not agent_id(saved_caller)):
            return empty
        report_ack_sender = agent_id(saved_caller) or "operator"
    else:
        report_ack_sender = ""
    raw_deliveries = saved.get("deliveries")
    if not isinstance(raw_deliveries, list):
        return empty
    host_labels = {}
    if fleet:
        for group_key in ("hosts", "unavailable_hosts"):
            group = saved.get(group_key)
            if isinstance(group, list):
                for entry in group:
                    _record_host_label(host_labels, entry)
    by_server = defaultdict(list)
    seen = set()
    for entry in raw_deliveries:
        if not isinstance(entry, dict):
            continue
        if fleet:
            _record_host_label(host_labels, entry)
        target = agent_id(entry.get("target"))
        status = entry.get("status")
        msg_id = entry.get("message_id")
        raw_covered = entry.get("covered")
        if (not target or not is_resumable_delivery_status(status)
                or not safe_text(msg_id, 128) or any(ch.isspace() for ch in msg_id)
                or not isinstance(raw_covered, list) or not raw_covered):
            continue
        covered = {agent_id(item) for item in raw_covered if isinstance(item, str)} - {""}
        if len(covered) != len(raw_covered):
            continue
        raw_entry_sender = entry.get("ack_sender")
        if "ack_sender" in entry:
            if not isinstance(raw_entry_sender, str):
                continue
            if raw_entry_sender == "operator":
                entry_ack_sender = "operator"
            else:
                entry_ack_sender = agent_id(raw_entry_sender)
                if not entry_ack_sender:
                    continue
        else:
            entry_ack_sender = report_ack_sender
        plan_mode = clean(entry.get("plan_mode"), 40) if isinstance(entry.get("plan_mode"), str) else ""
        parsed_sent_at = _parse_epoch_seconds(
            entry.get("sent_at"),
            min_value=0,
            max_value=max_written,
            min_inclusive=False,
            max_inclusive=True,
        )
        if parsed_sent_at is None and status != "acknowledged":
            # Legacy or malformed entry without a usable per-receipt send timestamp: reserve conservatively.
            parsed_sent_at = current_time
        if fleet:
            box_server = entry.get("server_id")
            if not isinstance(box_server, str) or not box_server:
                continue
            key = (box_server, target, msg_id)
            if key in seen:
                continue
            seen.add(key)
            by_server[box_server].append(
                Delivery(target, covered, msg_id, status, plan_mode, entry_ack_sender, sent_at=parsed_sent_at)
            )
        else:
            key = (target, msg_id)
            if key in seen:
                continue
            seen.add(key)
            by_server[None].append(
                Delivery(target, covered, msg_id, status, plan_mode, entry_ack_sender, sent_at=parsed_sent_at)
            )
    fallbacks_by_server = defaultdict(list)
    seen_fallbacks = set()
    raw_fallbacks = saved.get("deferred_fallbacks")
    if isinstance(raw_fallbacks, list):
        for entry in raw_fallbacks:
            if not isinstance(entry, dict):
                continue
            if fleet:
                _record_host_label(host_labels, entry)
            target = agent_id(entry.get("target"))
            raw_covered = entry.get("covered")
            failed_service = entry.get("failed_service")
            raw_excluded = entry.get("excluded", [])
            fleet_latch_published = entry.get("fleet_latch_published", False)
            failed_model = entry.get("failed_model", "")
            require_live_workspace = entry.get("require_live_workspace", False)
            workspace_id = entry.get("workspace_id")
            switched_model = entry.get("switched_model")
            pending_switch_model = entry.get("pending_switch_model")
            expected_cwd = entry.get("expected_cwd")
            raw_labels = entry.get("expected_labels")
            if (not target
                    or not isinstance(raw_covered, list) or not raw_covered
                    or not isinstance(failed_service, str) or not failed_service.strip()
                    or not safe_text(failed_service, 120)
                    or not isinstance(raw_excluded, list) or not all(isinstance(x, str) for x in raw_excluded)
                    or not isinstance(fleet_latch_published, bool)
                    or not isinstance(failed_model, str)
                    or not isinstance(require_live_workspace, bool)
                    or (workspace_id is not None and (not isinstance(workspace_id, str) or not workspace_id))
                    or (switched_model is not None and (not isinstance(switched_model, str) or not switched_model))
                    or (pending_switch_model is not None
                        and (not isinstance(pending_switch_model, str) or not pending_switch_model))
                    or (expected_cwd is not None and not isinstance(expected_cwd, str))
                    or (raw_labels is not None
                        and (not isinstance(raw_labels, dict) or not all(isinstance(k, str) for k in raw_labels)))):
                continue
            expected_labels = dict(raw_labels) if raw_labels is not None else None
            covered = {agent_id(item) for item in raw_covered if isinstance(item, str)} - {""}
            if len(covered) != len(raw_covered):
                continue
            failed_updated_at = _parse_epoch_seconds(
                entry.get("failed_updated_at", 0.0),
                min_value=0,
                max_value=max_written,
                min_inclusive=True,
                max_inclusive=True,
            )
            if failed_updated_at is None:
                continue
            fb = DeferredFallback(
                target,
                covered,
                failed_service,
                frozenset(raw_excluded),
                fleet_latch_published,
                failed_model=failed_model,
                failed_updated_at=failed_updated_at,
                require_live_workspace=require_live_workspace,
                workspace_id=workspace_id,
                switched_model=switched_model,
                pending_switch_model=pending_switch_model,
                expected_cwd=expected_cwd,
                expected_labels=expected_labels,
            )
            if fleet:
                box_server = entry.get("server_id")
                if not isinstance(box_server, str) or not box_server:
                    continue
                fkey = (box_server, target)
                if fkey in seen_fallbacks:
                    continue
                seen_fallbacks.add(fkey)
                fallbacks_by_server[box_server].append(fb)
            else:
                if target in seen_fallbacks:
                    continue
                seen_fallbacks.add(target)
                fallbacks_by_server[None].append(fb)
    if fleet:
        return dict(by_server), dict(fallbacks_by_server), host_labels
    return by_server[None], fallbacks_by_server[None]


def load_resume_deliveries(
    directory_fd,
    *,
    mode,
    server=None,
    leads=(),
    message_sha256="",
    fleet=False,
    max_age=RESUME_MIN_MAX_AGE_SECONDS,
    now=None,
):
    """Read and validate acknowledged/in-flight deliveries from latest.json for --resume."""
    return load_resume_state(
        directory_fd,
        mode=mode,
        server=server,
        leads=leads,
        message_sha256=message_sha256,
        fleet=fleet,
        max_age=max_age,
        now=now,
    )[0]


def send_environment(caller):
    env = dict(os.environ)
    for key in ("PASEO_HOST", "PASEO_AGENT_ID", ade_send_guard.ALLOW_ENV, ade_send_guard.ALLOW_REPLACED_ENV):
        env.pop(key, None)
    if caller:
        env["PASEO_AGENT_ID"] = caller
    return env


def queue_message(client, target, prompt, env):
    if isinstance(client, RemoteIdleClient):
        return client.queue_prompt(target, prompt, env)
    daemon_target = client.target
    host = daemon_target.socket_path if daemon_target.kind == "unix" else daemon_target.host_header
    try:
        argv = ["paseo", "--host", host, "send", "--no-wait", "--json", "--behavior", "queue", target, "--prompt", prompt]
        result = subprocess.run(
            argv,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=10, check=False, env=origin_env_for_argv("ade:tell-all-local", argv, env),
        )
    except subprocess.TimeoutExpired:
        return "send outcome unknown (timeout)"
    except OSError:
        return "send could not start"
    try:
        receipt = mapping(json.loads(result.stdout))
    except ValueError:
        receipt = {}
    if receipt.get("agentId") == target and receipt.get("status") in ("queued", "sent", "completed"):
        return receipt["status"]
    if not env.get("PASEO_AGENT_ID"):
        error = f'{receipt.get("message", "")}\n{result.stderr}'
        if ('"queue" needs an agent sender' in error
                or "Update the Paseo host to queue a message" in error):
            return "this Paseo version requires a local agent sender for queue delivery"
    return "send outcome unknown (unconfirmed response)"


def paseo_json(*args, env, allow_status_handshake=False):
    try:
        result = subprocess.run(["paseo", *args, "--json"], capture_output=True, text=True,
                                encoding="utf-8", timeout=10, check=False, env=env)
        payload = json.loads(result.stdout or result.stderr)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise DaemonError("Paseo CLI request did not return usable JSON") from exc
    if result.returncode == 0:
        return payload

    # Older daemons may complete the authenticated handshake without answering
    # the CLI's newer status RPC. The CLI reports that handshake in error.details.
    error = mapping(mapping(payload).get("error"))
    details = mapping(error.get("details"))
    if (allow_status_handshake and error.get("code") == "DAEMON_REQUEST_TIMEOUT"
            and details.get("connectedDaemon") == "reachable"):
        return details
    raise DaemonError("Paseo CLI request failed")


class RemoteIdleClient:
    """Use the local daemon's authenticated registered-host link for remote reads."""

    def __init__(self, server, endpoint, env, fleet_host=None):
        self.server = server
        self.endpoint = endpoint
        self.env = env
        self.fleet_host = fleet_host

    @contextmanager
    def connect(self):
        with PaseoClient(env=self.env, timeout=10).websocket() as root:
            with root.routed(self.server) as remote:
                if remote.server_info.get("serverId") != self.server:
                    raise DaemonError("live endpoint does not match its registered server ID")
                yield remote

    def verify_server(self):
        for attempt in range(2):
            try:
                with self.connect():
                    return
            except (TimeoutError, DaemonError) as exc:
                if not isinstance(exc, TimeoutError) and not str(exc).endswith("timed out"):
                    raise
                if attempt:
                    raise DaemonError("registered host verification timed out after two attempts") from None
                time.sleep(0.25)

    def queue_prompt(self, target, prompt, env):
        """Queue one prompt on this box over the registered route, once, with the caller as sender."""
        sender = (env.get("PASEO_AGENT_ID") or "").strip()
        if not agent_id(sender):
            return "this Paseo version requires a local agent sender for queue delivery"
        try:
            with PaseoClient(env=self.env, timeout=10).websocket() as root:
                with root.routed(self.server) as remote:
                    if remote.server_info.get("serverId") != self.server:
                        return "send could not start"
                    receipt = remote.send_agent_message(
                        target, prompt, sender=sender, sender_server=root.server_info.get("serverId"),
                        message_id=str(uuid.uuid4()))
        except (DaemonError, OSError, TimeoutError):
            return "send outcome unknown (unconfirmed response)"
        return receipt.get("deliveryStatus") or "sent"

    def list_agents(self, **_kwargs):
        with self.connect() as remote:
            return remote.fetch_agents(include_background=True, include_archived=False)

    def list_workspaces(self, **_kwargs):
        with self.connect() as remote:
            return remote.fetch_workspaces(include_background=True)

    def list_pending_permissions(self):
        with self.connect() as remote:
            return remote.list_pending_permissions(include_archived=False)

    def inspect_agent(self, ident, *, cli_shape=True):
        with self.connect() as remote:
            info = remote.fetch_agent(ident)
        if agent_id(info.get("id")) != ident or info.get("archivedAt") is not None:
            raise DaemonError("Remote agent could not be verified unarchived")
        return snapshot_to_inspect_dict(info) if cli_shape else info

    def iter_agent_timeline_pages(self, ident, *, limit):
        with self.connect() as remote:
            yield from remote.iter_agent_timeline_pages(ident, limit=limit)

    def get_agent_activity(self, ident, *, limit):
        return {}

    def list_models(self, provider):
        with self.connect() as remote:
            reply, _ = remote.rpc({"type": "list_provider_models_request", "provider": provider},
                                  expected_type="list_provider_models_response")
        models = reply.get("models")
        if reply.get("provider") != provider or reply.get("error") or not isinstance(models, list):
            raise DaemonError("Remote provider catalog unavailable")
        return models

    def local_latch_records(self):
        host = self.fleet_host
        if host is None or not host.ssh_alias:
            return None
        # The SSH alias comes from the operator's fleet inventory, keyed by server ID.
        # The fixed command verifies the default Paseo profile before reading latch state.
        command = 'cat "$HOME/.paseo/server-id" && "$HOME/src/djbclark-ade/bin/pi-default" --list-local-blocks'
        try:
            result = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                 "-o", "ConnectTimeout=3", "--", host.ssh_alias, command],
                capture_output=True, text=True, timeout=6, check=False,
            )
            observed, _, payload = result.stdout.partition("\n")
            if result.returncode or observed != self.server:
                return None
            view = json.loads(payload)
            if (isinstance(view, dict) and view.get("schema_version") == 1
                    and isinstance(view.get("blocked"), dict)):
                return view["blocked"]
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        return None

    def model_environment(self):
        # The model helper takes a direct endpoint. Never send the coordinator's
        # ambient daemon password to it. Scope the managed secret to its known WSS URL.
        env = self.env.copy()
        env.pop("PASEO_PASSWORD", None)
        endpoint = urlsplit(self.endpoint)
        if (endpoint.scheme == "wss" and endpoint.hostname == "bigmac.greyhound-sidemirror.ts.net"
                and endpoint.port in {None, 443, 7263}):
            try:
                env["PASEO_PASSWORD"] = ss_get_secret_bytes(
                    "PASEO_BIGMAC_DAEMON_PASSWORD", reason="Authenticate remote Paseo model switch",
                ).decode("utf-8")
            except (GhAppTokenError, UnicodeError):
                return None
        return env


def connected_idle_hosts(env):
    """Read the local daemon's registered online boxes and their CLI endpoints."""
    rows = paseo_json("host", "ls", env=env)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise DaemonError("Paseo host inventory is not a row list")
    return rows


def connected_endpoint(value):
    if not isinstance(value, str) or any(ch.isspace() for ch in value):
        return None
    try:
        url = urlsplit(value)
        if url.scheme not in {"ws", "wss", "tcp", "ssh"} or not url.hostname:
            return None
        if url.password or (url.username and url.scheme != "ssh") or url.query or url.fragment:
            return None
        return value
    except ValueError:
        return None


MAX_TRANSFER_BYTES = 128 * 1024 * 1024
MAX_TRANSFER_FILES = 20_000
MAX_AGENT_RECORD = 4 * 1024 * 1024
MAX_MANIFEST = 16 * 1024 * 1024
NATIVE = {"claude", "codex"}
READY = "native_paseo_transfer_ready"
HANDOFF = "cross_host_handoff_required"
SERVER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
HOST_ITEMS = [
    "Restore .env via sudo-secretspec and the destination's normal provisioning.",
    "Install destination dependencies and configure provider, daemon, MCP and launch settings.",
    "Recreate applicable cron, launchd and Paseo schedules and terminals.",
]
FALLBACK = ("Use an acknowledged cross-host /self-handoff or /paseo-handoff: "
            "push the Git branch and use create_workspace and create_agent on dest_server_id. "
            "Never delete archived Paseo agent records without operator approval.")
WATCH_SEPARATE = "Migrate standing WATCH all separately when retiring the primary host."


def safe_text(value, limit=4096):
    return isinstance(value, str) and 0 < len(value) <= limit and all(c.isprintable() for c in value)


def absolute_path(value):
    if not safe_text(value) or not Path(value).is_absolute() or ".." in Path(value).parts:
        raise ValueError("expected a safe absolute path")
    return Path(value)


def server_id(value):
    if not isinstance(value, str) or not SERVER_ID.fullmatch(value):
        raise ValueError("invalid Paseo server ID")
    return value


def _bounded_regular_with_stat(path, limit, *, dir_fd=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("expected a bounded regular JSON file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("JSON file exceeded the read limit")
    return data, info


def bounded_regular(path, limit, *, dir_fd=None):
    data, _ = _bounded_regular_with_stat(path, limit, dir_fd=dir_fd)
    return data


def _bounded_json_with_stat(path, limit, *, dir_fd=None):
    data, info = _bounded_regular_with_stat(path, limit, dir_fd=dir_fd)
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value, info


def bounded_json(path, limit, *, dir_fd=None):
    value, _ = _bounded_json_with_stat(path, limit, dir_fd=dir_fd)
    return value


def write_manifest(path, value):
    data = (json.dumps(value, ensure_ascii=True, indent=2) + "\n").encode()
    if len(data) > MAX_MANIFEST:
        raise ValueError("transfer manifest exceeds the size limit")
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = f".transfer-{uuid.uuid4().hex}"
    try:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent_fd)
        try:
            with os.fdopen(fd, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                existing = os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                existing = None
            if existing is not None and not stat.S_ISREG(existing.st_mode):
                raise ValueError("manifest output must be a regular file")
            os.replace(name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        finally:
            try:
                os.unlink(name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
    finally:
        os.close(parent_fd)


def tree_files(root, exclude=()):
    """Walk the same non-following directory entries the Transfer plugin sees."""
    if not root.exists():
        return
    if root.is_symlink() or not root.is_dir():
        raise ValueError("unsafe scan root")
    dirs = [root]
    files = 0
    while dirs:
        with os.scandir(dirs.pop()) as entries:
            for entry in entries:
                if entry.name in exclude:
                    continue
                if entry.is_dir(follow_symlinks=False):
                    dirs.append(Path(entry.path))
                else:
                    files += 1
                    if files > MAX_TRANSFER_FILES:
                        raise ValueError("file_count_over_20000")
                    yield Path(entry.path)


def agent_records(home):
    """Read records independently of daemon visibility, including archived agents."""
    records = defaultdict(list)
    root = home / "agents"
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        root_fd = os.open(root, dir_flags)
    except FileNotFoundError:
        return records
    try:
        for name in os.listdir(root_fd):
            if name.startswith("."):
                continue
            info = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode):
                raise ValueError("unsafe agent record directory")
            if not stat.S_ISDIR(info.st_mode):
                continue
            directory_fd = os.open(name, dir_flags, dir_fd=root_fd)
            try:
                for filename in os.listdir(directory_fd):
                    if filename.startswith(".") or not filename.endswith(".json"):
                        continue
                    row = bounded_json(filename, MAX_AGENT_RECORD, dir_fd=directory_fd)
                    wid = row.get("workspaceId")
                    if isinstance(wid, str):
                        records[wid].append(row)
            finally:
                os.close(directory_fd)
    except (OSError, ValueError) as exc:
        raise ValueError("Paseo agent record census unreadable or unsafe") from exc
    finally:
        os.close(root_fd)
    return records


def in_path(path, root):
    return path == root or root in path.parents


def protected_cwd(cwd):
    try:
        return in_path(Path.home().resolve(), absolute_path(cwd).resolve())
    except (OSError, ValueError, RuntimeError):
        return False


PLACEMENT_BOX = {"main": "LEAD", "worker": "WORKER", "workers": "WORKER", "other": "OTHER"}


def workspace_meta(row, registered, related=()):
    cwd = row.get("cwd")
    meta = registered.get(row["workspaceId"], {})
    if not meta and safe_text(cwd):
        # Older registry entries can have a different ID but the same cwd.
        matches = [r for r in registered.values() if r.get("cwd") == cwd]
        if matches and all((m.get("lead"), m.get("repo"), m.get("box")) ==
                           (matches[0].get("lead"), matches[0].get("repo"), matches[0].get("box"))
                           for m in matches):
            meta = matches[0]
    labels = [mapping(a.get("labels")) for a in related]
    repos = {r.strip() for label in labels if isinstance(r := label.get("ade.repo"), str) and r.strip()}
    repo = meta.get("repo") or (next(iter(repos)) if len(repos) == 1 else "")
    box = meta.get("box") or ""
    if not box:
        boxes = {b.strip().upper() for label in labels
                 if isinstance(b := label.get("ade.box"), str) and b.strip().upper() in ws_names.KINDS}
        if len(boxes) == 1:
            box = boxes.pop()
    if not box:
        placements = {PLACEMENT_BOX[p.strip().lower()] for label in labels
                      if isinstance(p := label.get("ade.placement"), str) and p.strip().lower() in PLACEMENT_BOX}
        if len(placements) == 1:
            box = placements.pop()
    if not box and safe_text(cwd) and (Path(cwd).name.endswith("-wt") or row.get("isolation") == "worktree"):
        box = "WORKTREE"
    if not repo and box and safe_text(cwd):
        repo = ws_names.repo_of(cwd)
    watch = (
        meta.get("box") == "WATCH"
        or any(
            (isinstance(b := label.get("ade.box"), str) and b.strip().upper() == "WATCH")
            or ws_names.is_watcher_role(label.get("ade.role"))
            for label in labels
        )
    )
    return {"repo": repo, "box": box, "lead": agent_id(meta.get("lead")), "watch": watch}


def registered_standing_watcher_id(env=None):
    """Return the load-watch registered watcher UUID, or None when proof is absent or unreadable."""
    source = env if isinstance(env, dict) else os.environ
    state_dir = Path(source.get("LW_STATE_DIR") or (Path.home() / ".local/state/load-watch"))
    path = state_dir / "watcher.json"
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("channel") != "paseo":
        return None
    target = data.get("target")
    if not isinstance(target, str) or not target.strip():
        return None
    try:
        return str(uuid.UUID(target.strip()))
    except ValueError:
        return None


def standing_watcher_row(row, watcher_id=None):
    """True when structured proof identifies the session as a standing watcher.

    Window display names are human UI labels and are never used (workspace-layout
    ruling 2026-11-25). Proof is the registered watcher id, `ade.box=WATCH`, or a
    watcher `ade.role`. Missing proof fails closed.
    """
    if not isinstance(row, dict):
        return False
    ident = agent_id(row.get("id"))
    if watcher_id and ident and ident == watcher_id:
        return True
    labels = _row_labels(row)
    if str(labels.get("ade.box") or "").strip().upper() == "WATCH":
        return True
    return ws_names.is_watcher_role(labels.get("ade.role"))


def reporting_closure(agents, roots, assignments):
    """Follow every explicit reporting edge, including a completed lead's predecessors."""
    members, aliases = set(roots), {}
    edges = {}
    for ident, row in agents.items():
        labels = mapping(row.get("labels"))
        edges[ident] = {agent_id(value) for value in (
            labels.get("ade.lead"), labels.get("paseo.parent-agent-id"),
            row.get("parentAgentId"), assignments.get(ident),
        )} - {"", ident}
    found = set()
    while members - found:
        for ident in sorted(members - found):
            for predecessor in succession.lineage(ident) - {ident}:
                aliases.setdefault(predecessor, ident)
        found.update(members)
        members.update(ident for ident, parents in edges.items()
                       if any(aliases.get(parent, parent) in members for parent in parents))
    return members, aliases, edges


def select_transfer(windows, agents, config, *, leads=(), repos=(), all_workspaces=False):
    registered = ws_names.all_registered_windows()
    grouped = defaultdict(list)
    for row in agents.values():
        grouped[row.get("workspaceId")].append(row)
    meta = {wid: workspace_meta(row, registered, grouped[wid]) for wid, row in windows.items()}
    # Protected workspaces and their agents are outside set automation.
    excluded = {wid for wid, row in windows.items()
                if protected_cwd(row.get("cwd")) or meta[wid]["watch"]}
    agents = {ident: row for ident, row in agents.items() if row.get("workspaceId") not in excluded}
    roots = {succession.effective_lead(lead) for lead in leads}
    if any(root not in agents for root in roots):
        raise ValueError("selected lead is absent from eligible local workspaces")
    selected = {wid for wid, values in meta.items() if wid not in excluded and
                (all_workspaces or (repos and values["repo"] in repos))}
    if repos or all_workspaces:
        for wid in sorted(selected):
            values = meta[wid]
            if values["lead"]:
                owner = succession.effective_lead(values["lead"])
                if owner in agents and not agents[owner].get("archivedAt"):
                    roots.add(owner)
            explicit = {agent_id(row.get("id")) for row in grouped[wid]
                        if not row.get("archivedAt") and mapping(row.get("labels")).get("ade.box") == "LEAD"}
            roots.update(explicit - {""})
            if values["box"] == "LEAD" and not (explicit or values["lead"]):
                top_level = [agent_id(row.get("id")) for row in grouped[wid]
                             if not row.get("archivedAt") and not row.get("parentAgentId")
                             and not mapping(row.get("labels")).get("ade.lead")
                             and not mapping(row.get("labels")).get("paseo.parent-agent-id")]
                if len(top_level) == 1:
                    roots.update(set(top_level) - {""})
    members, aliases, edges = reporting_closure(agents, roots, assignment_owners(config))
    claims = mapping(config.get("claims"))
    roles = mapping(config.get("roles"))
    identity = mapping(config.get("identity"))
    for claim in claims.values():
        claim = mapping(claim)
        if claim.get("revoked"):
            continue
        role = mapping(roles.get(claim.get("role_id")))
        owner = mapping(claim.get("owner") or role.get("owner"))
        if not all(identity.get(k) and identity[k] == owner.get(k) for k in ("host", "server")):
            continue
        if aliases.get(agent_id(owner.get("agent")), agent_id(owner.get("agent"))) not in members:
            continue
        for wid, row in windows.items():
            cwd = row.get("cwd")
            if wid not in excluded and safe_text(cwd) and any(
                isinstance(resource, str) and in_path(Path(resource), Path(cwd))
                for resource in claim.get("resources", [])
            ):
                selected.add(wid)
    root_repos = defaultdict(set)
    for root in roots:
        wid = agents[root].get("workspaceId")
        if wid in meta and meta[wid]["repo"]:
            root_repos[meta[wid]["repo"]].add(root)
    for wid, values in meta.items():
        owner = aliases.get(values["lead"], values["lead"])
        if wid not in excluded and (owner in members or
                (not owner and values["box"] in {*ws_names.KINDS, "WORKTREE"}
                 and len(root_repos[values["repo"]]) == 1)):
            selected.add(wid)
    selected.update(agents[ident].get("workspaceId") for ident in members)

    selected &= windows.keys() - excluded
    return members, roots, aliases, edges, selected, meta


def writer_status(windows, processes=None):
    roots = []
    try:
        roots = [absolute_path(w["cwd"]).resolve(strict=True) for w in windows]
        if not roots:
            return {"complete": True, "active": [], "unknown_count": 0}
        if processes is None:
            processes = process_table(strict=True)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        return {"complete": False, "active": [], "unknown_count": None,
                "error": "target cwd or process census unavailable"}
    pids = {pid for pid, proc in processes.items() if proc.name in BUILD_WRITERS}
    # Include descendants whose executable is a script or an unrecognized builder.
    while True:
        children = {pid for pid, proc in processes.items() if proc.parent in pids} - pids
        if not children:
            break
        pids.update(children)
    active, unknown = [], set()
    ordered = sorted(pids)
    failed = False
    for start in range(0, len(ordered), 128):
        batch = ordered[start:start + 128]
        try:
            result = subprocess.run(
                ["lsof", "-nP", "-a", "-d", "cwd", "-p", ",".join(map(str, batch)), "-F0pn"],
                capture_output=True, timeout=3, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            failed = True
            unknown.update(batch)
            continue
        paths, pid = {}, None
        for field in result.stdout.split(b"\0"):
            field = field.lstrip(b"\n")
            if field.startswith(b"p") and field[1:].isdigit():
                pid = int(field[1:])
            if field.startswith(b"n") and pid in batch:
                path = os.fsdecode(field[1:])
                try:
                    paths[pid] = absolute_path(path).resolve(strict=True)
                except (OSError, ValueError, RuntimeError):
                    pass
        if result.stderr or result.returncode not in (0, 1):
            failed = True
        for pid in batch:
            if pid not in paths:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    continue
                except OSError:
                    pass
                unknown.add(pid)
            elif any(in_path(paths[pid], root) for root in roots):
                active.append({"pid": pid, "process": clean(processes[pid].name),
                               "cwd": clean(str(paths[pid]), 512)})
    return {"complete": not (active or unknown or failed), "active": active[:20],
            "active_count": len(active), "unknown_count": len(unknown),
            "unknown_pids": sorted(unknown)[:20],
            "error": "lsof restricted, failed, or returned partial cwd data" if failed or unknown else None}


def transfer_git(cwd, *args, check=True, stdout=subprocess.PIPE):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    return subprocess.run(["git", "-C", str(cwd), *args], stdout=stdout, stderr=subprocess.PIPE,
                          check=check, env=env, timeout=120)


def transfer_file_size(path, root):
    if not in_path(path.parent.resolve(), root.resolve()):
        raise ValueError("escaping_workspace_path")
    info = path.lstat()
    if stat.S_ISREG(info.st_mode):
        return info.st_size
    if stat.S_ISLNK(info.st_mode):
        link = os.readlink(path)
        target = Path(os.path.abspath(path.parent / link))
        if os.path.isabs(link) or not in_path(target, root):
            raise ValueError("escaping_symlink")
        return len(os.fsencode(link))
    raise ValueError("unsupported_file_type")


def workspace_files(cwd):
    if cwd.is_symlink():
        raise ValueError("symlink_workspace_root")
    if protected_cwd(str(cwd)):
        raise ValueError("protected_workspace_root")
    if not cwd.is_dir():
        raise ValueError("missing_workspace_directory")
    git = transfer_git(cwd, "rev-parse", "--show-toplevel", check=False)
    head, ignored, size, blockers = None, False, 0, []
    if git.returncode == 0:
        if Path(os.fsdecode(git.stdout).rstrip("\n")).resolve() != cwd.resolve():
            raise ValueError("git_subdirectory")
        if os.path.lexists(cwd / ".gitmodules"):
            blockers.append("git_submodules")
        if transfer_git(cwd, "ls-files", "-u").stdout:
            blockers.append("unmerged_index")
        ignored = any(entry.startswith(b"!! ") for entry in transfer_git(
            cwd, "status", "--ignored", "--porcelain", "-z", "--untracked-files=normal").stdout.split(b"\0"))
        head_result = transfer_git(cwd, "rev-parse", "--verify", "HEAD", check=False)
        if head_result.returncode:
            blockers.append("git_head_missing")
        else:
            head = head_result.stdout.decode("ascii").strip()
        names = {name for name in transfer_git(
            cwd, "ls-files", "-z", "--cached", "--others", "--exclude-standard").stdout.split(b"\0") if name}
        if len(names) > MAX_TRANSFER_FILES:
            raise ValueError("file_count_over_20000")
        files = (cwd / os.fsdecode(name) for name in names)
        if head and not blockers:
            # Use the plugin's actual bundle inputs, including unreachable-from-HEAD refs.
            with tempfile.TemporaryDirectory(prefix="ade-transfer-") as tmp:
                bundle = Path(tmp) / "workspace.bundle"
                transfer_git(cwd, "bundle", "create", str(bundle), "--all", "HEAD")
                size += bundle.stat().st_size
            if size > MAX_TRANSFER_BYTES:
                blockers.append("git_bundle_over_128_mib")
            with tempfile.TemporaryFile() as patch:
                transfer_git(cwd, "diff", "--cached", "--binary", "HEAD", stdout=patch)
                size += patch.tell()
    else:
        if b"not a git repository" not in git.stderr:
            raise ValueError("git_repository_check_failed")
        names = None
        files = tree_files(cwd, {".git", "node_modules", ".venv", "__pycache__"})
    count = len(names) if names is not None else 0
    for path in files:
        if names is None:
            count += 1
        try:
            size += transfer_file_size(path, cwd)
        except FileNotFoundError:
            if names is None:
                raise
            # The plugin transports tracked deletions as metadata.
        if size > MAX_TRANSFER_BYTES:
            blockers.append("workspace_over_128_mib")
            break
    return head, ignored, size, count, blockers


def claude_project(cwd):
    # Match the plugin's JavaScript UTF-16 hash for unusually long project paths.
    raw = cwd.encode("utf-16-le")
    units = [int.from_bytes(raw[i:i + 2], "little") for i in range(0, len(raw), 2)]
    escaped = re.sub(r"[^a-zA-Z0-9]", "-", "".join(map(chr, units)))
    if len(escaped) <= 200:
        return escaped
    digest = 0
    for unit in units:
        digest = (31 * digest + unit) & 0xffffffff
    digest = abs(digest - 2**32 if digest >= 2**31 else digest)
    suffix = ""
    while digest:
        digest, digit = divmod(digest, 36)
        suffix = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + suffix
    return escaped[:200] + "-" + (suffix or "0")


class Transcripts:
    def __init__(self):
        self.codex = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
        self.claude = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
        self.rollouts = None

    def size(self, provider, session, cwd):
        if provider == "claude":
            root = self.claude / "projects" / claude_project(str(cwd))
            paths = [root / f"{session}.jsonl", *tree_files(root / session)]
        else:
            root = self.codex
            if self.rollouts is None:
                rollouts = defaultdict(list)
                for subdir in ("sessions", "archived_sessions"):
                    for path in tree_files(root / subdir):
                        match = re.search(r"-([0-9a-fA-F-]{36})\.jsonl$", path.name)
                        if match:
                            rollouts[match[1].lower()].append(path)
                self.rollouts = rollouts
            paths = self.rollouts.get(session, [])
        if not paths:
            raise ValueError("native_transcript_unavailable")
        return sum(transfer_file_size(p, root) for p in paths)


def persisted_session(row):
    return agent_id(mapping(row.get("persistence")).get("sessionId"))


def role_actions(config, members):
    identity = mapping(config.get("identity"))
    actions = []
    for role_id, role in sorted(mapping(config.get("roles")).items()):
        role = mapping(role)
        owner = mapping(role.get("owner"))
        ident = agent_id(owner.get("agent"))
        if (ident in members and role.get("state") == "active" and safe_text(role_id, 128)
                and all(identity.get(k) and owner.get(k) == identity[k] for k in ("host", "server"))):
            claims = [cid for cid, claim in sorted(mapping(config.get("claims")).items())
                      if safe_text(cid, 128) and mapping(claim).get("role_id") == role_id
                      and not mapping(claim).get("revoked")]
            actions.append({"role_id": role_id, "old_agent_id": ident, "source_claim_ids": claims})
    return actions


def verified_paseo_home(server):
    home = resolve_paseo_home()
    if bounded_regular(home / "server-id", 256).decode("ascii").strip() != server:
        raise ValueError("local Paseo record store does not match the selected daemon")
    return home


def read_transfer_inventory(client, server):
    rows = {}
    for row in client.list_agents(include_background=True, include_archived=True):
        ident = agent_id(row.get("id"))
        if ident and local_row(row, server):
            rows[ident] = row
    return rows, local_workspaces(client, server)


def topology_labels(row):
    return {key: value for key, value in mapping(row.get("labels")).items()
            if key in {"ade.lead", "ade.repo", "ade.box", "ade.placement", "ade.role", "paseo.parent-agent-id"} and safe_text(value, 240)}


def preflight_workspace(window, records, live, transcripts, *, persisted_records=None):
    issues, agents = [], []
    wid = window["workspaceId"]
    try:
        cwd = absolute_path(window.get("cwd"))
    except ValueError:
        cwd = None
        issues.append("missing_or_invalid_workspace_cwd")
    persisted_ids = {agent_id(row.get("id")) for row in (records if persisted_records is None else persisted_records)}
    if any(ident not in persisted_ids and row.get("workspaceId") == wid for ident, row in live.items()):
        issues.append("daemon_agent_missing_disk_record")
    if any(row.get("workspaceId") == wid and row.get("status") in ACTIVE for row in live.values()):
        issues.append("active_agents_require_quiesce")
    seen, transcript_bytes = set(), 0
    for row in sorted(records, key=lambda row: agent_id(row.get("id"))):
        ident, session = agent_id(row.get("id")), persisted_session(row)
        provider = clean(row.get("provider"), 64)
        if not ident or not session:
            issues.append("snap.skipped: missing_or_invalid_persistence_session_id")
        if provider not in NATIVE or provider != row.get("provider"):
            issues.append(f"snap.skipped: unsupported_provider ({provider or 'unknown'})")
        elif cwd and session and session not in seen:
            try:
                transcript_bytes += transcripts.size(provider, session, cwd)
            except (OSError, ValueError, RuntimeError):
                issues.append("native_transcript_unavailable_or_unsafe")
        if session in seen:
            issues.append("duplicate_native_session_id")
        if session:
            seen.add(session)
        agents.append({
            "old_agent_id": ident, "session_id": session, "provider": provider,
            "title": clean(row.get("title")), "labels": topology_labels(row),
            "archived": bool(row.get("archivedAt")),
            "status": clean(live.get(ident, {}).get("status")) or "unlisted",
        })
    if transcript_bytes > MAX_TRANSFER_BYTES:
        issues.append("transcripts_over_128_mib")
    head, ignored, size, count = None, False, 0, None
    try:
        if cwd:
            head, ignored, size, count, file_issues = workspace_files(cwd)
            issues.extend(file_issues)
    except ValueError as exc:
        issues.append(clean(str(exc), 100))
    except (OSError, RuntimeError, subprocess.SubprocessError):
        issues.append("filesystem_or_git_probe_failed")
    if transcript_bytes + size > MAX_TRANSFER_BYTES:
        issues.append("snapshot_over_128_mib")
    return {"source_workspace_id": wid, "cwd": str(cwd) if cwd else None, "head": head,
            "source_isolation": clean(window.get("isolation")),
            "has_ignored": ignored, "copy_required": ignored and window.get("isolation") == "worktree",
            "files": count, "workspace_bytes": size, "transcript_bytes": transcript_bytes,
            "agents": agents, "blockers": sorted(set(issues)),
            "classification": HANDOFF if issues else READY}


MIN_AGENT_PREFIX_HEX = 8
UUID_PREFIX_RE = re.compile(
    r"^[0-9a-f]{8}(?:-[0-9a-f]{0,4}(?:-[0-9a-f]{0,4}(?:-[0-9a-f]{0,4}(?:-[0-9a-f]{0,12})?)?)?)?$"
)


def parse_agent_selectors(values):
    """Flatten repeatable --agents ID[,ID...] options into normalized non-empty tokens."""
    tokens = []
    for raw in values or ():
        if not isinstance(raw, str):
            raise ValueError("invalid --agents value")
        for part in raw.split(","):
            token = part.strip().lower()
            if not token:
                raise ValueError("empty agent ID in --agents")
            tokens.append(token)
    return tokens


def resolve_agent_selectors(tokens, roster_ids, host_ids=None):
    """Resolve full UUIDs or unique >=8-hex prefixes; fail closed on short, unknown, or host-ambiguous IDs."""
    all_ids = set(roster_ids) if host_ids is None else (set(host_ids) | set(roster_ids))
    ordered_all = sorted(all_ids)
    resolved = set()
    for token in tokens:
        if not UUID_PREFIX_RE.fullmatch(token):
            raise ValueError(
                f"invalid agent selector {clean(token, 64)!r}: "
                f"expected a full UUID or a UUID prefix of at least {MIN_AGENT_PREFIX_HEX} hex characters"
            )
        if token in all_ids:
            if token not in roster_ids:
                raise ValueError(f"unknown agent selector {clean(token, 64)!r}: not found in transfer roster")
            resolved.add(token)
            continue
        matches = [ident for ident in ordered_all if ident.startswith(token)]
        if not matches:
            raise ValueError(f"unknown agent selector {clean(token, 64)!r}: not found in transfer roster")
        if len(matches) > 1:
            preview = ", ".join(matches[:5])
            suffix = ", ..." if len(matches) > 5 else ""
            raise ValueError(
                f"ambiguous agent selector {clean(token, 64)!r}: matches {len(matches)} agents ({preview}{suffix})"
            )
        match = matches[0]
        if match not in roster_ids:
            raise ValueError(f"unknown agent selector {clean(token, 64)!r}: not found in transfer roster")
        resolved.add(match)
    return resolved


def live_only_reasons(disk_row, live_row):
    """Return exclusion reasons for --live-only (archived, closed, ade.retired=1)."""
    reasons = []
    if bool((disk_row or {}).get("archivedAt")) or bool((live_row or {}).get("archivedAt")):
        reasons.append("archived")
    status = clean((live_row or {}).get("status") or (disk_row or {}).get("status"), 64).lower()
    if status == "closed":
        reasons.append("closed")
    live_labels = mapping((live_row or {}).get("labels"))
    disk_labels = mapping((disk_row or {}).get("labels"))
    retired_val = live_labels.get("ade.retired")
    if retired_val is None:
        retired_val = disk_labels.get("ade.retired")
    if truthy_label(retired_val):
        reasons.append("retired")
    return reasons


def transfer_plan(args, client):
    source = server_id(client.status().get("serverId"))
    if source == args.dest_server:
        raise ValueError("source and destination Paseo server IDs must differ")
    root = absolute_path(args.dest_root)
    live, windows = read_transfer_inventory(client, source)
    disk = agent_records(verified_paseo_home(source))
    agents = {agent_id(row.get("id")): row for rows in disk.values() for row in rows if agent_id(row.get("id"))}
    agents.update({ident: agents.get(ident, {}) | row for ident, row in live.items()})
    all_host_ids = set(agents)
    agent_tokens = parse_agent_selectors(getattr(args, "agents", ()))
    live_only = bool(getattr(args, "live_only", False))
    has_workspace_selector = bool(args.lead or args.repo or args.all_workspaces)
    if not (has_workspace_selector or agent_tokens):
        raise ValueError("transfer-plan requires one of --lead, --repo, --all, or --agents")
    config = ade_coord.config() or {}
    members, roots, aliases, edges, selected, meta = select_transfer(
        windows, agents, config,
        leads=args.lead, repos=args.repo,
        all_workspaces=args.all_workspaces or not has_workspace_selector,
    )
    if not selected:
        raise ValueError("no eligible workspace matched the transfer selection")
    wid_disk_by_id = {}
    wid_live_by_id = {}
    wid_roster = {}
    for wid in selected:
        wid_disk_by_id[wid] = {agent_id(row.get("id")): row for row in disk[wid] if agent_id(row.get("id"))}
        wid_live_by_id[wid] = {ident: row for ident, row in live.items() if row.get("workspaceId") == wid}
        wid_roster[wid] = set(wid_disk_by_id[wid]) | set(wid_live_by_id[wid])
    roster_ids = set().union(*wid_roster.values()) if wid_roster else set()
    wanted_agents = resolve_agent_selectors(agent_tokens, roster_ids, host_ids=all_host_ids) if agent_tokens else None
    if not has_workspace_selector and wanted_agents is not None:
        selected = {wid for wid in selected if wid_roster[wid] & wanted_agents}
    filtering = bool(live_only or wanted_agents is not None)
    excluded_agents = []
    selected_agent_ids = set()
    kept_by_wid = {}
    if filtering:
        for wid in sorted(selected):
            kept = set()
            for ident in sorted(wid_roster[wid]):
                reasons = []
                if live_only:
                    reasons.extend(live_only_reasons(wid_disk_by_id[wid].get(ident), wid_live_by_id[wid].get(ident)))
                if wanted_agents is not None and ident not in wanted_agents:
                    reasons.append("not_in_agents")
                if reasons:
                    excluded_agents.append({"agent_id": ident, "reason": ", ".join(reasons)})
                else:
                    kept.add(ident)
            if wanted_agents is not None:
                for row in disk[wid]:
                    if not agent_id(row.get("id")):
                        excluded_agents.append({
                            "agent_id": clean(row.get("id"), 64) or None,
                            "reason": "invalid_agent_id",
                        })
            if kept:
                kept_by_wid[wid] = kept
                selected_agent_ids.update(kept)
        selected = set(kept_by_wid)
        if not selected:
            raise ValueError("no eligible agents matched the transfer selection")
        excluded_agents.sort(key=lambda item: (item["agent_id"] is None, item["agent_id"] or ""))
    transcripts = Transcripts()
    order = {"LEAD": 0, "WORKER": 1, "WORKTREE": 2, "OTHER": 4}
    imported_ids = set()
    output = []
    for wid in sorted(selected, key=lambda wid: (order.get(meta[wid]["box"], 3), meta[wid]["repo"],
                                                 meta[wid]["box"], wid)):
        if not ws_names.WKS_RE.fullmatch(wid):
            raise ValueError("invalid source workspace ID")
        if filtering:
            kept = kept_by_wid[wid]
            ws_records = [row for row in disk[wid]
                          if agent_id(row.get("id")) in kept or (not agent_id(row.get("id")) and wanted_agents is None)]
        else:
            ws_records = disk[wid]
        window = preflight_workspace(windows[wid], ws_records, live, transcripts, persisted_records=disk[wid])
        slug = re.sub(r"[^a-z0-9]+", "-", clean(windows[wid].get("name") or windows[wid].get("title"), 80).lower()).strip("-")
        window.update(box=meta[wid]["box"], repo=clean(meta[wid]["repo"]),
                      destination_cwd=str(root / f"{slug or 'workspace'}-{wid}"),
                      recommended_mode="Copy")
        for row in window["agents"]:
            ident = row["old_agent_id"]
            imported_ids.add(ident)
            raw_parent = agent_id(row["labels"].get("ade.lead"))
            owner = aliases.get(raw_parent, raw_parent)
            if not owner and ident not in roots:
                candidates = {aliases.get(p, p) for p in edges.get(ident, ())} & members
                if not candidates and meta[wid]["box"] in {"WORKER", "WORKTREE", "OTHER"}:
                    registered_owner = meta[wid]["lead"]
                    if registered_owner:
                        candidates.add(aliases.get(registered_owner, registered_owner))
                    else:
                        candidates.update(root for root in roots if meta[wid]["repo"] and
                                          meta.get(agents[root].get("workspaceId"), {}).get("repo") == meta[wid]["repo"])
                if len(candidates) == 1:
                    owner = candidates.pop()
            row["old_lead_id"] = owner
        output.append(window)
    excluded_ids = {e["agent_id"] for e in excluded_agents if e.get("agent_id")}
    if has_workspace_selector:
        role_scope_members = set(members)
    else:
        role_scope_members, _, _ = reporting_closure(agents, wanted_agents, assignment_owners(config))
    excluded_roles = role_actions(config, (role_scope_members | excluded_ids) - imported_ids)
    selected_live_ids = selected_agent_ids if filtering else {
        ident for wid in selected for ident in wid_live_by_id[wid]
    }
    parity_providers = (
        {row["provider"] for w in output for row in w["agents"]}
        | {row.get("provider") for ident, row in live.items() if ident in selected_live_ids}
    ) & set(ade_host_parity.PROVIDERS)
    parity_report = None
    if args.dest_parity_report:
        try:
            parity_report = bounded_json(args.dest_parity_report, 64 * 1024)
        except (OSError, ValueError):
            pass
    parity_blocker = ade_host_parity.validate_report(parity_report, args.dest_server, parity_providers)
    manifest = {
        "version": 1, "source_server_id": source, "dest_server_id": args.dest_server,
        "destination_parity": {"providers": sorted(parity_providers), "ok": parity_blocker is None,
                               "blocker": parity_blocker},
        "dest_root": str(root), "leads": sorted(roots & imported_ids) if filtering else sorted(roots),
        "workspaces": output,
        "excluded": excluded_agents,
        "coordination_roles": role_actions(config, imported_ids),
        "excluded_coordination_roles": excluded_roles,
        "eligible_for_native_set": all(w["classification"] == READY for w in output) and not excluded_roles and parity_blocker is None,
        "native_transfer_limits": {
            "native_providers": sorted(NATIVE),
            # Measured 2026-12-24 (runner parity #1839 follow-up): grok and cursor seats
            # classify cross_host_handoff_required by design until their session snapshot
            # coverage lands; route them through the manual JSONL path deliberately.
            "note": "providers outside native_providers have no native session-snapshot "
                    "coverage and are classified cross_host_handoff_required; transfer them "
                    "via the acknowledged cross-host handoff path, not by editing NATIVE",
        },
        "recommended_mode": "Copy",
        "handoff_guidance": FALLBACK,
        "watch_guidance": WATCH_SEPARATE,
    }
    if args.output:
        write_manifest(args.output, manifest)
    return manifest


def labels_match(source, current, expected, next_lead=None, next_parent=None, *, check_rewrites=False):
    labels = topology_labels(current)
    original = source["labels"]
    if not isinstance(original, dict):
        return False
    cur_labels = mapping(current.get("labels"))
    provenance = cur_labels.get("ade.transferred_from")
    if provenance == expected:
        # A previous apply may have completed its label writes before a later step failed.
        expected_lead = next_lead if next_lead is not None else original.get("ade.lead")
        expected_parent = next_parent if next_parent is not None else original.get("paseo.parent-agent-id")
        labels = {k: v for k, v in labels.items() if k not in {"ade.lead", "paseo.parent-agent-id"}}
        original = {k: v for k, v in original.items() if k not in {"ade.lead", "paseo.parent-agent-id"}}
        if check_rewrites:
            if cur_labels.get("ade.lead") != expected_lead:
                return False
            if cur_labels.get("paseo.parent-agent-id") != expected_parent:
                return False
    elif provenance or labels.get("ade.lead") != original.get("ade.lead"):
        return False
    return labels == original


def destination_inventory(client, server):
    if client.status().get("serverId") != server:
        raise ValueError("run transfer-rebind on the destination host with its local Paseo daemon")
    live, windows = read_transfer_inventory(client, server)
    # Paseo list/inspect summaries omit persistence.sessionId. Read destination
    # records only after verifying the daemon identity and intersect with its inventory.
    disk = agent_records(verified_paseo_home(server))
    by_workspace = defaultdict(list)
    for wid, records in disk.items():
        for record in records:
            ident = agent_id(record.get("id"))
            if ident in live and live[ident].get("workspaceId") == wid:
                # Some summaries omit labels for archived tabs. The persisted
                # record supplies them, as well as the native session UUID.
                by_workspace[wid].append((ident, live[ident] | record | {"status": live[ident].get("status")}))
    return windows, by_workspace


def plan_rebind(args, client, manifest):
    server = args.dest_server
    if (manifest.get("version") != 1 or manifest.get("dest_server_id") != server
            or server_id(manifest.get("source_server_id")) == server):
        raise ValueError("manifest version or source/destination identity mismatch")
    source_server = manifest["source_server_id"]
    root = absolute_path(manifest.get("dest_root"))
    windows, candidates = destination_inventory(client, server)
    matches, sources, workspace_ids, pins, blockers = {}, {}, {}, [], []
    old_workspaces, new_workspaces = set(), set()
    if not isinstance(manifest.get("workspaces"), list) or not manifest["workspaces"]:
        raise ValueError("manifest must contain workspaces")
    for workspace in manifest["workspaces"]:
        old_wid = workspace["source_workspace_id"]
        cwd = absolute_path(workspace["destination_cwd"])
        if (not isinstance(old_wid, str) or not ws_names.WKS_RE.fullmatch(old_wid)
                or old_wid in old_workspaces or cwd.parent != root):
            raise ValueError("invalid or duplicate manifest workspace")
        old_workspaces.add(old_wid)
        found = [wid for wid, row in windows.items()
                 if row.get("cwd") == str(cwd) and row.get("isolation") == "local"]
        if len(found) != 1 or not ws_names.WKS_RE.fullmatch(found[0]) or found[0] in new_workspaces:
            blockers.append({"source_workspace_id": old_wid, "reason": "destination workspace missing or ambiguous"})
            continue
        new_wid = found[0]
        new_workspaces.add(new_wid)
        workspace_ids[old_wid] = new_wid
        if windows[new_wid].get("background"):
            blockers.append({"source_workspace_id": old_wid, "reason": "destination workspace is background"})
        if workspace.get("head"):
            head = transfer_git(cwd, "rev-parse", "--verify", "HEAD", check=False)
            if head.returncode or os.fsdecode(head.stdout).strip() != workspace["head"]:
                blockers.append({"source_workspace_id": old_wid, "reason": "destination Git HEAD mismatch"})
        if workspace.get("box") in {"LEAD", "OTHER"}:
            pins.append(new_wid)
        expected_count = len(workspace["agents"])
        if len(candidates[new_wid]) != expected_count:
            blockers.append({"source_workspace_id": old_wid, "reason": "destination session count mismatch"})
        for row in workspace["agents"]:
            old = agent_id(row.get("old_agent_id"))
            session = agent_id(row.get("session_id"))
            provider = row.get("provider")
            if old in sources or not old:
                blockers.append({"source_workspace_id": old_wid, "reason": "missing or duplicate source agent ID"})
                continue
            sources[old] = row
            eligible = [(new, current) for new, current in candidates[new_wid]
                        if new != old and session and persisted_session(current) == session
                        and provider in NATIVE and current.get("provider") == provider
                        and (not row.get("title") or clean(current.get("title")) == row["title"])
                        and bool(current.get("archivedAt")) is row.get("archived")
                        and labels_match(row, current, f"{source_server}:{old}")]
            if len(eligible) != 1:
                blockers.append({"old_agent_id": old, "reason": "destination session missing or ambiguous"})
                continue
            matches[old] = eligible[0]
    new_ids = {new for new, _ in matches.values()}
    if len(new_ids) != len(matches) or new_ids & sources.keys():
        blockers.append({"reason": "destination identities are reused or overlap source identities"})
    leads = {agent_id(old) for old in manifest["leads"]}
    if not leads <= matches.keys():
        blockers.append({"reason": "one or more selected leads did not match"})
    remapped = {old: new for old, (new, _) in matches.items()}
    lead_map = {old: remapped[old] for old in sorted(leads & remapped.keys())}
    updates = []
    for old, (new, current) in sorted(matches.items()):
        prior = agent_id(sources[old].get("old_lead_id"))
        changes = {"ade.transferred_from": f"{source_server}:{old}"}
        if prior and prior in remapped:
            changes["ade.lead"] = remapped[prior]
            lead_map[prior] = remapped[prior]
            old_label = agent_id(sources[old]["labels"].get("ade.lead"))
            if old_label:
                if old_label in lead_map and lead_map[old_label] != remapped[prior]:
                    blockers.append({"old_agent_id": old, "reason": "conflicting lead remapping"})
                lead_map[old_label] = remapped[prior]
        elif prior and prior in sources:
            blockers.append({"old_agent_id": old, "reason": "in-set lead is unresolved"})
        old_parent = agent_id(sources[old]["labels"].get("paseo.parent-agent-id"))
        if old_parent and old_parent in remapped:
            changes["paseo.parent-agent-id"] = remapped[old_parent]
        elif old_parent and old_parent in sources:
            blockers.append({"old_agent_id": old, "reason": "in-set parent is unresolved"})
        if not labels_match(sources[old], current, changes["ade.transferred_from"],
                            changes.get("ade.lead"), changes.get("paseo.parent-agent-id"),
                            check_rewrites=True):
            blockers.append({"old_agent_id": old, "reason": "destination label conflicts with recorded provenance"})
        if current.get("status") in ACTIVE:
            blockers.append({"old_agent_id": old, "reason": "matched destination agent is active"})
        updates.append({"old_agent_id": old, "new_agent_id": new, "labels": changes})
    orientations = []
    for old in sorted(leads & remapped.keys()):
        covered = {old}
        while True:
            children = {worker for worker, row in sources.items() if row.get("old_lead_id") in covered}
            if children <= covered:
                break
            covered.update(children)
        worker_map = {worker: remapped[worker] for worker in sorted((covered - {old}) & remapped.keys())}
        data = {"agentId": remapped[old], "workspaceIds": list(workspace_ids.values()), "workers": worker_map}
        orientations.append({"agent_id": remapped[old],
                             "message": "Workspace set imported. Use these destination identities. "
                             "Keep dispatch paused until coordination handoffs and source retirement are verified.\n"
                             + json.dumps(data, ensure_ascii=True, sort_keys=True)})
    actions = []
    for action in manifest["coordination_roles"]:
        old = agent_id(action.get("old_agent_id"))
        role = action.get("role_id")
        if not safe_text(role, 128):
            raise ValueError("invalid coordination role in manifest")
        next_agent = remapped.get(old)
        if not next_agent:
            blockers.append({"role_id": role, "old_agent_id": old,
                             "reason": "coordination role owner has no matched destination agent"})
        actions.append({"command": ["ade-coord", "handoff", "transfer"], "role_id": role,
                        "source_claim_ids": [clean(cid, 128) for cid in action["source_claim_ids"]],
                        "next_owner": {"server": server, "agent": next_agent},
                        "status": "awaiting_source_claim_release_proof_and_source_controller",
                        "required_request_fields": ["next_owner.host", "attempt_id", "checkpoint_path"]})
    return {"mode": "apply" if args.apply else "dry-run", "dest_server_id": server, "blockers": blockers,
            "workspace_ids": workspace_ids, "lead_ids": lead_map, "label_updates": updates,
            "pin_workspace_ids": pins, "coordination_actions": actions, "host_items": HOST_ITEMS,
            "orientation": orientations}



def queue_orientation(client, server, orientation, caller, *, reconcile_unsent=()):
    """Reserve one orientation send per imported lead, including across retries."""
    ident = orientation["agent_id"]
    directory = verified_paseo_home(server) / "ade-transfer-orientations"
    name = f"{ident}.json"
    receipt = directory / name
    env = send_environment(caller)
    with state_directory(directory, create=True) as directory_fd:
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory_fd)
        except FileExistsError:
            try:
                recorded = bounded_json(receipt, 1024).get("status")
            except ValueError:
                recorded = None
            if recorded in ("queued", "sent", "completed"):
                return recorded
            if recorded == "pending" and ident in reconcile_unsent:
                os.unlink(name, dir_fd=directory_fd)
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory_fd)
            else:
                return "previous orientation outcome unknown"
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write('{"status":"pending"}\n')
            stream.flush()
            os.fsync(stream.fileno())
        status = queue_message(client, ident, orientation["message"], env)
        if status in ("queued", "sent", "completed"):
            write_manifest(receipt, {"status": status})
        elif status in ("send could not start", "this Paseo version requires a local agent sender for queue delivery"):
            os.unlink(name, dir_fd=directory_fd)
        return status


def transfer_rebind(args, client, caller):
    manifest = bounded_json(args.source_manifest, MAX_MANIFEST)
    result = plan_rebind(args, client, manifest)
    if not args.apply or result["blockers"]:
        return result
    providers = {row["provider"] for w in manifest["workspaces"] for row in w["agents"]}
    try:
        parity = ade_host_parity.check_destination(args.dest_server, providers, claude_dirs=args.claude_config_dir)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        result["blockers"].append({"reason": "destination_parity_unverified"})
        return result
    if not parity["ok"]:
        result["blockers"].append({"reason": "destination_parity_failed", "missing": parity["missing"]})
        return result
    if caller in {row["agent_id"] for row in result["orientation"]}:
        result["blockers"].append({"reason": "run apply outside the destination lead's turn"})
        return result
    sources = {row["old_agent_id"]: row for w in manifest["workspaces"] for row in w["agents"]}
    source_windows = {row["old_agent_id"]: w["source_workspace_id"]
                      for w in manifest["workspaces"] for row in w["agents"]}
    result["applied"] = {"labels": [], "pins": [], "orientation": []}
    applied = result["applied"]
    try:
        for row in result["label_updates"]:
            ident = row["new_agent_id"]
            fresh = client.inspect_agent(ident, cli_shape=False)
            if (agent_id(fresh.get("id")) != ident or not local_row(fresh, args.dest_server)
                    or fresh.get("status") in ACTIVE):
                raise DaemonError("destination agent changed before label update")
            old = row["old_agent_id"]
            source = sources[old]
            if (fresh.get("workspaceId") != result["workspace_ids"][source_windows[old]]
                    or fresh.get("provider") != source["provider"]
                    or bool(fresh.get("archivedAt")) != source["archived"]
                    or not labels_match(source, fresh, row["labels"]["ade.transferred_from"],
                                        row["labels"].get("ade.lead"),
                                        row["labels"].get("paseo.parent-agent-id"),
                                        check_rewrites=True)):
                raise DaemonError("destination agent metadata changed before label update")
            current = mapping(fresh.get("labels"))
            if any(current.get(key) != value for key, value in row["labels"].items()):
                client.update_agent_labels(ident, row["labels"])
            applied["labels"].append(ident)
        for wid in result["pin_workspace_ids"]:
            client.set_workspace_pinned(wid)
            applied["pins"].append(wid)
        reconcile = set(getattr(args, "reconcile_unsent_orientation", ()))
        for orientation in result["orientation"]:
            ident = orientation["agent_id"]
            fresh = client.inspect_agent(ident, cli_shape=False)
            if (agent_id(fresh.get("id")) != ident or not local_row(fresh, args.dest_server)
                    or fresh.get("archivedAt") or fresh.get("status") != "idle"
                    or fresh.get("pendingPermissions") != []
                    or permissions_by_agent(client, args.dest_server).get(ident)):
                raise DaemonError("destination lead is not idle and clear of permission requests")
            status = queue_orientation(client, args.dest_server, orientation, caller,
                                       reconcile_unsent=reconcile)
            applied["orientation"].append({"agent_id": ident, "status": status})
            if status not in {"queued", "sent", "completed"}:
                raise DaemonError("orientation outcome is uncertain")
    except (DaemonError, OSError) as exc:
        # Preserve the completed-step inventory without exposing daemon responses.
        result["blockers"].append({"reason": "apply incomplete; check applied steps and destination state",
                                   "error_type": type(exc).__name__,
                                   "recovery": "Inspect the destination timeline; if confirmed unsent, rerun with --reconcile-unsent-orientation <DEST_LEAD_ID>."})
    return result


LOOSE_COMMAND = re.compile(r"^[/\$]loose(?=\s|$)", re.IGNORECASE)
QUOTA_KIND = "bulk"


def quota_pool(provider, model):
    provider_part, _, summary_model = (provider or "").partition("/")
    provider, model = provider_part, model or summary_model
    namespace = model.partition("/")[0].lower()
    if provider in {"pi", "opencode"} and namespace in router.pi_account_providers():
        service, account = router.pi_account_providers()[namespace]
        return service, account, namespace
    service = router.dispatch_service_name(provider, model)
    if service in router.PI_ACCOUNT_POOLS or (provider in {"pi", "opencode"} and service == "opencode-go"):
        return "", None, ""
    return service, None, service


def sweep_model(info):
    model = snapshot_to_inspect_dict(info)["Model"] or ""
    if model == "-":
        model = (info.get("provider") or "").partition("/")[2]
    return model if isinstance(model, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/+@-]*", model) else ""


def sweep_account_reading(info, service, account):
    aliases = (router.POLICY.get("routing") or {}).get("sweep_account_labels") or {}
    label = aliases.get(service, {}).get(account, account)
    readings = info.get("pi_account_readings") or {}
    return readings.get(account) or readings.get(label) or {}


def quota_reason(provider, model, quota, latches, *, repo=None, cap=None, require_reading=False, elapsed=0.0):
    service, account, key = quota_pool(provider, model)
    if not key:
        return "quota-unknown"
    blocked = "latched" if service in latches or key in latches else cap
    if blocked and not require_reading:
        return blocked
    info = quota.get(service) or quota.get(router.PI_ACCOUNT_POOLS.get(service)) or {}
    if account is not None:
        if info.get("excluded"):
            return "exhausted"
        info = sweep_account_reading(info, service, account)
    age = router._clean_age(info.get("age_s"))
    left = router._pct(info.get("remaining"))
    if age is None or age + elapsed > router.STALE_SOFT or left is None:
        return "quota-unknown"
    if left == 0:
        return blocked or "exhausted"
    if service.startswith("claude") and "fable" in model.lower():
        cap = router._pct((info.get("sublimits") or {}).get("fable"))
        cap_age = router._clean_age((info.get("sublimit_ages") or {}).get("fable"))
        if cap is None or cap_age is None or cap_age + elapsed > router.STALE_SOFT:
            return "quota-unknown"
        left = min(left, cap)
        if left == 0:
            return "exhausted"
    if blocked:
        return blocked
    if router.plenty_remaining(info) is None:
        return "quota-unknown"
    scope = router.REPO_SCOPED.get(service)
    floor = max(15.0, info.get("floor_percent") or 0, scope.min_headroom if scope else 0)
    svc = router.BY_NAME.get(service)
    if left < floor or (svc and not router.pool_fits(
            svc, QUOTA_KIND, dict(info, remaining=left), min_headroom=floor, repo=repo)):
        return "below-floor"
    return "healthy"


def choose_sweep_model(model, catalog, quota, latches, repo, role, *, elapsed=0.0):
    _, _, current = quota_pool("pi", model)
    blocked = latches | {current}
    available = {candidate for candidate in catalog
                 if isinstance(candidate, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/+@-]*", candidate)
                 and "/" in candidate
                 and not candidate.lower().startswith(("openai/", "antigravity/"))
                 and check_venice_launch("pi", candidate)[0]
                 and quota_reason("pi", candidate, quota, blocked, repo=repo, elapsed=elapsed) == "healthy"}
    unaccepted = router.pi_unaccepted_services(role=role)
    disabled = router.operator_disabled()
    service, account, _ = quota_pool("pi", model)
    if account is not None and service not in unaccepted | disabled:
        same = []
        for candidate in sorted(available):
            other, other_account, _ = quota_pool("pi", candidate)
            if (other != service or other_account == account
                    or candidate.partition("/")[2] != model.partition("/")[2]):
                continue
            info = quota.get(service) or quota.get(router.PI_ACCOUNT_POOLS[service]) or {}
            reading = sweep_account_reading(info, service, other_account)
            if (not reading.get("requires_operator_approval")
                    and not router.candidate_block(router.BY_NAME[service], {service: reading}, repo,
                                                 pi_unaccepted=unaccepted, role=role)):
                same.append((reading["remaining"], candidate))
        if same:
            return max(same)[1]
    result = pi_defaults.choose(QUOTA_KIND, sorted(available), quota=quota, excluded=latches,
                                repo=repo, scope_repo=repo, role=role)
    return result.get("model_id")


def agent_updated_epoch(info):
    value = info.get("updatedAt")
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
            if stamp.tzinfo is not None:
                return stamp.timestamp()
        except (ValueError, OverflowError):
            pass
    return 0.0


@dataclass
class QuotaDelivery:
    model: str
    sent_after: float
    excluded: frozenset[str]
    retried: bool = False
    require_live_workspace: bool = False
    workspace_id: str | None = None


class Monitor:
    def __init__(self, args, client, caller, *, clock=time.monotonic, sleep=time.sleep, server=None,
                 shared_quota=None, jitter_fn=random.uniform):
        self.args = args
        self.client = client
        self.caller = caller
        self.clock = clock
        self.sleep = sleep
        self.remote = server is not None
        self.server = server if self.remote else client.status().get("serverId")
        self.required = set()
        self.caller_owned = set()
        self.deliveries = []
        self.blocked = {}
        self.previous = {}
        self.writer_windows = []
        self.env = send_environment(caller)
        self.initialized = False
        self.initial_scope = None
        self.assignments = {}
        self.skipped = {}
        self._seeded = False

        self.quota_checks = {}
        self.quota_switches = []
        self.closed_depleted = {}
        self.skipped_latch_rows = 0
        self.unknown_latch_rows = 0
        self.switched_deliveries = {}
        self.deferred_fallbacks = {}
        self.admitted_at = {}
        self.snapshot_at = float("-inf")
        self._fresh_status = {}
        self._host_quota = None
        self._quota_read_at = None
        self._shared_quota = shared_quota
        self._jitter_fn = jitter_fn
        self._last_check_transient = False

    def quota_enabled(self):
        return (getattr(self.args, "idle_only", False)
                and not getattr(self.args, "no_quota_switch", False)
                and LOOSE_COMMAND.match(self.args.message or ""))

    def host_quota(self):
        if self._shared_quota is not None:
            with QUOTA_READ_LOCK:
                if self._shared_quota["quota"] is None:
                    self._shared_quota["read_at"] = self.clock()
                    self._shared_quota["quota"] = router.load_snapshot(bypass_memo=True)[0]
                self._quota_read_at = self._shared_quota["read_at"]
                return self._shared_quota["quota"]
        if self._host_quota is None:
            with QUOTA_READ_LOCK:
                self._quota_read_at = self.clock()
                self._host_quota = router.load_snapshot(bypass_memo=True)[0]
        return self._host_quota

    def _stagger_delay(self, delay=None):
        base = float(getattr(self.args, "delay", 0.0) or 0.0) if delay is None else float(delay or 0.0)
        jitter = float(getattr(self.args, "jitter", 0.0) or 0.0)
        extra = float(self._jitter_fn(0.0, jitter)) if jitter > 0 else 0.0
        return base + max(0.0, min(jitter, extra))

    def quota_elapsed(self):
        return max(0.0, self.clock() - self._quota_read_at) if self._quota_read_at is not None else 0.0

    @cached_property
    def target_latch_records(self):
        return self.client.local_latch_records() if self.remote else {}

    @cached_property
    def external_latch_view(self):
        try:
            _, fleet = pi_defaults.fleet_latch_records()
        except (ade_coord.CoordinationError, OSError, ValueError):
            fleet = None
        target = self.target_latch_records
        if self.remote and fleet is None and target is None:
            return None
        active, skipped, unknown = set(), 0, 0
        for source in (fleet, target):
            records, uncertain, unknown_keys = pi_defaults.parse_latches(source or {})
            active.update(uncertain)
            active.update(key for key, record in records.items() if router.pi_latch_active(record))
            skipped += len(uncertain)
            unknown += unknown_keys
        return active, skipped, unknown

    def host_latches(self):
        view = self.external_latch_view
        if view is None:
            return None
        # A concurrent monitor can discover a cap during this pass. Its local
        # latch must apply to the next send without repeating the remote reads.
        active, skipped, unknown = view
        local = router.pi_blocked_services()
        try:
            records, uncertain, unknown_keys = pi_defaults.parse_latches(pi_defaults.local_latch_records())
        except (OSError, ValueError):
            records, uncertain, unknown_keys = {}, set(), 0
        self.skipped_latch_rows = skipped + len(uncertain)
        self.unknown_latch_rows = unknown + unknown_keys
        return active | local | uncertain | {key for key, record in records.items() if router.pi_latch_active(record)}

    def model_command(self, *args):
        argv = [str(Path(__file__).with_name("paseo-set-model")), *args]
        env = self.env
        if self.remote:
            endpoint = ade_send_guard.cli_endpoint(self.client.endpoint)
            env = self.client.model_environment() if endpoint else None
            if env is None:
                raise OSError("remote model endpoint authentication unavailable")
            status = paseo_json("--host", endpoint, "daemon", "status", env=env, allow_status_handshake=True)
            if (not isinstance(status, dict) or status.get("connectedDaemon") != "reachable"
                    or status.get("serverId") != self.server):
                raise OSError("remote model endpoint identity could not be verified")
            argv.extend(("--host", endpoint))
        return subprocess.run(argv, env=env, capture_output=True, text=True, timeout=20, check=False)

    def sweep_repo(self, cwd, labels):
        if not self.remote:
            return router.repo_of(cwd) if cwd else None
        if isinstance(cwd, str) and any(
                part == "techno-euphora" or part.startswith("techno-euphora-") for part in Path(cwd).parts):
            return "techno-euphora"
        repo = labels.get("ade.repo")
        return repo.casefold() if isinstance(repo, str) else None

    def skip_dann(self, labels, repo):
        own_sweep = not self.remote and local_host_name().casefold() in DANN_HOSTS
        return not own_sweep and (bool(labels_dann_role(labels)) or repo == "techno-euphora")

    def quota_prepare(self, target, info, *, dry_run=False, failed=None, excluded=frozenset(),
                      require_quiescent=None, allow_error_state=False, allow_closed_state=False,
                      require_live_workspace=False, expected_workspace=None, expected_updated_at=None):
        labels = _row_labels(info)
        cwd = info.get("cwd")
        repo = self.sweep_repo(cwd, labels)
        if self.skip_dann(labels, repo):
            self.quota_checks[target] = {"id": target, "reason": "Dann runs its own sweeps"}
            return False, None
        model, provider = sweep_model(info), info.get("provider", "")
        role = "techno-euphora-lead" if repo == "techno-euphora" else labels.get("ade.role")
        quota = self.host_quota()
        pi = provider == "pi"
        latches = self.host_latches() if pi else set()
        cap = None
        check = {"id": target, "pool": quota_pool(provider, model)[2]}
        self.quota_checks[target] = check
        if pi and failed is None and info.get("lastError"):
            try:
                outcome = pi_defaults.latch_from_snapshot(
                    dict(info, model=model), target, dry_run=dry_run, allow_idle=True)
            except OSError:
                check.update(reason="latch-state-unavailable", outcome="could not evaluate observed cap",
                             transient=True)
                return False, None
            except ValueError:
                check.update(reason="latch-state-unavailable", outcome="could not evaluate observed cap")
                return False, None
            if outcome["outcome"] in {"would_latch", "latched"}:
                cap = outcome["reason"]
                excluded = excluded | {outcome["service"]}
                if outcome["outcome"] == "latched":
                    check["fleet_latch_published"] = outcome["fleet_published"]
        reason = ("host-quota-latch-unverified" if latches is None else
                  quota_reason(provider, model, quota, latches, repo=repo, cap=cap,
                               require_reading=self.remote and pi, elapsed=self.quota_elapsed()))
        check["reason"] = reason
        if reason == "healthy" and failed is None:
            return True, None
        if reason in {"quota-unknown", "host-quota-latch-unverified"}:
            check["outcome"] = "quota not checked"
            if reason == "host-quota-latch-unverified":
                check["transient"] = True
            return (not self.remote or not pi) and failed is None, None
        if provider != "pi":
            if reason == "below-floor":
                check["outcome"] = "native-provider: below dispatch floor with quota remaining"
                return True, None
            check["outcome"] = "native-provider: see docs/quota-recovery.md rung 1 or self-handoff"
            return False, None
        blocked = latches | excluded
        if failed:
            blocked.add(failed)
        try:
            catalog = [row.get("id") for row in self.client.list_models("pi") if isinstance(row, dict)]
        except (DaemonError, OSError):
            check.update(outcome="model catalog unavailable", transient=True)
            return False, None
        try:
            replacement = choose_sweep_model(model, catalog, quota, blocked, repo, role,
                                             elapsed=self.quota_elapsed())
        except ValueError:
            replacement = None
        if not replacement:
            check["outcome"] = "no eligible replacement"
            return reason == "below-floor" and failed is None, None
        if dry_run:
            check["planned_model"] = replacement
            return False, None
        fresh, _, _ = self._final_eligibility_check(
            target, self.args.non_worker,
            allow_error=failed is not None or allow_error_state,
            allow_closed=allow_closed_state,
            require_live_workspace=require_live_workspace,
            expected_workspace=expected_workspace)
        current_latches = self.host_latches()
        if (fresh is None or fresh.get("provider") != provider or sweep_model(fresh) != model
                or fresh.get("cwd") != cwd or _row_labels(fresh) != labels
                or fresh.get("workspaceId") != info.get("workspaceId")
                or (expected_updated_at is not None and expected_updated_at > 0
                    and agent_updated_epoch(fresh) != expected_updated_at)
                or current_latches is None):
            check["outcome"] = "eligibility changed before switch"
            if (fresh is None and self._last_check_transient) or current_latches is None:
                check["transient"] = True
            return False, None
        elapsed = self.quota_elapsed()
        current_reason = quota_reason(provider, model, quota, current_latches, repo=repo,
                                      require_reading=self.remote, elapsed=elapsed)
        if failed is None and current_reason in {"healthy", "quota-unknown"}:
            check["reason"] = current_reason
            check["outcome"] = "quota not checked" if current_reason == "quota-unknown" else "pool recovered"
            return current_reason == "healthy" or not self.remote, None
        if quota_reason("pi", replacement, quota, current_latches, repo=repo, elapsed=elapsed) != "healthy":
            check["outcome"] = "eligibility changed before switch"
            return failed is None and current_reason == "below-floor", None
        event = {"id": target, "host": getattr(self, "host", local_host_name()), "from": model,
                 "to": replacement, "reason": reason, "readback_ok": False}
        self.quota_switches.append(event)
        quiescent = require_quiescent if require_quiescent is not None else bool(failed)
        set_flags = ("--require-quiescent",) if quiescent else ("--require-idle",)
        readback_unverifiable = False
        set_unresolved = False
        try:
            result = self.model_command("set", target, replacement, *set_flags)
            stderr_lower = (getattr(result, "stderr", None) or "").lower()
            definite_refusal = (
                result.returncode in {2, 3}
                or (
                    result.returncode == 1
                    and ("model switch refused:" in stderr_lower or "refusing " in stderr_lower)
                )
            )
            if definite_refusal:
                check["outcome"] = "switch refused before mutation"
                return False, None
            set_unresolved = result.returncode not in {0, 4}
            readback = self.model_command("get", target, "--json")
            if readback.returncode != 0:
                readback_unverifiable = True
            else:
                try:
                    view = json.loads(readback.stdout)
                except ValueError:
                    readback_unverifiable = True
                    view = None
                complete_view = (
                    isinstance(view, dict)
                    and isinstance(view.get("id"), str) and bool(view["id"])
                    and isinstance(view.get("provider"), str) and bool(view["provider"])
                    and isinstance(view.get("model"), str) and bool(view["model"])
                    and isinstance(view.get("archived"), bool)
                )
                if not complete_view:
                    readback_unverifiable = True
                else:
                    event["readback_ok"] = (
                        view["id"] == target
                        and view["provider"] == "pi"
                        and view["model"] == replacement
                        and view["archived"] is False
                    )
                    if result.returncode == 0 and event["readback_ok"]:
                        return True, replacement
                    if result.returncode == 4 and event["readback_ok"]:
                        set_unresolved = True
        except (DaemonError, OSError, subprocess.SubprocessError):
            readback_unverifiable = True
        if readback_unverifiable or set_unresolved:
            check["transient"] = True
            check["pending_replacement"] = replacement
            check["outcome"] = (
                "switch outcome unresolved; readback unavailable"
                if readback_unverifiable
                else "switch outcome unresolved; post-mutation verification pending"
            )
            return False, None
        check["outcome"] = "switch failed or readback did not match"
        return False, None

    def replacement_unlatched(self, model):
        latches = self.host_latches()
        service, _, key = quota_pool("pi", model)
        return latches is not None and service not in latches and key not in latches

    def retry_quota_cap(self, delivery):
        record = self.switched_deliveries.get(delivery.message_id)
        if record is None:
            return
        target = delivery.target
        if self.snapshot.status(target) != "error":
            return
        info, _, _ = self._final_eligibility_check(target, self.args.non_worker, allow_error=True)
        if (info is None or sweep_model(info) != record.model
                or agent_updated_epoch(info) <= record.sent_after):
            return
        try:
            outcome = pi_defaults.latch_from_snapshot(dict(info, model=record.model), target, dry_run=False)
        except (OSError, ValueError):
            self.quota_checks[target]["outcome"] = "confirmed cap but latch write failed"
            del self.switched_deliveries[delivery.message_id]
            return
        if outcome["outcome"] != "latched":
            if outcome["outcome"] == "expired_cap":
                del self.switched_deliveries[delivery.message_id]
            return
        del self.switched_deliveries[delivery.message_id]
        delivery.status = "quota-cap"
        if record.retried:
            self.quota_checks[target]["fleet_latch_published"] = outcome["fleet_published"]
            self.quota_checks[target]["outcome"] = "fallback also capped and latched"
            return
        self.deferred_fallbacks[target] = DeferredFallback(
            target,
            set(delivery.covered),
            outcome["service"],
            record.excluded,
            outcome["fleet_published"],
            failed_model=record.model,
            failed_updated_at=agent_updated_epoch(info),
            require_live_workspace=record.require_live_workspace,
            workspace_id=record.workspace_id,
            expected_cwd=info.get("cwd") if isinstance(info.get("cwd"), str) else None,
            expected_labels=dict(_row_labels(info)),
        )

    def inspect_closed_quota(self, target, row, quota, latches):
        if broadcast_exclusion_reason(target, row, self.assignments, self.args.non_worker):
            return
        model = sweep_model(row)
        provider = row.get("provider", "")
        reason = quota_reason(provider, model, quota, latches if provider == "pi" else set(),
                              elapsed=self.quota_elapsed())
        if reason not in {"healthy", "quota-unknown", "below-floor"}:
            self.closed_depleted[target] = {
                "agent": self.snapshot.describe(target),
                "pool": quota_pool(row.get("provider", ""), model)[2], "reason": reason,
            }

    def reconcile_standing_watcher_quota(self):
        """Switch depleted standing watchers before loose delivery, without waiting for a /loose send."""
        if not self.quota_enabled():
            return
        watcher_id = registered_standing_watcher_id()
        for ident in sorted(self.snapshot.agents):
            if ident == self.caller or not standing_watcher_row(self.snapshot.agents[ident], watcher_id):
                continue
            status = self.snapshot.status(ident)
            if status not in {"idle", "closed", "error"}:
                continue
            allow_error = status == "error"
            allow_closed = status == "closed"
            info, _, _ = self._final_eligibility_check(
                ident, self.args.non_worker, allow_error=allow_error, allow_closed=allow_closed)
            if info is None:
                continue
            provider = info.get("provider", "")
            model = sweep_model(info)
            quota = self.host_quota()
            latches = self.host_latches() if provider == "pi" else set()
            if latches is None:
                continue
            repo = self.sweep_repo(info.get("cwd"), _row_labels(info))
            reason = quota_reason(
                provider, model, quota, latches, repo=repo, cap=None,
                require_reading=self.remote and provider == "pi", elapsed=self.quota_elapsed(),
            )
            if reason in {"healthy", "quota-unknown"}:
                continue
            ready, replacement = self.quota_prepare(
                ident, info, require_quiescent=allow_error or allow_closed,
                allow_error_state=allow_error, allow_closed_state=allow_closed,
            )
            if ready and replacement:
                outcome = self.quota_checks.get(ident, {}).get("outcome")
                self.quota_checks[ident]["outcome"] = outcome or "standing-watcher reconciled"

    def _mode_name(self):
        return "quiet" if self.args.quiet else ("idle" if getattr(self.args, "idle_only", False) else "broadcast")

    def _record_admission(self, delivery, *, sent_wall=None):
        delivery.sent_at = time.time() if sent_wall is None else float(sent_wall)
        if is_in_flight_status(delivery.status):
            self.admitted_at[delivery.message_id] = self.clock()
            self._fresh_status.pop(delivery.target, None)

    def _refresh_target_status(self, target):
        obs_at = self.clock()
        try:
            info = self.client.inspect_agent(target, cli_shape=False)
        except (DaemonError, OSError, KeyError):
            return None
        if (not isinstance(info, dict)
                or agent_id(info.get("id")) != target
                or not local_row(info, self.server)):
            return None
        status = info.get("status")
        if not isinstance(status, str) or status not in KNOWN_STATUSES:
            return None
        self._fresh_status[target] = (obs_at, status)
        if target in self.snapshot.agents:
            self.snapshot.agents[target]["status"] = status
        return obs_at, status

    def seed_deliveries(self, deliveries, *, now=None):
        wall_now = time.time() if now is None else float(now)
        existing = {(d.target, d.message_id) for d in self.deliveries}
        for delivery in deliveries:
            key = (delivery.target, delivery.message_id)
            if key not in existing:
                existing.add(key)
                self.deliveries.append(delivery)
                if is_in_flight_status(delivery.status):
                    valid_sent = _parse_epoch_seconds(
                        delivery.sent_at,
                        min_value=0,
                        max_value=wall_now + RESUME_FUTURE_SKEW_SECONDS,
                        min_inclusive=False,
                        max_inclusive=True,
                    )
                    if valid_sent is not None:
                        elapsed = max(0.0, wall_now - valid_sent)
                        self.admitted_at[delivery.message_id] = self.clock() - elapsed
                    else:
                        self.admitted_at[delivery.message_id] = self.clock()

    def seed_deferred_fallbacks(self, fallbacks):
        for fb in fallbacks:
            if fb.target not in self.deferred_fallbacks:
                self.deferred_fallbacks[fb.target] = fb

    def seed_from_latest(self, directory_fd):
        if self._seeded:
            return
        self._seeded = True
        wall_now = time.time()
        deliveries, fallbacks = load_resume_state(
            directory_fd,
            mode=self._mode_name(),
            server=self.server,
            leads=self.args.lead,
            message_sha256=message_digest(getattr(self.args, "message", None)),
            fleet=False,
            max_age=resume_max_age_seconds(self.args),
            now=wall_now,
        )
        self.seed_deliveries(deliveries, now=wall_now)
        if self.quota_enabled():
            self.seed_deferred_fallbacks(fallbacks)

    def collected(self, ident):
        """True for an agent Paseo unloaded after an idle hour: unarchived, workspace live, resumes on a prompt."""
        if not getattr(self.args, "include_collected", False):
            return False
        row = self.snapshot.agents.get(ident)
        return (row is not None and self.snapshot.status(ident) == "closed"
                and row.get("workspaceId") in self.snapshot.windows)

    def in_flight(self, *, refresh_settled=False):
        """This sweep's unacknowledged sends on this box still occupying a --max-running slot."""
        now = self.clock()
        count = 0
        for delivery in self.deliveries:
            if not is_in_flight_status(delivery.status):
                continue
            admitted = self.admitted_at.get(delivery.message_id)
            if admitted is not None and now - admitted < SEND_SETTLE_SECONDS:
                count += 1
                continue
            settle_done = (admitted + SEND_SETTLE_SECONDS) if admitted is not None else float("-inf")
            fresh = self._fresh_status.get(delivery.target)
            if fresh is not None and fresh[0] >= self.snapshot_at:
                obs_at, obs_status = fresh
            else:
                obs_at, obs_status = self.snapshot_at, self.snapshot.verified_status(delivery.target)
            if obs_at < settle_done or obs_status is None:
                if refresh_settled:
                    refreshed = self._refresh_target_status(delivery.target)
                    if refreshed is None:
                        count += 1
                        continue
                    obs_at, obs_status = refreshed
                else:
                    count += 1
                    continue
            if obs_at < settle_done or obs_status not in PROVEN_INACTIVE:
                count += 1
        return count

    def record_skip(self, ident, reason, *, status_override=None, row=None):
        if row is not None:
            desc = dict(self.snapshot.describe(ident, row=row))
        elif ident in self.snapshot.agents:
            desc = dict(self.snapshot.describe(ident))
        else:
            desc = dict(self.previous.get(
                ident, {"id": ident, "short_id": ident[:7], "workspace_id": "?", "window": "?", "tab": "?", "status": "unavailable", "provider": "?"}
            ))
        if status_override is not None:
            desc["status"] = clean(status_override) or desc["status"]
        self.skipped[ident] = {
            "agent": desc,
            "reason": clean(reason, 240),
        }

    def _clear_vanished_ephemeral(self, assignments):
        acknowledged = self.acknowledged()
        for ident in sorted(self.required):
            if ident in acknowledged or ident in assignments:
                continue
            row = self.snapshot.agents.get(ident)
            status = self.snapshot.status(ident)
            if row is not None and status != "closed":
                continue
            has_live_delivery = any(
                ident in delivery.covered and self.snapshot.status(delivery.target) in LIVE
                for delivery in self.deliveries
            )
            if not has_live_delivery:
                self.required.discard(ident)
                self.record_skip(ident, f"vanished ({status})", status_override=status)

    def refresh(self):
        self.__dict__.pop("target_latch_records", None)
        self.__dict__.pop("external_latch_view", None)
        self.skipped_latch_rows = self.unknown_latch_rows = 0
        if self._shared_quota is None and self._host_quota is not None and self.quota_elapsed() >= QUOTA_CACHE_TTL_SECONDS:
            self._host_quota = None
        if self.remote:
            self.client.verify_server()
        self.snapshot = Snapshot.read(self.client, self.server, self.caller, clock=self.clock)
        self.snapshot_at = self.snapshot.agents_read_at
        self._fresh_status = {}
        caller = self.caller
        scoped = bool(self.args.lead)
        idle_only = bool(getattr(self.args, "idle_only", False))
        non_worker = bool(getattr(self.args, "non_worker", False))
        direct = bool(getattr(self.args, "direct", False))
        config = (ade_coord.config() or {}) if (scoped or non_worker) else coordination()
        assignments = assignment_owners(config, server=self.server if self.remote else None)
        self.assignments = assignments
        if scoped:
            if idle_only and self.initialized and self.initial_scope is not None:
                scope = self.initial_scope
            else:
                topology_agents = dict(self.snapshot.agents)
                try:
                    disk = agent_records(verified_paseo_home(self.server))
                except (DaemonError, OSError, ValueError):
                    disk = {}
                for rows in disk.values():
                    for row in rows:
                        ident = agent_id(row.get("id"))
                        if ident and ident not in topology_agents and not is_herald_summarizer(row):
                            topology_agents[ident] = row
                scope, _, _, _, windows, _ = select_transfer(
                    self.snapshot.windows, topology_agents, config, leads=self.args.lead)
                self.writer_windows = [self.snapshot.windows[wid] for wid in sorted(windows)]
                if idle_only:
                    self.initial_scope = set(scope)
        else:
            scope = self.snapshot.agents.keys()
        # Only Herald summarizers (excluded in Snapshot.read) bypass the quiet gate;
        # other running helpers (Handoff-writer, internal, retired, non-summarizer Herald) still block quiet.
        self.running = {
            ident for ident in scope
            if ident != caller and self.snapshot.status(ident) in ACTIVE
        }
        if idle_only:
            if not self.initialized:
                self.initialized = True
                for ident, row in sorted(self.snapshot.excluded_helpers.items()):
                    if ident == caller or (scoped and ident not in scope):
                        continue
                    reason = helper_reason(row, _row_labels(row))
                    if reason:
                        self.record_skip(ident, reason, row=row)
                for delivery in self.deliveries:
                    if delivery.status != "acknowledged":
                        for ident in delivery.covered:
                            if ident != caller and (not scoped or ident in scope):
                                self.required.add(ident)
                for fb in self.deferred_fallbacks.values():
                    for ident in fb.covered:
                        if ident != caller and (not scoped or ident in scope):
                            self.required.add(ident)
                closed = {ident for ident in scope if ident != caller and self.snapshot.status(ident) == "closed"
                          and not self.collected(ident)}
                if closed and self.quota_enabled():
                    quota = self.host_quota()
                    latches = (self.host_latches() if any(
                        self.snapshot.agents[ident].get("provider") == "pi" for ident in closed) else set())
                    for ident in sorted(closed):
                        self.inspect_closed_quota(ident, self.snapshot.agents[ident], quota, latches or set())
                self.reconcile_standing_watcher_quota()
                for ident in sorted(scope):
                    if ident == caller or ident not in self.snapshot.agents:
                        continue
                    if ident in self.required:
                        continue
                    row = self.snapshot.agents[ident]
                    status = self.snapshot.status(ident)
                    if status != "idle" and not self.collected(ident):
                        self.record_skip(ident, f"status={status}")
                        continue
                    if self.snapshot.permissions.get(ident) or row.get("pendingPermissions"):
                        self.record_skip(ident, "pending_permissions")
                        continue
                    reason = broadcast_exclusion_reason(ident, row, assignments, non_worker)
                    if reason:
                        self.record_skip(ident, reason)
                        continue
                    self.required.add(ident)
        elif self.args.quiet:
            if not self.initialized:
                self.initialized = True
                for delivery in self.deliveries:
                    if delivery.status != "acknowledged":
                        for ident in delivery.covered:
                            if ident != caller and (not scoped or ident in scope):
                                self.required.add(ident)
            self.required.update(self.running)
            for worker, owner in assignments.items():
                if worker != caller and (not scoped or (worker in scope and owner in scope)) and self.snapshot.status(owner) in LIVE:
                    if self.snapshot.status(worker) in LIVE:
                        self.required.add(worker)
                    elif owner != caller:
                        self.required.add(owner)
            for ident in sorted(self.required):
                row = self.snapshot.agents.get(ident)
                if row is not None:
                    reason = broadcast_exclusion_reason(ident, row, assignments, non_worker=False)
                    if reason:
                        self.required.discard(ident)
                        self.record_skip(ident, reason)
            self._clear_vanished_ephemeral(assignments)
        else:
            already_covered = set(self.acknowledged())
            for delivery in self.deliveries:
                already_covered.update(delivery.covered)
            for ident in sorted(scope):
                if ident == caller or self.snapshot.status(ident) not in LIVE:
                    continue
                reason = broadcast_exclusion_reason(ident, self.snapshot.agents[ident], assignments, non_worker)
                if reason:
                    if ident not in already_covered:
                        self.required.discard(ident)
                        self.record_skip(ident, reason)
                    continue
                self.skipped.pop(ident, None)
                self.required.add(ident)
            self._clear_vanished_ephemeral(assignments)
        routing = Routing(self.snapshot, assignments)
        self.groups = defaultdict(set)
        self.caller_owned = set()
        self.routes = {}
        for worker in sorted(self.required):
            if worker in self.snapshot.agents:
                if direct:
                    target, reason = worker, "direct"
                else:
                    target, reason = routing.target(worker)
                    if scoped and target not in scope and target != self.caller:
                        target, reason = worker, "direct within selected leads"
                self.previous[worker] = self.snapshot.describe(worker)
                self.previous[target] = self.snapshot.describe(target)
            else:
                target, reason = self.routes_for_missing(worker)
                self.previous.setdefault(worker, self.snapshot.describe(worker))
                self.previous.setdefault(target, self.snapshot.describe(target))
            self.routes[worker] = {"target": target, "via": reason}
            if target == self.caller:
                self.caller_owned.add(worker)
            else:
                self.groups[target].add(worker)

    def routes_for_missing(self, worker):
        # Keep pending coverage visible even when a listed agent disappears.
        for delivery in reversed(self.deliveries):
            if worker in delivery.covered:
                return delivery.target, "previous delivery"
        return worker, "unavailable"

    def ack_text(self, message_id, *, sender=None):
        who = sender or self.caller or "operator"
        return f"ack {who} {message_id}"

    def check_ack(self, delivery):
        if not getattr(self.args, "idle_only", False) and self.snapshot.status(delivery.target) not in LIVE:
            return False
        expected = self.ack_text(delivery.message_id, sender=delivery.ack_sender or None)
        try:
            # The recipient replies in its timeline without waking the caller.
            for entries, _, _ in self.client.iter_agent_timeline_pages(delivery.target, limit=35):
                for entry in entries:
                    item = mapping(entry.get("item", entry))
                    if item.get("type") == "assistant_message" and expected in (
                        line.strip() for line in str(item.get("text") or "").splitlines()
                    ):
                        return True
        except DaemonError:
            pass
        return False

    def _skip_waiting(self, target, waiting, reason, *, status_override=None):
        for ident in sorted(waiting):
            self.required.discard(ident)
            self.record_skip(ident, reason, status_override=status_override if ident == target else None)
        remaining = self.groups.get(target, set()) - waiting
        if remaining:
            self.groups[target] = remaining
        else:
            self.groups.pop(target, None)

    def _final_eligibility_check(self, target, non_worker, *, allow_running=False, allow_error=False,
                                 allow_closed=False, require_live_workspace=False, expected_workspace=None):
        """Run fresh send-guard, inspect, worker, and permission checks before mutating/sending."""
        self._last_check_transient = False
        try:
            location = {"remote_server": self.server} if self.remote else {}
            decision = ade_send_guard.guard(target, env=self.env, source="tell-all-local", **location)
            guard_reason = clean(decision.reason)
            guard_unverified = (
                bool(getattr(decision, "replaced_by", None))
                or "not guarded" in guard_reason.lower()
                or "state not checked here" in guard_reason.lower()
            )
            if (decision.action != ade_send_guard.PASS or decision.target != target
                    or decision.resumed or guard_unverified):
                reason_lower = guard_reason.lower()
                if (decision.action != ade_send_guard.REDIRECT
                        and decision.target == target
                        and not getattr(decision, "final", False)
                        and not getattr(decision, "replaced_by", None)
                        and not decision.resumed
                        and (
                            getattr(decision, "transient", False)
                            or any(token in reason_lower for token in (
                                "unavailable", "unreachable", "timed out", "timeout",
                                "could not inspect", "inspect failed", "cannot verify",
                                "unverifiable", "not guarded", "state not checked here",
                            ))
                        )):
                    self._last_check_transient = True
                return None, guard_reason or "send guard did not pass", None
            info = self.client.inspect_agent(target, cli_shape=False)
            raw_fresh_status = info.get("status")
            fresh_status = (
                raw_fresh_status
                if isinstance(raw_fresh_status, str) and raw_fresh_status in KNOWN_STATUSES
                else UNKNOWN_STATUS
            )
            reason = broadcast_exclusion_reason(target, info, self.assignments, non_worker)
            if reason:
                return None, reason, fresh_status
            allowed_statuses = {"idle", "running"} if allow_running else {"idle"}
            if allow_error:
                allowed_statuses.add("error")
            if allow_closed:
                allowed_statuses.add("closed")
            if (agent_id(info.get("id")) != target or not local_row(info, self.server)
                    or info.get("archivedAt") is not None or fresh_status not in allowed_statuses
                    or info.get("pendingPermissions") != []
                    or permissions_by_agent(self.client, self.server).get(target)):
                msg = ("fresh status and permission check did not pass" if allow_running
                       else "fresh idle and permission check did not pass")
                return None, msg, fresh_status
            fresh_wid = info.get("workspaceId")
            if expected_workspace is not None:
                if not isinstance(fresh_wid, str) or fresh_wid != expected_workspace:
                    return None, "workspace is archived, archiving, or out of scope", fresh_status
            if allow_closed or require_live_workspace:
                fresh_windows = local_workspaces(self.client, self.server)
                orig_wid = expected_workspace or self.snapshot.agents.get(target, {}).get("workspaceId")
                if (not isinstance(fresh_wid, str) or fresh_wid not in fresh_windows
                        or (orig_wid and fresh_wid != orig_wid)):
                    return None, "workspace is archived, archiving, or out of scope", fresh_status
                if self.args.lead:
                    scoped_wids = {w.get("workspaceId") for w in self.writer_windows}
                    if fresh_wid not in scoped_wids:
                        return None, "workspace is archived, archiving, or out of scope", fresh_status
            return info, "", fresh_status
        except (DaemonError, ade_coord.CoordinationError, succession.SuccessionError, OSError):
            self._last_check_transient = True
            return None, "Paseo or ownership data unavailable during final send check", None

    def has_pi_latch_targets(self):
        return self.quota_enabled() and hasattr(self, "groups") and any(
            row.get("provider") == "pi" and ident != self.caller
            and (ident in self.groups or row.get("status") in {"error", "closed"})
            and (not self.args.lead or ident in (self.initial_scope or ()))
            and not broadcast_exclusion_reason(ident, row, self.assignments, self.args.non_worker)
            for ident, row in self.snapshot.agents.items()
        )

    def publish_visible_caps(self):
        if not self.has_pi_latch_targets():
            return
        if self.remote:
            records = self.target_latch_records
            if records:
                valid, _, _ = pi_defaults.parse_latches(records)
                pi_defaults.publish_latch_records(valid)
        delivered = {delivery.target for delivery in self.deliveries}
        for ident, row in self.snapshot.agents.items():
            if (ident == self.caller or ident in delivered or row.get("status") != "error"
                    or (self.args.lead and ident not in (self.initial_scope or ()))
                    or row.get("provider") != "pi"
                    or broadcast_exclusion_reason(ident, row, self.assignments, self.args.non_worker)):
                continue
            labels = _row_labels(row)
            if self.skip_dann(labels, self.sweep_repo(row.get("cwd"), labels)):
                continue
            try:
                fresh = self.client.inspect_agent(ident, cli_shape=False)
                outcome = pi_defaults.latch_from_snapshot(
                    dict(fresh, model=sweep_model(fresh)), ident, dry_run=False, allow_observation_time=False)
            except (DaemonError, OSError, ValueError):
                continue
            if outcome["outcome"] == "latched":
                self.quota_checks[ident] = {
                    "id": ident, "pool": outcome["service"], "reason": "confirmed-cap",
                    "outcome": ("fleet latch recorded" if outcome.get("fleet_published")
                                else "local latch recorded; fleet publication unavailable"),
                }

    def _deliver_deferred_fallbacks(self, acknowledged, max_running, delay, sent_in_pass):
        for target, fb in list(sorted(self.deferred_fallbacks.items())):
            if fb.covered <= acknowledged:
                self.deferred_fallbacks.pop(target, None)
                continue
            if max_running and self.in_flight(refresh_settled=True) >= max_running:
                break
            stagger = self._stagger_delay(delay if sent_in_pass > 0 else 0.0)
            if stagger > 0:
                self.sleep(stagger)
                if max_running and self.in_flight(refresh_settled=True) >= max_running:
                    break
            if self.remote:
                try:
                    self.client.verify_server()
                except (DaemonError, OSError):
                    continue
            info, fail_reason, _ = self._final_eligibility_check(
                target, self.args.non_worker, allow_error=True,
                require_live_workspace=fb.require_live_workspace,
                expected_workspace=fb.workspace_id,
            )
            if info is None:
                if not self._last_check_transient:
                    self.deferred_fallbacks.pop(target, None)
                    self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                        fail_reason or "eligibility changed before fallback"
                    )
                continue
            if info.get("provider") != "pi":
                self.deferred_fallbacks.pop(target, None)
                self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                    "provider changed before fallback"
                )
                continue
            if fb.expected_cwd is not None and info.get("cwd") != fb.expected_cwd:
                self.deferred_fallbacks.pop(target, None)
                self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                    "workload cwd changed before fallback"
                )
                continue
            if fb.expected_labels is not None and _row_labels(info) != fb.expected_labels:
                self.deferred_fallbacks.pop(target, None)
                self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                    "workload labels changed before fallback"
                )
                continue
            current_model = sweep_model(info)
            current_updated = agent_updated_epoch(info)
            if fb.switched_model is not None:
                if current_model != fb.switched_model:
                    self.deferred_fallbacks.pop(target, None)
                    self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                        "model changed before fallback send"
                    )
                    continue
                latches = self.host_latches()
                if latches is None:
                    continue
                service, _, key = quota_pool("pi", fb.switched_model)
                if (service in latches or key in latches
                        or service == fb.failed_service
                        or service in fb.excluded or key in fb.excluded):
                    self.deferred_fallbacks.pop(target, None)
                    self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                        "replacement pool latched before fallback send"
                    )
                    continue
                replacement = fb.switched_model
                fresh = info
            elif fb.pending_switch_model is not None and current_model == fb.pending_switch_model:
                service, _, key = quota_pool("pi", fb.pending_switch_model)
                if (fb.pending_switch_model == fb.failed_model
                        or service == fb.failed_service
                        or service in fb.excluded or key in fb.excluded):
                    self.deferred_fallbacks.pop(target, None)
                    self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                        "replacement pool excluded before fallback send"
                    )
                    continue
                latches = self.host_latches()
                if latches is None:
                    continue
                if service in latches or key in latches:
                    self.deferred_fallbacks.pop(target, None)
                    self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                        "replacement pool latched before fallback send"
                    )
                    continue
                fb.switched_model = fb.pending_switch_model
                fb.pending_switch_model = None
                replacement = fb.switched_model
                fresh = info
            else:
                if ((fb.failed_model and current_model != fb.failed_model)
                        or (fb.failed_updated_at > 0 and current_updated != fb.failed_updated_at)):
                    self.deferred_fallbacks.pop(target, None)
                    self.quota_checks.setdefault(target, {"id": target})["outcome"] = (
                        "model or error state changed before fallback"
                    )
                    continue
                fb.pending_switch_model = None
                if fb.expected_cwd is None and isinstance(info.get("cwd"), str):
                    fb.expected_cwd = info.get("cwd")
                if fb.expected_labels is None:
                    fb.expected_labels = dict(_row_labels(info))
                ready, replacement = self.quota_prepare(
                    target, info, failed=fb.failed_service, excluded=fb.excluded,
                    allow_error_state=True,
                    require_live_workspace=fb.require_live_workspace,
                    expected_workspace=fb.workspace_id,
                    expected_updated_at=fb.failed_updated_at,
                )
                check = self.quota_checks.setdefault(target, {"id": target})
                check["fleet_latch_published"] = fb.fleet_latch_published
                if not ready or not replacement:
                    pending_replacement = check.get("pending_replacement")
                    if isinstance(pending_replacement, str) and pending_replacement:
                        fb.pending_switch_model = pending_replacement
                    if not check.get("transient"):
                        self.deferred_fallbacks.pop(target, None)
                    continue
                fb.switched_model = replacement
                fb.pending_switch_model = None
                fresh, post_reason, _ = self._final_eligibility_check(
                    target, self.args.non_worker, allow_error=True,
                    require_live_workspace=fb.require_live_workspace,
                    expected_workspace=fb.workspace_id,
                )
                if fresh is None:
                    if not self._last_check_transient:
                        self.deferred_fallbacks.pop(target, None)
                        check["outcome"] = post_reason or "eligibility changed before fallback send"
                    continue
                if (fresh.get("provider") != "pi"
                        or sweep_model(fresh) != replacement
                        or (fb.expected_cwd is not None and fresh.get("cwd") != fb.expected_cwd)
                        or (fb.expected_labels is not None and _row_labels(fresh) != fb.expected_labels)):
                    self.deferred_fallbacks.pop(target, None)
                    check["outcome"] = "model or workload changed before fallback send"
                    continue
                latches = self.host_latches()
                if latches is None:
                    continue
                service, _, key = quota_pool("pi", replacement)
                if service in latches or key in latches:
                    self.deferred_fallbacks.pop(target, None)
                    check["outcome"] = "replacement pool latched before fallback send"
                    continue
            for ident in fb.covered:
                self.previous.setdefault(ident, self.snapshot.describe(ident))
            message_id = str(uuid.uuid4())
            prompt = self.prompt(fb.covered, message_id)
            sent_after = max(time.time(), agent_updated_epoch(fresh))
            status = queue_message(self.client, target, prompt, self.env)
            delivery = Delivery(target, set(fb.covered), message_id, status, ack_sender=self.caller or "operator")
            self.deliveries.append(delivery)
            self._record_admission(delivery)
            if status in {"queued", "sent", "completed"}:
                self.switched_deliveries[message_id] = QuotaDelivery(
                    replacement, sent_after, fb.excluded, retried=True,
                    require_live_workspace=fb.require_live_workspace,
                    workspace_id=fb.workspace_id,
                )
            self.deferred_fallbacks.pop(target, None)
            sent_in_pass += 1
        return sent_in_pass

    def deliver(self):
        for delivery in list(self.deliveries):
            if delivery.status in {"acknowledged", "quota-cap"}:
                continue
            if self.check_ack(delivery):
                delivery.status = "acknowledged"
            elif self.quota_enabled():
                self.retry_quota_cap(delivery)

        acknowledged = self.acknowledged()
        self.blocked = {}
        idle_only = bool(getattr(self.args, "idle_only", False))
        non_worker = bool(getattr(self.args, "non_worker", False))
        delay = float(getattr(self.args, "delay", 0.0) or 0.0)
        max_running = getattr(self.args, "max_running", 0)
        allowed_statuses = {"idle"} if idle_only else {"idle", "running"}
        sent_in_pass = 0
        if self.deferred_fallbacks and self.quota_enabled():
            sent_in_pass = self._deliver_deferred_fallbacks(acknowledged, max_running, delay, sent_in_pass)
        attempted = defaultdict(set)
        uncertain_covered = set()
        for delivery in self.deliveries:
            attempted[delivery.target].update(delivery.covered)
            if is_ambiguous_delivery_status(delivery.status):
                uncertain_covered.update(delivery.covered)
        for fb in self.deferred_fallbacks.values():
            uncertain_covered.update(fb.covered)
        for target, workers in list(sorted(self.groups.items())):
            if target in uncertain_covered - acknowledged:
                self.blocked[target] = "holding target with unresolved uncertain coverage until reconciled"
                continue
            waiting = workers - acknowledged - attempted[target] - uncertain_covered
            if not waiting:
                if (workers & uncertain_covered) - acknowledged - attempted[target]:
                    self.blocked[target] = "holding uncertain coverage until ambiguous delivery is reconciled"
                continue

            status = self.snapshot.status(target)
            collected = idle_only and self.collected(target)
            if (status not in allowed_statuses and not collected) or self.snapshot.permissions.get(target):
                reason = "pending_permissions before send" if self.snapshot.permissions.get(target) else f"became {status} before send"
                if idle_only:
                    self._skip_waiting(target, waiting, reason)
                else:
                    self.blocked[target] = "waiting for an idle or running target with no pending permissions"
                continue
            if max_running and self.in_flight(refresh_settled=True) >= max_running:
                break  # the rest stay pending; a later poll sends them as slots free up
            stagger = self._stagger_delay(delay if sent_in_pass > 0 else 0.0)
            if stagger > 0:
                self.sleep(stagger)
                if max_running and self.in_flight(refresh_settled=True) >= max_running:
                    break
            if self.remote:
                self.client.verify_server()
            info, fail_reason, fresh_status = self._final_eligibility_check(
                target, non_worker, allow_running=not idle_only, allow_closed=collected,
            )
            if info is None:
                if idle_only:
                    self._skip_waiting(target, waiting, fail_reason, status_override=fresh_status)
                else:
                    self.blocked[target] = fail_reason
                continue
            orig_wid = info.get("workspaceId") if isinstance(info.get("workspaceId"), str) else None
            replacement = None
            if self.quota_enabled():
                before = sweep_model(info)
                original_pool = quota_pool(info.get("provider", ""), before)[2]
                ready, replacement = self.quota_prepare(
                    target, info, require_quiescent=True if collected else None,
                    allow_closed_state=collected,
                    require_live_workspace=collected,
                    expected_workspace=orig_wid,
                )
                if not ready:
                    self._skip_waiting(target, waiting, self.quota_checks[target]["reason"])
                    continue
                info, fail_reason, fresh_status = self._final_eligibility_check(
                    target, non_worker, allow_closed=collected,
                    require_live_workspace=collected,
                    expected_workspace=orig_wid,
                )
                sent_model = replacement or before
                # Re-read after the inspect RPC. A parallel monitor can latch this pool while it is in flight.
                if (info is None or sweep_model(info) != sent_model
                        or ((replacement or info.get("provider") == "pi")
                            and not self.replacement_unlatched(sent_model))):
                    self._skip_waiting(target, waiting, fail_reason or "model or latch eligibility changed before send",
                                       status_override=fresh_status)
                    continue
            plan_mode_status = ""
            provider_value = info.get("provider") or self.snapshot.agents.get(target, {}).get("provider")
            plan_codex = getattr(self.args, "codex_plan_mode", False) and is_codex_provider(provider_value)
            if plan_codex and worker_reason(target, info, self.assignments):
                plan_mode_status = "preserved-worker-mode"
            elif plan_codex:
                plan_mode_status = "plugin-requested"
            message_id = str(uuid.uuid4())
            prompt = self.prompt(waiting, message_id, plan_mode=plan_mode_status == "plugin-requested")
            sent_after = max(time.time(), agent_updated_epoch(info))
            status = queue_message(self.client, target, prompt, self.env)
            delivery = Delivery(
                target, waiting | {target}, message_id, status, plan_mode_status,
                ack_sender=self.caller or "operator",
            )
            self.deliveries.append(delivery)
            self._record_admission(delivery)
            if self.quota_enabled() and provider_value == "pi" and status in {"queued", "sent", "completed"}:
                excluded = frozenset({original_pool}) if replacement else frozenset()
                self.switched_deliveries[message_id] = QuotaDelivery(
                    sweep_model(info), sent_after, excluded,
                    require_live_workspace=collected,
                    workspace_id=orig_wid,
                )
            sent_in_pass += 1

    def prompt(self, workers, message_id, *, plan_mode=False):
        body = self.args.message or QUIET
        if getattr(self.args, "codex_plan_mode", False):
            command = PLAN_COMMAND.match(body)
            if command and not plan_mode:
                body = f"Run /{command[1]}." + body[command.end():]
            elif plan_mode and not command:
                raise ValueError("--codex-plan-mode requires a message starting with /loose or /steps")
        if self.args.reason:
            body += "\nReason: " + self.args.reason
        ack = self.ack_text(message_id)
        if getattr(self.args, "direct", False) and len(workers) == 1:
            reply = (
                "Please include this exact line in your final response "
                "(do not send a separate paseo send callback):\n"
                f"{ack}"
            )
            return f"{body}\n\n{reply}"
        designations = "\n".join(designation(self.previous[worker]) for worker in sorted(workers))
        reply = f"Please reply with this exact line in your final response:\n{ack}"
        return f"{body}\n\nCovered local agents (Paseo metadata):\n{designations}\n\n{reply}"

    def acknowledged(self):
        acknowledged = set()
        for delivery in self.deliveries:
            if delivery.status == "acknowledged":
                acknowledged.update(delivery.covered)
        return acknowledged

    def pending(self):
        deferred = {ident for fb in self.deferred_fallbacks.values() for ident in fb.covered}
        return (self.required | deferred) - self.acknowledged() - self.caller_owned

    def report(self, kind, number, start, *, diagnose=False, writers=None):
        processes = {} if self.remote else process_table()
        pid_agents = {}
        for pid, proc in processes.items():
            if proc.name in PROVIDERS or (diagnose and proc.name in {"bgrun", "gh-pr-wait"}):
                pid_agents[pid] = process_agent(pid)
        acknowledged = self.acknowledged() if (kind != "plan" or self.deliveries) else set()
        pending = (self.required - self.caller_owned) if (kind == "plan" and not self.deliveries) else self.pending()
        mode_name = self._mode_name()
        payload = {
            "kind": kind, "mode": mode_name,
            "server_id": self.server, "caller": self.caller,
            "written_at": int(time.time()),
            "elapsed_seconds": round(self.clock() - start, 2),
            "report": number, "max_reports": getattr(self.args, "max_reports", 0),
            "interval_seconds": getattr(self.args, "interval", 0),
            "running": [self.snapshot.describe(ident) for ident in sorted(self.running)],
            "local_tui_processes_without_paseo_id": standalone_tuis(processes, pid_agents.get),
            "caller_owned": [self.previous[ident] for ident in sorted(self.caller_owned)],
            "plan": [
                {"target": self.previous[target],
                 "covered": [self.previous[worker] | {"via": self.routes[worker]["via"]}
                             for worker in sorted(workers)]}
                for target, workers in sorted(self.groups.items())
            ],
            "acknowledged": sorted(acknowledged),
            "pending": sorted(pending),
            "deliveries": [
                _serialize_delivery(delivery, default_sender=self.caller or "operator")
                for delivery in self.deliveries
            ],
        }
        if self.deferred_fallbacks:
            payload["deferred_fallbacks"] = [
                _serialize_deferred_fallback(fb) for _, fb in sorted(self.deferred_fallbacks.items())
            ]
        if self.args.message is not None:
            payload["message_sha256"] = message_digest(self.args.message)
        if self.quota_enabled():
            if kind == "plan":
                for target in sorted(self.groups):
                    collected = self.collected(target)
                    orig_wid = self.snapshot.agents.get(target, {}).get("workspaceId")
                    expected_ws = orig_wid if collected and isinstance(orig_wid, str) else None
                    info, _, _ = self._final_eligibility_check(
                        target, self.args.non_worker,
                        allow_closed=collected,
                        require_live_workspace=collected,
                        expected_workspace=expected_ws,
                    )
                    if info is not None:
                        self.quota_prepare(
                            target, info, dry_run=True,
                            allow_closed_state=collected,
                            require_live_workspace=collected,
                            expected_workspace=expected_ws,
                        )
            payload["quota_checks"] = list(self.quota_checks.values())
            payload["quota_switches"] = self.quota_switches
            payload["skipped_latch_rows"] = self.skipped_latch_rows
            payload["unknown_latch_rows"] = self.unknown_latch_rows
            payload["closed_depleted"] = list(self.closed_depleted.values())
        if self.skipped or getattr(self.args, "idle_only", False) or getattr(self.args, "non_worker", False):
            payload["skipped"] = [self.skipped[ident] for ident in sorted(self.skipped)]
        if self.args.lead:
            payload["leads"] = self.args.lead
            payload["target_workspaces"] = [clean(row.get("workspaceId")) for row in self.writer_windows]
            if self.args.quiet:
                payload["writers"] = writers if writers is not None else writer_status(self.writer_windows)
                payload["complete"] = kind == "complete"
        if diagnose:
            remaining = set(pending) if getattr(self.args, "idle_only", False) else (self.running | pending)
            remaining |= {self.routes[ident]["target"] for ident in pending if ident in self.routes}
            payload["diagnostics"] = [
                self.diagnose(ident, processes, pid_agents) for ident in sorted(remaining)
            ]
        return payload

    def diagnose(self, ident, processes, pid_agents):
        info, activity = {}, {}
        if ident in self.snapshot.agents:
            try:
                info = self.client.inspect_agent(ident)
            except DaemonError:
                info = {"error": "Paseo inspect unavailable"}
            if self.quota_enabled() and ident in self.quota_checks:
                return {"agent": self.snapshot.describe(ident),
                        "quota_check": self.quota_checks[ident]}
            try:
                activity = self.client.get_agent_activity(ident, limit=5)
            except DaemonError:
                activity = {"error": "Paseo activity unavailable"}
        target = self.routes.get(ident, {}).get("target", ident)
        return {
            "agent": self.snapshot.describe(ident), "lead": self.snapshot.describe(target),
            "blocked": self.blocked.get(target), "inspect": excerpt(info, 512),
            "activity": excerpt(activity, 4000),
            "pending_permissions": excerpt(self.snapshot.permissions.get(ident, []), 512),
            "ps": process_diagnostics(processes, ident, info, pid_agents),
        }

    def run(self, directory, directory_fd):
        return run_monitor(self, directory, directory_fd)


def run_monitor(monitor, directory, directory_fd):
    args = monitor.args
    if getattr(args, "resume", False):
        monitor.seed_from_latest(directory_fd)
    start = monitor.clock()
    number = 0
    while True:
        monitor.refresh()
        monitor.deliver()
        complete = not monitor.pending() and (not args.quiet or not monitor.running)
        writers = writer_status(monitor.writer_windows) if args.lead and args.quiet else None
        complete = complete and (writers is None or writers["complete"])
        due = monitor.clock() >= start + (number + 1) * args.interval
        if complete or due:
            number += int(due)
            timed_out = number >= args.max_reports and not complete
            kind = "complete" if complete else "progress"
            report = monitor.report(kind, number, start, diagnose=timed_out, writers=writers)
            write_report(directory, directory_fd, report)
            show(report, args.json)
            if complete or timed_out:
                return 2 if timed_out else 0
        next_report = start + (number + 1) * args.interval
        monitor.sleep(min(args.poll_seconds, max(0, next_report - monitor.clock())))


class FleetIdleSweep:
    """Run one staggered idle monitor per connected box and emit one report."""

    def __init__(self, local):
        self.args = local.args
        self.caller = local.caller
        self.clock = local.clock
        self.sleep = local.sleep
        self._shared_quota = {"quota": None, "read_at": None}
        local._shared_quota = self._shared_quota
        self.monitors = {local.server: (local_host_name(), local)}
        self.excluded = []
        self.unavailable = {}
        self.failures = {}
        self.preserved_deliveries = {}
        self.preserved_fallbacks = {}
        self.preserved_hosts = {}
        self._known_host_labels = {}
        self._seeded = False
        if local_host_name().casefold() in DANN_HOSTS:
            return
        try:
            rows = connected_idle_hosts(local.env)
        except DaemonError:
            self.unavailable["?"] = {"host": "?", "reason": "connected-host discovery failed"}
            return

        try:
            fleet_config = ade_fleet_config.load_fleet_config()
        except (OSError, ValueError):
            fleet_config = None
        endpoints = {}
        endpoint_owners = {}
        for row in rows:
            host = clean(row.get("label")) or "?"
            raw_endpoint = connected_endpoint(row.get("targetDescription"))
            endpoint_host = urlsplit(raw_endpoint).hostname.split(".", 1)[0] if raw_endpoint else ""
            raw_server_id = row.get("serverId")
            try:
                parsed_id = server_id(raw_server_id)
            except ValueError:
                parsed_id = ""
            if parsed_id:
                self._known_host_labels[parsed_id] = host
            if row.get("enabled") is not True or row.get("status") != "online":
                continue
            try:
                ident = server_id(raw_server_id)
            except ValueError:
                self.unavailable["?"] = {"host": host, "reason": "connected box has no valid server ID"}
                continue
            if ident == local.server:
                continue
            if {host.casefold(), endpoint_host.casefold()} & DANN_HOSTS:
                self.excluded.append({"server_id": ident, "host": host, "reason": "Dann runs its own sweeps"})
                continue
            if raw_endpoint is None:
                self.unavailable[ident] = {"server_id": ident, "host": host, "reason": "no usable registered CLI endpoint"}
                continue
            if ident in endpoints:
                if endpoints[ident] == raw_endpoint:
                    continue
                self.monitors.pop(ident, None)
                self.unavailable[ident] = {"server_id": ident, "host": host, "reason": "ambiguous registered CLI endpoint"}
                continue
            endpoints[ident] = raw_endpoint
            prior = endpoint_owners.setdefault(raw_endpoint, ident)
            if prior != ident:
                prior_host, _ = self.monitors.pop(prior, ("?", None))
                for ambiguous, label in ((prior, prior_host), (ident, host)):
                    self.unavailable.setdefault(ambiguous, {"server_id": ambiguous, "host": label,
                                                            "reason": "endpoint shared by multiple server IDs"})
                continue
            fleet_host = fleet_config.host_by_server_id(ident) if fleet_config else None
            if fleet_host and fleet_host.name in DANN_HOSTS:
                self.excluded.append({"server_id": ident, "host": host, "reason": "Dann runs its own sweeps"})
                continue
            client = RemoteIdleClient(ident, raw_endpoint, local.env, fleet_host)
            monitor = Monitor(self.args, client, local.caller, clock=self.clock, sleep=self.sleep, server=ident,
                              shared_quota=self._shared_quota, jitter_fn=local._jitter_fn)
            monitor.host = host
            self.monitors[ident] = (host, monitor)

    def seed_from_latest(self, directory_fd):
        if self._seeded:
            return
        self._seeded = True
        wall_now = time.time()
        by_server, fallbacks_by_server, host_labels = load_resume_state(
            directory_fd,
            mode="idle",
            message_sha256=message_digest(getattr(self.args, "message", None)),
            fleet=True,
            max_age=resume_max_age_seconds(self.args),
            now=wall_now,
        )
        for server in sorted(set(by_server) | set(fallbacks_by_server)):
            dels = by_server.get(server, [])
            fbs = fallbacks_by_server.get(server, [])
            if server in self.monitors:
                _, monitor = self.monitors[server]
                monitor.seed_deliveries(dels, now=wall_now)
                if monitor.quota_enabled():
                    monitor.seed_deferred_fallbacks(fbs)
            else:
                self.preserved_deliveries[server] = list(dels)
                self.preserved_fallbacks[server] = list(fbs)
                host = host_labels.get(server) or self._known_host_labels.get(server) or "?"
                self.preserved_hosts[server] = host
                if any(d.status != "acknowledged" for d in dels) or bool(fbs):
                    self.unavailable.setdefault(
                        server,
                        {
                            "server_id": server,
                            "host": host,
                            "reason": "offline or unreachable during --resume with unresolved deliveries",
                        },
                    )

    def _each(self, method):
        def invoke(item):
            server, (_, monitor) = item
            try:
                getattr(monitor, method)()
            except (DaemonError, OSError, ade_coord.CoordinationError, succession.SuccessionError) as exc:
                reason = "verification timed out after two attempts" if str(exc).endswith("after two attempts") else None
                return server, f"{method} failed" + (f": {reason}" if reason else "")
            return None

        work = [(server, box) for server, box in self.monitors.items()
                if method == "refresh" or server not in self.failures]
        if work:
            with ThreadPoolExecutor(max_workers=min(8, len(work))) as pool:
                for failure in pool.map(invoke, work):
                    if failure is not None:
                        server, reason = failure
                        self.failures[server] = reason

    def refresh(self):
        self.failures.clear()
        with QUOTA_READ_LOCK:
            read_at = self._shared_quota["read_at"]
            if (self._shared_quota["quota"] is not None and read_at is not None
                    and max(0.0, self.clock() - read_at) >= QUOTA_CACHE_TTL_SECONDS):
                self._shared_quota["quota"] = None
                self._shared_quota["read_at"] = None
        self._each("refresh")

    def deliver(self):
        if any(m.has_pi_latch_targets() for _, m in self.monitors.values()):
            try:
                valid, _, _ = pi_defaults.parse_latches(pi_defaults.local_latch_records())
                pi_defaults.publish_latch_records(valid)
            except (OSError, ValueError):
                pass
            self._each("publish_visible_caps")
        self._each("deliver")

    def pending(self):
        has_preserved_pending = (
            any(any(d.status != "acknowledged" for d in dels) for dels in self.preserved_deliveries.values())
            or any(bool(fbs) for fbs in self.preserved_fallbacks.values())
        )
        return bool(
            self.unavailable
            or self.failures
            or has_preserved_pending
            or any(m.pending() for _, m in self.monitors.values())
        )

    def report(self, kind, number, start, *, diagnose=False, writers=None):
        combined = {"kind": kind, "mode": "idle", "scope": "fleet", "caller": self.caller,
                    "written_at": int(time.time()),
                    "report": number,
                    "elapsed_seconds": round(self.clock() - start, 2),
                    "interval_seconds": self.args.interval, "max_reports": self.args.max_reports,
                    "hosts": [], "excluded_hosts": self.excluded,
                    "unavailable_hosts": list(self.unavailable.values())}
        if self.args.message is not None:
            combined["message_sha256"] = message_digest(self.args.message)
        keys = ("running", "local_tui_processes_without_paseo_id", "caller_owned",
                "plan", "acknowledged", "pending", "deliveries", "skipped")
        if any(m.quota_enabled() for _, m in self.monitors.values()):
            keys += ("quota_checks", "quota_switches", "closed_depleted")
        if diagnose:
            keys += ("diagnostics",)
        for key in keys:
            combined[key] = []
        ready = [(server, monitor) for server, (_, monitor) in self.monitors.items() if hasattr(monitor, "groups")]
        box_reports = {}
        report_errors = {}

        def _run_report(item):
            server, monitor = item
            try:
                box = monitor.report(kind, number, start, diagnose=diagnose and not self.failures.get(server))
                return server, box, None
            except (DaemonError, OSError):
                return server, None, f"{kind} report failed"

        if len(ready) > 1:
            with ThreadPoolExecutor(max_workers=min(8, len(ready))) as pool:
                results = list(pool.map(_run_report, ready))
        else:
            results = [_run_report(item) for item in ready]
        for server, box, err in results:
            if err is not None:
                report_errors[server] = err
            else:
                box_reports[server] = box

        for server, (host, monitor) in self.monitors.items():
            scope = {"server_id": server, "host": host}
            failure = self.failures.get(server)
            if failure:
                combined["unavailable_hosts"].append(scope | {"reason": failure})
            elif server in report_errors:
                combined["unavailable_hosts"].append(scope | {"reason": report_errors[server]})
            if not hasattr(monitor, "groups") or server in report_errors:
                ack_set = monitor.acknowledged()
                pend_set = (
                    monitor.pending()
                    | {ident for d in monitor.deliveries if d.status != "acknowledged" for ident in d.covered}
                ) - ack_set - monitor.caller_owned
                ack_ids = sorted(ack_set)
                pend_ids = sorted(pend_set)
                for delivery in monitor.deliveries:
                    combined["deliveries"].append(
                        _serialize_delivery(delivery, default_sender=monitor.caller or "operator") | scope
                    )
                for fb in monitor.deferred_fallbacks.values():
                    combined.setdefault("deferred_fallbacks", []).append(
                        _serialize_deferred_fallback(fb) | scope
                    )
                for ident in ack_ids:
                    if ident not in combined["acknowledged"]:
                        combined["acknowledged"].append(ident)
                for ident in pend_ids:
                    if ident not in combined["pending"]:
                        combined["pending"].append(ident)
                continue
            box = box_reports[server]
            host_report = scope | {"pending": box["pending"], "acknowledged": box["acknowledged"]}
            if "skipped_latch_rows" in box:
                host_report["skipped_latch_rows"] = box["skipped_latch_rows"]
                host_report["unknown_latch_rows"] = box["unknown_latch_rows"]
            combined["hosts"].append(host_report)
            for key in keys:
                for row in box.get(key, ()):
                    combined[key].append(row | scope if isinstance(row, dict) else row)
            for row in box.get("deferred_fallbacks", ()):
                combined.setdefault("deferred_fallbacks", []).append(row | scope)
        for server in sorted(set(self.preserved_deliveries) | set(self.preserved_fallbacks)):
            host = self.preserved_hosts.get(server, "?")
            scope = {"server_id": server, "host": host}
            dels = self.preserved_deliveries.get(server, [])
            fbs = self.preserved_fallbacks.get(server, [])
            ack_set = {ident for d in dels if d.status == "acknowledged" for ident in d.covered}
            pend_set = (
                {ident for d in dels if d.status != "acknowledged" for ident in d.covered}
                | {ident for fb in fbs for ident in fb.covered}
            ) - ack_set
            for d in dels:
                combined["deliveries"].append(_serialize_delivery(d) | scope)
            for fb in fbs:
                combined.setdefault("deferred_fallbacks", []).append(
                    _serialize_deferred_fallback(fb) | scope
                )
            for ident in sorted(ack_set):
                if ident not in combined["acknowledged"]:
                    combined["acknowledged"].append(ident)
            for ident in sorted(pend_set):
                if ident not in combined["pending"]:
                    combined["pending"].append(ident)
        return combined

    def run(self, directory, directory_fd):
        return run_monitor(self, directory, directory_fd)


def reset_plan_mode(client, args, caller):
    monitor = Monitor(args, client, caller)
    info, reason, _ = monitor._final_eligibility_check(args.agent, False)
    if info is None:
        raise ValueError(f"cannot reset Plan Mode: {reason}")
    if not is_codex_provider(info.get("provider")):
        raise ValueError("reset-plan-mode requires a Codex agent")
    client.set_agent_feature(args.agent, "plan_mode", False)
    current = client.inspect_agent(args.agent, cli_shape=False)
    options = mapping(current.get("options"))
    plan_feature = next((row for row in current.get("features") or [] if row.get("id") == "plan_mode"), {})
    if options.get("plan_mode", plan_feature.get("value")) is not False:
        raise DaemonError("Plan Mode reset was accepted but readback did not confirm false")
    result = {"agent_id": args.agent, "server_id": monitor.server, "plan_mode": False}
    print(json.dumps(result) if args.json else f"Plan Mode is off for {args.agent} on this box.")
    return 0


def show(report, as_json):
    if as_json:
        print(json.dumps(report, ensure_ascii=True), flush=True)
        return
    if report["kind"] == "progress":
        seconds = report["report"] * report["interval_seconds"]
        elapsed = f"{seconds / 60:g}m" if seconds % 60 == 0 else f"{seconds:g}s"
        print(f'Report {report["report"]}/{report["max_reports"]} (+{elapsed})')
    print(f'{report["mode"]} {report["kind"]}: {len(report["running"])} running, '
          f'{len(report["pending"])} pending', flush=True)
    # Include designations and visibility even in human mode. Keep multiline
    # daemon excerpts escaped as data in both formats.
    print(json.dumps(report, ensure_ascii=True, indent=2), flush=True)


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return number


def non_negative(value):
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise argparse.ArgumentTypeError("must be a finite non-negative number")
    return number


def non_negative_int(value):
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be a non-negative integer")
    return number


def reports(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def lead_argument(value):
    if not agent_id(value):
        raise argparse.ArgumentTypeError("expected a full Paseo agent UUID")
    return agent_id(value)


def main_transfer(args, client):
    if args.command == "transfer-plan":
        result = transfer_plan(args, client)
        ready = result["eligible_for_native_set"]
    else:
        caller = agent_id(resolve_paseo_agent_id()) if args.apply else ""
        result = transfer_rebind(args, client, caller)
        ready = not result["blockers"]
    print(json.dumps(result, ensure_ascii=True, indent=None if args.json else 2))
    return 0 if ready else 2


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "run", "quiet", "idle", "status"):
        command = subcommands.add_parser(name)
        command.add_argument("--json", action="store_true")
        if name != "plan":
            command.add_argument("--state-dir", type=Path, default=os.environ.get(STATE_ENV) or
                                 Path.home() / ".local/state/djbclark-ade/tell-all-local")
        if name == "status":
            continue
        command.add_argument("--dry-run", action="store_true")
        command.add_argument("--lead", type=lead_argument, action="append", default=[])
        if name == "quiet":
            command.set_defaults(quiet=True, message=None, direct=False, idle_only=False, non_worker=False, delay=0.0, codex_plan_mode=False)
            command.add_argument("positional_reason", nargs="?")
        elif name == "idle":
            command.add_argument("--no-quota-switch", action="store_true",
                                 help="bypass the /loose quota check and model switching")
            command.set_defaults(quiet=False, reason=None, direct=True, idle_only=True, non_worker=False)
            command.add_argument("positional_message", nargs="?")
            command.add_argument("--message")
            workers = command.add_mutually_exclusive_group()
            workers.add_argument("--include-workers", dest="non_worker", action="store_false",
                                 help="include eligible idle workers (the default)")
            workers.add_argument("--non-worker", action="store_true", help="exclude dispatched workers")
            command.add_argument("--local-only", action="store_true", help="skip connected boxes for this idle sweep")
            command.add_argument("--include-collected", action="store_true",
                                 help="also send to unarchived agents Paseo unloaded after an idle hour "
                                      "(status closed, workspace live); the send resumes them")
            command.add_argument("--max-running", type=non_negative_int, default=0,
                                 help="hold further sends on a box while this many of the sweep's sends are "
                                      "still running there (default: no limit)")
            command.add_argument("--codex-plan-mode", action="store_true",
                                 help="offer leading /loose or /steps to Codex's Plan Mode plugin")
            command.add_argument("--delay", type=non_negative, default=IDLE_DELAY_SECONDS,
                                 help="seconds between sends on each box (default: %(default)s)")
            command.add_argument("--jitter", type=non_negative, default=0.0,
                                 help="random additional 0..SECS delay per send to avoid synchronized bursts (default: %(default)s)")
        else:
            mode = command.add_mutually_exclusive_group(required=name == "run")
            mode.add_argument("--quiet", action="store_true")
            mode.add_argument("--message")
            command.add_argument("--direct", action="store_true")
            command.add_argument("--idle-only", action="store_true")
            command.add_argument("--non-worker", action="store_true")
            command.add_argument("--codex-plan-mode", action="store_true")
            command.add_argument("--delay", type=non_negative, default=0.0)
        if name != "idle":
            command.add_argument("--reason")
        if name != "plan":
            command.add_argument("--interval", type=positive, default=180)
            command.add_argument("--max-reports", type=reports, default=3)
            command.add_argument("--poll-seconds", type=positive, default=5)
            command.add_argument("--resume", action="store_true",
                                 help="seed acknowledged and in-flight deliveries from latest.json "
                                      "(rejects state older than --resume-max-age, default max(3 * --interval, 1800)s)")
            command.add_argument("--resume-max-age", type=positive, default=None,
                                 help="maximum age in seconds of latest.json accepted by --resume "
                                      "(default: max(3 * --interval, 1800))")
    reset = subcommands.add_parser("reset-plan-mode", help="clear Plan Mode on one verified idle local Codex tab")
    reset.add_argument("agent", type=lead_argument)
    reset.add_argument("--json", action="store_true")
    transfer = subcommands.add_parser("transfer-plan")
    selection = transfer.add_mutually_exclusive_group(required=False)
    selection.add_argument("--lead", type=lead_argument, action="append", default=[])
    selection.add_argument("--repo", type=ws_names.check_repo, action="append", default=[])
    selection.add_argument("--all", dest="all_workspaces", action="store_true")
    transfer.add_argument("--agents", action="append", default=[], metavar="ID[,ID...]",
                          help="restrict plan to specific agent UUIDs or unique prefixes (comma-separated or repeatable)")
    transfer.add_argument("--live-only", action="store_true",
                          help="exclude archived, closed, and ade.retired=1 agents from the plan")
    transfer.add_argument("--dest-server", type=server_id, required=True)
    transfer.add_argument("--dest-root", required=True)
    transfer.add_argument("--dest-parity-report", type=Path,
                          help="fresh JSON from ade-host-parity run on the destination")
    transfer.add_argument("--output", type=Path)
    transfer.add_argument("--json", action="store_true")
    rebind = subcommands.add_parser("transfer-rebind")
    rebind.add_argument("--source-manifest", type=Path, required=True)
    rebind.add_argument("--dest-server", type=server_id, required=True)
    rebind.add_argument("--claude-config-dir", action="append", type=Path, default=[],
                        help="additional Claude profile directory to check on the destination")
    rebind.add_argument("--apply", action="store_true")
    rebind.add_argument("--reconcile-unsent-orientation", type=lead_argument, action="append", default=[])
    rebind.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "transfer-plan":
        if not (args.lead or args.repo or args.all_workspaces or args.agents):
            parser.error("transfer-plan requires one of --lead, --repo, --all, or --agents")
        return args
    if args.command in {"status", "reset-plan-mode", "transfer-rebind"}:
        return args
    if args.command == "idle":
        positional_msg = getattr(args, "positional_message", None)
        if args.message is not None and positional_msg is not None:
            parser.error("idle takes either --message or a positional message, not both")
        args.message = args.message if args.message is not None else positional_msg
        if args.message is None:
            parser.error("idle requires a message (--message TEXT or positional TEXT)")
    if args.quiet and (args.direct or args.idle_only or args.non_worker or args.codex_plan_mode):
        parser.error("--direct, --idle-only, --non-worker, and --codex-plan-mode cannot be combined with quiet mode")
    if args.idle_only and not args.direct:
        parser.error("--idle-only requires --direct (or use the idle subcommand)")
    positional = getattr(args, "positional_reason", None)
    if args.reason is not None and (positional is not None or not args.quiet):
        parser.error("--reason requires quiet mode and cannot be combined with a positional reason")
    args.reason = clean(args.reason or positional, 1200, multiline=True)
    if args.message is not None:
        args.message = clean(args.message, 8000, multiline=True)
        if not args.message:
            parser.error("--message must contain text")
    if args.codex_plan_mode and (not args.message or not PLAN_COMMAND.match(args.message)):
        parser.error("--codex-plan-mode requires a message starting with /loose or /steps")
    return args


def main(argv=None):
    args = parse_args(argv)
    try:
        if args.command == "status":
            with state_directory(args.state_dir) as fd, open_latest(fd) as report:
                show(json.load(report), args.json)
            return 0
        client = PaseoClient(timeout=5, cache_ttl_s=0)
        if args.command in {"transfer-plan", "transfer-rebind"}:
            return main_transfer(args, client)
        caller = agent_id(resolve_paseo_agent_id())
        if args.command == "reset-plan-mode":
            return reset_plan_mode(client, args, caller)
        monitor = Monitor(args, client, caller)
        if args.command == "idle" and not args.local_only and not args.lead:
            monitor = FleetIdleSweep(monitor)
        if args.command == "plan" or args.dry_run:
            if getattr(args, "resume", False) and args.command != "plan":
                try:
                    with state_directory(args.state_dir) as fd:
                        monitor.seed_from_latest(fd)
                except FileNotFoundError:
                    pass
            monitor.refresh()
            plan = monitor.report("plan", 0, monitor.clock())
            show(plan, args.json)
            return 2 if plan.get("unavailable_hosts") else 0
        with state_directory(args.state_dir, create=True) as fd:
            check_latest(fd)
            return monitor.run(args.state_dir, fd)
    except (DaemonError, OSError, ValueError, PaseoIdentityAmbiguousError, succession.SuccessionError,
            ade_coord.CoordinationError, subprocess.SubprocessError, TypeError, KeyError, AttributeError) as exc:
        detail = str(exc)
        if args.command in {"transfer-plan", "transfer-rebind"} and not isinstance(exc, ValueError):
            # Raw daemon and Git errors can include argv or unrelated metadata.
            detail = f"{type(exc).__name__} while inspecting transfer state"
        print(f"ade-tell-all-local: {clean(detail, 512)}", file=sys.stderr)
        return 1
