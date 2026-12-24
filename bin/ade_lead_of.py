"""Repo-keyed lead lookup and live candidate discovery (Carried #106 and #107, 2026-11-26).

`ade-self-session finish` and `ade-self-session link` write a repo-keyed lead record under
`${ADE_REPO_LEADS_DIR:-${ADE_SELF_SESSION_STATE:-~/.local/state/djbclark-ade/self-session}/repo-leads}/<repo>.json`.
Operators can also set one directly with `bin/ade-lead-of set REPO AGENT_ID`.

Resolution order (`resolve_repo_lead`):
  1. Authoritative repo-keyed record for this `PASEO_HOME`, followed through `ade_lead_succession`
     (completed chain + fresh live acknowledged hop) and confirmed `Archived: false` via Paseo ->
     `verified: true`.
  2. If no live verified record exists (absent, stale/archived, or unknown to Paseo), discover live
     (`Archived: false`, non-worker) candidate leads for `REPO` via structured metadata (`ade.repo`
     + lead labels, registered `LEAD` window in `ade_ws_names`, or a lead label + repo cwd). Every fallback result carries
     `verified: false` and is NEVER used as an automatic send redirect.

Default when a repo has no live lead (operator rulings 2026-12-05 and 2026-12-21: "you can and should always start a new
lead [when a repo has none]"):
`bin/ade-lead-of ensure REPO [--cwd DIR]` re-checks the repo live under the per-repo lock and opens a fresh top-level lead
whenever the repo has no live lead — both for a dead recorded lead (closed, archived or gone) and for a repo with no lead
record ever (no record and no live candidate/rival).
- On hosts listed in `[lead_launch].hosts` (operator ruling 2026-12-13: `bigmac` only for Hermes, so other hosts never spawn
  an unmanaged Telegram gateway), `ensure` launches the primary `[lead_launch]` Hermes config (and queues the lead its agent id).
- On any host outside `[lead_launch].hosts` (e.g. `vps-hub`, `mac`) when opening a lead for this host's checkout, `ensure`
  selects `[lead_launch.fallback]` in `config/ade.toml` (default: `pi/anthropic/claude-opus-5-5`, thinking `high`, no `--mode`
  because Pi has no selectable modes; `mode` is optional per table) and logs `launch_choice` in the result JSON. Direct
  Hermes launches off `[lead_launch].hosts` still fail closed (`check_hermes_host`).
- Coordination enrollments: `enrolled_hold` inspects each enrolled owner live on its own host. When the owner is archived or
  gone on its own host, the enrollment is treated as stale and taken over through `ade-coord` (`role recover-transfer`) after
  the new lead opens rather than blocking `ensure`. An unreachable owner host still fails closed.
It never messages, resumes or un-archives a dead lead. Refusal texts (`ade_send_guard`, `get`, `check`, `list --check`, and
watcher alerts) name the exact `ensure_command` (`ade-lead-of ensure REPO [--cwd DIR]`).

Exit codes for `bin/ade-lead-of`:
  0  resolved a verified live lead (or a single unverified fallback when `--allow-unverified` is set); `ensure`: opened one
  1  no lead found or multiple ambiguous candidates; `ensure`: could not open one (Paseo, router or launch failure)
  2  invalid usage or repo/UUID validation failure
  3  unverified fallback guess (single candidate or Paseo unavailable to confirm a recorded lead)
  4  MEANS OPPOSITE THINGS per subcommand: read it only together with the subcommand that ran.
     `ensure`: HEALTHY, nothing was opened because a live lead, a live handoff successor, a live agent of the repo or the
       coordination authority already covers the repo (use the lead named in the message)
     `check`: UNHEALTHY, a recorded repo lead is stale (archived, or gone from Paseo, with no live successor)

Stale records (2026-12-05): `ade-self-session finish` never overwrites another chain's live lead, but a recorded
lead that is archived with no live successor is dead. `assess_repo_lead` classes a record (`live`, `stale`,
`missing`, `unknown`, `error`); `advance_repo_lead(..., takeover_of=DEAD)` lets `finish` replace exactly that
dead lead (compare-and-swap under the per-repo lock); `ade-lead-of check [--notify]` reports stale records
read-only (and, with `--notify`, pings once per stale record) so a watcher sees the drift without any finish.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ade_lead_profiles import is_hermes_profile, is_hermes_provider, profile_launch  # noqa: E402
import ade_lead_succession as succ  # noqa: E402
import ade_paseo_client as paseo_client  # noqa: E402
from ade_send_origin import origin_env_for_argv  # noqa: E402 - Fork 15+ system send origin (docs/uparrow-smoke.md)
import ade_ws_names as ws_names  # noqa: E402

REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
UUID_RE = succ.UUID_RE
REPO_LEADS_ENV = "ADE_REPO_LEADS_DIR"
MAX_RECORD_BYTES = 65536
NIL_UUID = "00000000-0000-4000-8000-000000000000"  # fills the discarded `--lead` head of a router plan when no id is at hand

EXIT_OK = 0
EXIT_NOT_FOUND = 1
EXIT_USAGE = 2
EXIT_UNVERIFIED = 3
EXIT_LIVE = 4  # `ensure`: a live lead exists, nothing opened (HEALTHY; the same number is UNHEALTHY for `check`: see EXIT_STALE)
EXIT_STALE = 4  # `check`: a recorded lead is stale (UNHEALTHY; the same number is HEALTHY for `ensure`: see EXIT_LIVE)

ENSURE_BIN = "~/src/djbclark-ade/bin/ade-lead-of"  # the canonical checkout's helper: the text a refusal tells an agent to run
DEAD_STATES = frozenset(("archived", "closed", "error", "gone"))
STRIPPED_ENV = ("PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_WORKSPACE_ID")  # a new lead is top-level, never a child of the caller



def _env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def validate_repo(repo: str) -> str:
    if not isinstance(repo, str) or not REPO_RE.fullmatch(repo) or repo in (".", ".."):
        raise ValueError(f"invalid repo name {repo!r} (expected [A-Za-z0-9][A-Za-z0-9._-]*)")
    return repo


def default_repo_leads_dir(state_dir: Path | None = None, env: Mapping[str, str] | None = None) -> Path:
    e = _env(env)
    override = e.get(REPO_LEADS_ENV)
    if override:
        return Path(override)
    base = state_dir if state_dir is not None else succ.default_state_dir(e)
    return Path(base) / "repo-leads"


def repo_record_path(
    repo: str,
    *,
    repo_leads_dir: Path | None = None,
    state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    clean = validate_repo(repo)
    base = Path(repo_leads_dir) if repo_leads_dir is not None else default_repo_leads_dir(state_dir, env)
    return base / f"{clean}.json"


def _read_regular_json(path: Path) -> dict[str, Any] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o022):
                return None
            raw = os.read(fd, MAX_RECORD_BYTES + 1)
        finally:
            os.close(fd)
        if len(raw) > MAX_RECORD_BYTES:
            return None
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise OSError(f"refusing to overwrite symlink {path}")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_repo_lead(
    repo: str,
    *,
    repo_leads_dir: Path | None = None,
    state_dir: Path | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Read and validate the durable repo-keyed lead record for `repo` on `home`, else None."""
    try:
        clean = validate_repo(repo)
    except ValueError:
        return None
    path = repo_record_path(clean, repo_leads_dir=repo_leads_dir, state_dir=state_dir, env=env)
    rec = _read_regular_json(path)
    if not rec:
        return None
    if rec.get("kind") != "repo-lead" or rec.get("repo") != clean:
        return None
    lead = rec.get("lead")
    raw_home = rec.get("home")
    if not isinstance(lead, str) or not UUID_RE.fullmatch(lead):
        return None
    if not isinstance(raw_home, str) or not os.path.isabs(raw_home):
        return None
    expected_home = home if home is not None else succ.default_home(_env(env))
    try:
        if Path(raw_home).resolve() != Path(expected_home).resolve():
            return None
    except (OSError, RuntimeError, ValueError):
        return None
    return rec


@contextmanager
def _repo_lead_lock(
    clean_repo: str,
    *,
    repo_leads_dir: Path | None = None,
    state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float | None = None,
):
    """Acquire an exclusive per-repo flock without following symlinks on the store dir or lock file.

    `timeout` (seconds) polls instead of blocking forever and raises TimeoutError (an OSError) when the lock stays held."""
    path = repo_record_path(clean_repo, repo_leads_dir=repo_leads_dir, state_dir=state_dir, env=env)
    parent = path.parent
    if not parent.exists() and not parent.is_symlink():
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    dir_fd = os.open(
        str(parent),
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC,
    )
    lock_fd = -1
    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode) or dir_st.st_uid != os.geteuid() or (dir_st.st_mode & 0o022):
            raise OSError(f"repo-leads directory invalid, writable by others, or not owned by caller: {parent}")
        lock_name = f".{clean_repo}.lock"
        lock_fd = os.open(
            lock_name,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        lock_st = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != os.geteuid() or (lock_st.st_mode & 0o022):
            raise OSError(f"lock path invalid, writable by others, or not owned by caller: {parent / lock_name}")
        if timeout is None:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        else:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"repo lead lock for {clean_repo} still held after {timeout:g}s") from None
                    time.sleep(0.05)
        yield
    finally:
        if lock_fd >= 0:
            os.close(lock_fd)
        os.close(dir_fd)


def _write_repo_lead_unlocked(
    clean: str,
    lead: str,
    *,
    source: str = "manual",
    predecessor: str | None = None,
    cwd: str | None = None,
    replaced_lead: str | None = None,
    repo_leads_dir: Path | None = None,
    state_dir: Path | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    resolved_home = str((home if home is not None else succ.default_home(_env(env))).resolve())
    record: dict[str, Any] = {
        "schema_version": 1,
        "kind": "repo-lead",
        "repo": clean,
        "lead": lead,
        "home": resolved_home,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": str(source or "manual"),
        "predecessor": predecessor,
        "cwd": str(cwd) if cwd else None,
    }
    if replaced_lead:
        record["replaced_lead"] = replaced_lead
    path = repo_record_path(clean, repo_leads_dir=repo_leads_dir, state_dir=state_dir, env=env)
    _write_atomic(path, (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return record


def write_repo_lead(
    repo: str,
    lead: str,
    *,
    source: str = "manual",
    predecessor: str | None = None,
    cwd: str | None = None,
    repo_leads_dir: Path | None = None,
    state_dir: Path | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Atomically write `<repo_leads_dir>/<repo>.json` (0700 dir, 0600 file) under the per-repo lock."""
    clean = validate_repo(repo)
    if not isinstance(lead, str) or not UUID_RE.fullmatch(lead):
        raise ValueError(f"lead must be a full lowercase UUID (got {lead!r})")
    if predecessor is not None and (not isinstance(predecessor, str) or not UUID_RE.fullmatch(predecessor)):
        raise ValueError(f"predecessor must be a full lowercase UUID (got {predecessor!r})")
    with _repo_lead_lock(clean, repo_leads_dir=repo_leads_dir, state_dir=state_dir, env=env):
        return _write_repo_lead_unlocked(
            clean,
            lead,
            source=source,
            predecessor=predecessor,
            cwd=cwd,
            repo_leads_dir=repo_leads_dir,
            state_dir=state_dir,
            home=home,
            env=env,
        )


def advance_repo_lead(
    repo: str,
    lead: str,
    *,
    predecessor: str | None = None,
    source: str = "finish",
    cwd: str | None = None,
    force: bool = False,
    takeover_of: str | None = None,
    repo_leads_dir: Path | None = None,
    state_dir: Path | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Atomically advance `<repo_leads_dir>/<repo>.json` under the shared per-repo flock.

    When `force` is False (the default for `ade-self-session finish` and auto-inferred `link`),
    writes only if no valid record exists for this `PASEO_HOME`, or if the existing record's
    `lead` is `predecessor` (normal chain advance) or already `lead` (idempotent re-run).
    Otherwise returns `(False, existing_record)` without overwriting another chain's repo lead.

    `takeover_of` is a compare-and-swap for a lead the caller has already proven dead
    (`assess_repo_lead` state `stale`): when the record on disk, re-read under the lock, still names
    exactly that lead, it is replaced and the dead id is kept as `replaced_lead`. A record that changed
    in the meantime is left alone. The caller owns the liveness proof; this function only makes the swap atomic.
    """
    clean = validate_repo(repo)
    if not isinstance(lead, str) or not UUID_RE.fullmatch(lead):
        raise ValueError(f"lead must be a full lowercase UUID (got {lead!r})")
    if predecessor is not None and (not isinstance(predecessor, str) or not UUID_RE.fullmatch(predecessor)):
        raise ValueError(f"predecessor must be a full lowercase UUID (got {predecessor!r})")
    if takeover_of is not None and (not isinstance(takeover_of, str) or not UUID_RE.fullmatch(takeover_of)):
        raise ValueError(f"takeover_of must be a full lowercase UUID (got {takeover_of!r})")
    replaced: str | None = None
    with _repo_lead_lock(clean, repo_leads_dir=repo_leads_dir, state_dir=state_dir, env=env):
        if not force:
            existing = read_repo_lead(
                clean,
                repo_leads_dir=repo_leads_dir,
                state_dir=state_dir,
                home=home,
                env=env,
            )
            if existing is not None:
                allowed = {lead}
                if predecessor is not None:
                    allowed.add(predecessor)
                if existing.get("lead") not in allowed:
                    if takeover_of is None or existing.get("lead") != takeover_of:
                        return False, existing
                    replaced = takeover_of
                elif (takeover_of is None and existing.get("lead") == lead
                        and existing.get("source") == "finish-stale-takeover"
                        and isinstance(existing.get("replaced_lead"), str) and UUID_RE.fullmatch(existing["replaced_lead"])
                        and source == "finish"):
                    # an idempotent re-run of the finish that took over keeps the takeover audit on the durable record
                    source = "finish-stale-takeover"
                    replaced = existing["replaced_lead"]
        written = _write_repo_lead_unlocked(
            clean,
            lead,
            source=source,
            predecessor=predecessor,
            cwd=cwd,
            replaced_lead=replaced,
            repo_leads_dir=repo_leads_dir,
            state_dir=state_dir,
            home=home,
            env=env,
        )
        return True, written


def list_repo_leads(
    *,
    repo_leads_dir: Path | None = None,
    state_dir: Path | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    base = Path(repo_leads_dir) if repo_leads_dir is not None else default_repo_leads_dir(state_dir, env)
    try:
        names = sorted(p.name for p in base.iterdir())
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for name in names:
        if not name.endswith(".json"):
            continue
        repo = name[:-5]
        rec = read_repo_lead(repo, repo_leads_dir=base, state_dir=state_dir, home=home, env=env)
        if rec is not None:
            out.append(rec)
    return out


def _clean_cwd_repo(cwd: Any) -> str | None:
    if not isinstance(cwd, str) or not cwd.strip():
        return None
    expanded = os.path.expanduser(cwd.strip())
    if not os.path.isabs(expanded):
        return None
    try:
        real = os.path.realpath(expanded)
        home_real = os.path.realpath(str(Path.home()))
    except OSError:
        return None
    if real in ("/", home_real):
        return None
    name = ws_names.repo_of(real)
    if not name or not REPO_RE.fullmatch(name):
        return None
    return name


def infer_repo_from_agent(record: Mapping[str, Any] | None, *, allow_title_fallback: bool = False) -> str | None:
    """Derive a repo from structured labels or cwd. The old flag is accepted for callers."""
    if not isinstance(record, Mapping):
        return None
    labels = record.get("Labels") if isinstance(record.get("Labels"), Mapping) else record.get("labels")
    if isinstance(labels, Mapping):
        labelled = labels.get("ade.repo")
        if isinstance(labelled, str) and REPO_RE.fullmatch(labelled):
            return labelled
    cwd = record.get("Cwd") if isinstance(record.get("Cwd"), str) else record.get("cwd")
    from_cwd = _clean_cwd_repo(cwd)
    if from_cwd:
        return from_cwd
    return None


def _is_worker_row(row: Mapping[str, Any]) -> bool:
    labels = row.get("labels") if isinstance(row.get("labels"), Mapping) else row.get("Labels")
    labels = labels if isinstance(labels, Mapping) else {}
    if (labels.get("ade.lead") or labels.get("slice") or labels.get("ade.retired")
            or labels.get("baton-writer") or labels.get("ade.internal")
            or labels.get(paseo_client.PARENT_AGENT_ID_LABEL)):
        return True
    if row.get("background") is True or row.get("internal") is True:
        return True
    box = labels.get("ade.box")
    if isinstance(box, str) and box and box != "LEAD":
        return True
    role = labels.get("ade.role")
    if ws_names.is_watcher_role(role):
        return True
    if row.get("parentAgentId") or row.get("ParentAgentId"):
        return True
    return False


def _is_archived_row(row: Mapping[str, Any]) -> bool:
    if row.get("archived") is True or row.get("Archived") is True:
        return True
    if row.get("archivedAt") or row.get("ArchivedAt"):
        return True
    return False


def lead_state(info: Any) -> str:
    """`live`, `archived`, `closed` or `error` for an inspect/ls record; `unknown` when it says none of them.
    A closed or errored agent is not archived (a send would resume it), but it is not a working lead either."""
    if not isinstance(info, Mapping):
        return "unknown"
    if _is_archived_row(info):
        return "archived"
    status = str(info.get("Status") or info.get("status") or "").strip().lower()
    if status in ("closed", "error"):
        return status
    if info.get("Archived") is False or info.get("archived") is False:
        return "live"
    return "unknown"


def probe_state(inspect: Callable[[str], dict[str, Any]], agent_id: str) -> tuple[str, dict[str, Any] | None]:
    """`(state, record)`: `gone` when Paseo does not know the agent, `unknown` when it cannot answer, else `lead_state`."""
    try:
        info = inspect(agent_id)
    except LookupError:
        return "gone", None
    except Exception:  # noqa: BLE001 - Paseo unavailable: nothing is proven
        return "unknown", None
    return lead_state(info), info if isinstance(info, dict) else None


def _load_sibling(module_name: str):
    """Load a trusted sibling module beside `ade_lead_of.py` without pulling optional fleet deps into guard AST closure."""
    import importlib.util

    path = Path(__file__).resolve().with_name(f"{module_name}.py")
    found = sys.modules.get(module_name)
    if found is not None and getattr(found, "__file__", None) and Path(found.__file__).resolve() == path:
        return found
    key = module_name if found is None else f"_{module_name}_{path}"
    if key in sys.modules:
        return sys.modules[key]
    spec = importlib.util.spec_from_file_location(key, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load sibling {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(key, None)
        raise
    return module


def _coord():
    """The trusted sibling `ade_coord` (same loader as `ade_send_guard._coord`): valid after temporary -I paths restore."""
    return _load_sibling("ade_coord")


def _archived_here(inspect: Callable[[str], dict[str, Any]], agent_id: str) -> bool:
    """True only when this Paseo knows `agent_id` and it is archived. `gone` (another host) and any other answer are False; an
    inspect failure other than not-found raises, so the caller fails closed."""
    try:
        info = inspect(agent_id)
    except LookupError:
        return False
    return lead_state(info) == "archived"


def _make_owner_inspect(
    local_inspect: Callable[[str], dict[str, Any]],
    local_server_id: str | None,
    *,
    fleet: Any | None = None,
    paseo: str = "paseo",
    env: Mapping[str, str] | None = None,
) -> Callable[[str, str | None], dict[str, Any]]:
    """Return `(agent_id, server_id) -> inspect_dict` that checks a remote owner live on its own host.

    Raises `LookupError` when the owner's own host reports the agent does not exist (`gone`),
    and raises `OSError` / `DaemonError` when the owner's host cannot be read (fail closed).
    """
    tenv = _launch_env(env)

    def inspect_on_host(agent_id: str, server_id: str | None) -> dict[str, Any]:
        if server_id is None or (local_server_id is not None and server_id == local_server_id):
            return local_inspect(agent_id)
        if not SERVER_ID_RE.fullmatch(server_id):
            raise OSError(f"invalid owner server id: {server_id!r}")
        if fleet is not None:
            return fleet.inspect(agent_id, server_id)
        try:
            proc = subprocess.run(
                [paseo, "--host", server_id, "agent", "inspect", agent_id, "--json"],
                env=tenv,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise OSError(f"cannot reach owner host {server_id}: {type(exc).__name__}") from None
        if proc.returncode != 0:
            text = (proc.stderr + proc.stdout).lower()
            if "agent_not_found" in text or "agent not found" in text or "not found" in text or "no agent" in text:
                raise LookupError(agent_id)
            raise OSError(f"owner host {server_id} inspect failed (rc {proc.returncode})")
        try:
            data = json.loads(proc.stdout)
        except ValueError as exc:
            raise OSError(f"owner host {server_id} inspect returned invalid JSON: {exc}") from None
        if not isinstance(data, dict):
            raise OSError(f"owner host {server_id} inspect did not return an object")
        return data

    return inspect_on_host


def _coord_owner_entry(coord: Any, key: str) -> tuple[str | None, dict[str, Any] | None, str | None]:
    """Return `(owner_agent_id, owner_addr_dict_or_None, role_id_or_None)` from `coord` for `key`."""
    addr_fn = getattr(coord, "message_owner_address", None)
    role_fn = getattr(coord, "role_for", None)
    role_id: str | None = None
    if callable(role_fn):
        try:
            r = role_fn(key)
            if isinstance(r, str) and r:
                role_id = r
        except Exception:  # noqa: BLE001
            pass
    if callable(addr_fn):
        addr = addr_fn(key)
        if addr is None:
            return None, None, role_id
        if isinstance(addr, Mapping) and isinstance(addr.get("agent"), str) and addr["agent"]:
            return addr["agent"], dict(addr), role_id or (key if key.startswith("lead_") else None)
    owner = coord.message_owner(key)
    if owner is None:
        return None, None, role_id
    return owner, None, role_id or (key if key.startswith("lead_") else None)


def enrolled_hold(
    lead_id: str | None,
    state: str,
    repo: str | None = None,
    inspect: Callable[[str], dict[str, Any]] | None = None,
    extra_ids: tuple[str, ...] | list[str] = (),
    *,
    owner_inspect: Callable[[str, str | None], dict[str, Any]] | None = None,
    local_server_id: str | None = None,
    stale_out: list[dict[str, Any]] | None = None,
) -> str | None:
    """Why a dead-looking `lead_id` (or, when none is recorded, the repo itself) must NOT get a fresh lead from `ensure`, or None
    when nothing holds it back.

    When `coord.message_owner_address` provides the enrolled owner's host/server, `owner_inspect` checks the owner live on its
    own host: if the owner is `archived` or `gone` on its own host, the enrollment is stale (recorded in `stale_out` when
    provided so `ensure` can take it over through `ade-coord`), never blocking a new lead. Fail closed (raise) whenever the
    coordination authority or the owner's host cannot be read. An unarchived `closed`/`error` owner still holds because the
    send guard resumes it. Legacy fakes that only implement `message_owner` (no host/server) keep the previous local-only check.
    """
    coord = _coord()
    owners: dict[str, tuple[str, dict[str, Any] | None, str | None]] = {}
    id_keys = tuple(dict.fromkeys(k for k in (lead_id, *(extra_ids or ())) if k))
    keys = list(dict.fromkeys((*id_keys, *([f"lead_{repo}"] if repo else []))))
    for key in keys:
        owner, addr, role_id = _coord_owner_entry(coord, key)
        if owner is not None:
            owners.setdefault(owner, (key, addr, role_id))
    for owner, (key, addr, role_id) in owners.items():
        owner_server = addr.get("server") if isinstance(addr, Mapping) and isinstance(addr.get("server"), str) else None
        owner_host = addr.get("host") if isinstance(addr, Mapping) and isinstance(addr.get("host"), str) else None
        is_local_owner = owner_server is not None and local_server_id is not None and owner_server == local_server_id

        if owner == lead_id and (owner_server is None or is_local_owner):
            if state == "archived":
                if stale_out is not None and role_id:
                    stale_out.append({"role_id": role_id, "owner": addr or {"agent": owner}, "owner_state": "archived"})
                continue
            if state == "gone":
                if is_local_owner:
                    if stale_out is not None and role_id:
                        stale_out.append({"role_id": role_id, "owner": addr or {"agent": owner}, "owner_state": "gone"})
                    continue
                return f"it is the enrolled role owner and is not on this Paseo (another host: {lead_id[:7]} ({lead_id}))"
            return (f"it is the enrolled role owner and reads {state} here, not archived: the send guard still reaches and resumes "
                    f"it, so a second lead would sit beside it ({lead_id[:7]} ({lead_id}))")

        # Known owner server -> inspect live on the owner's own host.
        if owner_server is not None and owner_inspect is not None:
            try:
                info = owner_inspect(owner, owner_server)
            except LookupError:
                if stale_out is not None and role_id:
                    stale_out.append({"role_id": role_id, "owner": addr, "owner_state": "gone"})
                continue
            ost = lead_state(info)
            if ost == "archived":
                if stale_out is not None and role_id:
                    stale_out.append({"role_id": role_id, "owner": addr, "owner_state": "archived"})
                continue
            if ost == "unknown":
                raise OSError(f"owner host {owner_host or owner_server} returned unusable state for {owner}")
            where_note = f" on {owner_host or owner_server}"
            what = "the enrolled role it belongs to" if key in id_keys else f"the enrolled role {key}"
            return f"{what} is owned by {owner[:7]} ({owner}){where_note} ({ost}, not archived)"

        if inspect is not None and _archived_here(inspect, owner):
            if stale_out is not None and role_id:
                stale_out.append({"role_id": role_id, "owner": addr or {"agent": owner}, "owner_state": "archived"})
            continue
        what = "the enrolled role it belongs to" if key in id_keys else f"the enrolled role {key}"
        return f"{what} is owned by {owner[:7]} ({owner})"
    return None


def takeover_stale_enrollments(
    stale_entries: list[dict[str, Any]],
    *,
    new_agent_id: str,
    new_host: str,
    new_server_id: str,
) -> list[dict[str, Any]]:
    """Take over stale coordination role enrollments whose owners were proven archived/gone on their own hosts.

    Uses the `ade-coord` `role transition (draining)` + `role recover-transfer` broker contract (the same CAS path
    `ade_coord_handoff` uses) to transfer ownership to the newly opened lead and bind its alias.
    """
    if not stale_entries:
        return []
    coord = _coord()
    cfg_fn = getattr(coord, "config", None)
    call_fn = getattr(coord, "call", None)
    if not callable(cfg_fn) or not callable(call_fn):
        return []
    cfg = cfg_fn()
    if not isinstance(cfg, dict):
        return []
    next_owner = {"host": new_host, "server": new_server_id, "agent": new_agent_id}
    results: list[dict[str, Any]] = []
    seen_roles: set[str] = set()
    for entry in stale_entries:
        role_id = entry.get("role_id")
        if not isinstance(role_id, str) or not role_id or role_id in seen_roles:
            continue
        seen_roles.add(role_id)
        if role_id not in (cfg.get("roles") or {}):
            continue
        owner_state = str(entry.get("owner_state") or "archived")
        try:
            current = coord.call("role get", {"role_id": role_id}, cfg=cfg)
            if not isinstance(current, dict) or not isinstance(current.get("record"), dict):
                results.append({"role_id": role_id, "status": "skipped", "reason": "role_not_found"})
                continue
            prior = current["record"]
            if prior.get("state") == "retired":
                results.append({"role_id": role_id, "status": "already_retired"})
                continue
            if prior.get("owner", {}).get("agent") == new_agent_id:
                results.append({"role_id": role_id, "status": "already_owned"})
                continue
            if prior.get("state") == "active":
                current = coord.call("role transition", {"snapshot": current, "state": "draining"}, cfg=cfg)
                prior = current["record"]
            if prior.get("state") != "draining":
                results.append({"role_id": role_id, "status": "skipped", "reason": f"unexpected_state:{prior.get('state')}"})
                continue
            epoch = prior["ownership_epoch"]
            evidence = {
                "prior_revision": current["revision"],
                "prior_epoch": epoch,
                "prior_owner": prior["owner"],
                "owner_archived": True,
                "owner_status": owner_state,
                "processes_stopped": True,
                "jobs_stopped": True,
                "operations_reconciled": True,
                "attempt_id": f"ensure-takeover-{role_id}-e{epoch}",
                "source": "ade-lead-of-ensure",
            }
            transferred = coord.call(
                "role recover-transfer",
                {
                    "snapshot": current,
                    "priorOwner": prior["owner"],
                    "priorEpoch": epoch,
                    "nextOwner": next_owner,
                    "recovery_evidence": evidence,
                    "bind_alias": True,
                },
                cfg=cfg,
                _retirement_proof=True,
            )
            results.append({
                "role_id": role_id,
                "status": "transferred",
                "prior_owner": prior["owner"],
                "next_owner": next_owner,
                "ownership_epoch": (transferred.get("record") or {}).get("ownership_epoch") if isinstance(transferred, dict) else epoch + 1,
            })
        except Exception as exc:  # noqa: BLE001 - never orphan a newly launched lead on a broker error
            results.append({
                "role_id": role_id,
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
            })
    return results


def _hold_for_hint(
    lead_id: str | None,
    state: str,
    repo: str | None = None,
    inspect: Callable[[str], dict[str, Any]] | None = None,
    extra_ids: tuple[str, ...] | list[str] = (),
    *,
    owner_inspect: Callable[[str, str | None], dict[str, Any]] | None = None,
    local_server_id: str | None = None,
) -> str | None:
    """`enrolled_hold` for a printed hint: an unreadable authority also holds the hint back (never advertise `ensure` on a guess)."""
    if not lead_id and not repo and not extra_ids:
        return None
    try:
        return enrolled_hold(
            lead_id,
            state,
            repo,
            inspect,
            extra_ids=extra_ids,
            owner_inspect=owner_inspect,
            local_server_id=local_server_id,
        )
    except Exception:  # noqa: BLE001
        return "the coordination authority cannot be read here"


def ensure_command(repo: str, cwd: str | None = None) -> str:
    """The exact command that opens and records a fresh lead of `repo` (printed by every refusal about a missing/dead lead)."""
    cmd = f"{ENSURE_BIN} ensure {validate_repo(repo)}"
    if isinstance(cwd, str) and cwd.strip():
        cmd += f" --cwd {shlex.quote(cwd.strip())}"
    return cmd


def dead_lead_text(
    repo: str,
    lead_id: str | None,
    state: str,
    inspect: Callable[[str], dict[str, Any]] | None = None,
    *,
    cwd: str | None = None,
    owner_inspect: Callable[[str, str | None], dict[str, Any]] | None = None,
    local_server_id: str | None = None,
) -> str:
    """One sentence naming the dead/missing repo lead's state and the exact command that opens a fresh one; when the coordination
    authority holds a live/unarchived owner, no `ensure` is advertised."""
    who = f"{lead_id[:7]} ({lead_id})" if lead_id else "none recorded"
    what = {"gone": "gone (unknown to Paseo)", "archived": "archived", "closed": "closed", "error": "in error"}.get(state, state)
    hold = _hold_for_hint(lead_id, state, repo, inspect, owner_inspect=owner_inspect, local_server_id=local_server_id)
    if hold:
        return (f"The {repo} lead ({who}) reads {what} on this Paseo, but {hold}: `ensure` does not apply (it would open a second "
                f"lead beside the owner). Message or resume the owner on its host.")
    return (f"The {repo} lead ({who}) is {what}. A fresh {repo} lead opens by default (operator rulings 2026-12-05 / 2026-12-21): run "
            f"`{ensure_command(repo, cwd=cwd)}`; it re-checks the lead live, refuses when one is live, opens one (Hermes on bigmac, "
            f"`[lead_launch.fallback]` on other hosts) and records it, and never un-archives or messages the dead one.")


def repo_for_lead_id(lead_id: str, *, repo_leads_dir: Path | None = None, state_dir: Path | None = None,
                     home: Path | None = None, env: Mapping[str, str] | None = None) -> str | None:
    """The repo whose recorded lead is `lead_id` (a full id or an id prefix of at least 7 hex digits), else None."""
    if not isinstance(lead_id, str) or not re.fullmatch(r"[0-9a-f][0-9a-f-]{6,35}", lead_id):
        return None
    for rec in list_repo_leads(repo_leads_dir=repo_leads_dir, state_dir=state_dir, home=home, env=env):
        if isinstance(rec.get("lead"), str) and rec["lead"].startswith(lead_id):
            return rec["repo"]
    return None


def format_designation(
    agent_id: str,
    *,
    workspace_id: str | None = None,
    window: str | None = None,
    tab: str | None = None,
) -> str:
    """Format an agent reference per 2026-11-25/26 operator rulings: `<7-char> (<full-UUID>)` + workspace/window/tab."""
    base = f"{agent_id[:7]} ({agent_id})"
    parts: list[str] = []
    if workspace_id:
        parts.append(f"workspace {window or '?'!r} ({workspace_id})")
    elif window:
        parts.append(f"window {window!r}")
    if tab:
        parts.append(f"tab {tab!r}")
    return f"{base} [{', '.join(parts)}]" if parts else base


def _workspaces_by_id(
    list_workspaces: Callable[[], list[dict[str, Any]]] | None,
) -> dict[tuple[str | None, str], dict[str, Any]]:
    """Index live CLI and daemon workspace rows by `(serverId, workspace ID)`: IDs are only unique per host.

    A row with no `serverId` (a single-daemon CLI listing) is keyed `(None, id)`."""
    if list_workspaces is None:
        return {}
    try:
        rows = list_workspaces()
    except Exception:  # noqa: BLE001 - placement is optional to resolving the lead
        return {}
    if not isinstance(rows, list):
        return {}
    result = {}
    for row in rows:
        if isinstance(row, dict):
            workspace_id = row.get("workspaceId") or row.get("id")
            if isinstance(workspace_id, str) and workspace_id:
                result[row.get("serverId"), workspace_id] = row
    return result


def _parse_transferred_from(value: Any) -> tuple[str, str] | None:
    """Parse an `ade.transferred_from` label (`<server_id>:<agent_uuid>`), else None."""
    if not isinstance(value, str) or ":" not in value:
        return None
    server_id, _, agent_id = value.rpartition(":")
    if not server_id or not SERVER_ID_RE.fullmatch(server_id):
        return None
    if not UUID_RE.fullmatch(agent_id):
        return None
    return server_id, agent_id


def _load_fleet_config_for_env(env: Mapping[str, str]) -> Any | None:
    """Load fleet config respecting `env` (avoiding leaking host overlay when `env` omits HOME and ADE_FLEET_OVERLAY)."""
    try:
        fcfg = _load_sibling("ade_fleet_config")
        raw_home = env.get("HOME")
        eff_home = Path(raw_home).expanduser() if isinstance(raw_home, str) and raw_home.strip() else None
        include_overlay = bool(eff_home is not None or env.get("ADE_FLEET_OVERLAY"))
        return fcfg.load_fleet_config(home=eff_home, environ=dict(env), include_overlay=include_overlay)
    except Exception:  # noqa: BLE001
        return None


def _resolve_local_server_id(
    env: Mapping[str, str],
    home: Path,
    *,
    fleet_cfg: Any | None = None,
) -> str | None:
    """Best-effort local Paseo serverId without fabricating the placeholder `'local'`."""
    explicit = (env.get("ADE_LOCAL_SERVER_ID") or "").strip()
    if explicit and SERVER_ID_RE.fullmatch(explicit):
        return explicit
    try:
        sid = (Path(home) / "server-id").read_text(encoding="utf-8").strip()
        if sid and SERVER_ID_RE.fullmatch(sid):
            return sid
    except OSError:
        pass
    cfg = fleet_cfg if fleet_cfg is not None else _load_fleet_config_for_env(env)
    if cfg is not None:
        try:
            detected = cfg.detect_local_host(environ=dict(env))
            hcfg = cfg.host_by_name(detected) if detected else None
            if hcfg and hcfg.server_id and SERVER_ID_RE.fullmatch(hcfg.server_id):
                return hcfg.server_id
        except Exception:  # noqa: BLE001
            pass
    return None


def _valid_host_label(value: Any) -> str | None:
    """Return a validated short lowercase host name (rejecting control chars, whitespace, and unresolved placeholders)."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in cleaned):
        return None
    return normalize_host(cleaned)


def _resolve_host_and_server_id(
    *,
    server_id: str | None = None,
    explicit_host: str | None = None,
    is_local: bool = False,
    fleet: Any | None = None,
    env: Mapping[str, str],
    home: Path,
    fleet_cfg: Any | None = None,
) -> tuple[str | None, str | None]:
    """Resolve `(host, server_id)` for a verified or candidate lead without guessing remote hostnames."""
    cfg = fleet_cfg if fleet_cfg is not None else _load_fleet_config_for_env(env)
    sid = server_id.strip() if isinstance(server_id, str) and server_id.strip() else None
    if sid is not None and not SERVER_ID_RE.fullmatch(sid):
        sid = None
    if sid is None and is_local:
        fleet_local = getattr(fleet, "local_server", None) if fleet is not None else None
        if isinstance(fleet_local, str) and SERVER_ID_RE.fullmatch(fleet_local):
            sid = fleet_local
        else:
            sid = _resolve_local_server_id(env, home, fleet_cfg=cfg)

    host: str | None = None
    if sid is not None and cfg is not None:
        try:
            hcfg = cfg.host_by_server_id(sid)
            if hcfg and isinstance(hcfg.name, str):
                host = _valid_host_label(hcfg.name)
        except Exception:  # noqa: BLE001
            pass
    if host is None and sid is not None and fleet is not None:
        host_name_fn = getattr(fleet, "host_name", None)
        if callable(host_name_fn):
            try:
                host = _valid_host_label(host_name_fn(sid))
            except Exception:  # noqa: BLE001
                pass
    if host is None and isinstance(explicit_host, str):
        host = _valid_host_label(explicit_host)
    local_match = is_local or (
        fleet is not None and sid is not None and getattr(fleet, "local_server", None) == sid
    )
    if host is None and local_match:
        for key in ("ADE_LOCAL_HOST", "ADE_FLEET_LOCAL_HOST"):
            cand = _valid_host_label(env.get(key))
            if cand:
                host = cand
                break
        if host is None and cfg is not None:
            try:
                detected = _valid_host_label(cfg.detect_local_host(environ=dict(env)))
                if detected:
                    host = detected
            except Exception:  # noqa: BLE001
                pass
        if host is None:
            host = local_host_name()
    return host, sid


def discover_live_candidates(
    repo: str,
    *,
    list_agents: Callable[[], list[dict[str, Any]]],
    list_workspaces: Callable[[], list[dict[str, Any]]] | None = None,
    ws_state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    exclude: set[str] | tuple[str, ...] = (),
    local_server: str | None = None,
    transferred_from_ids: set[str] | tuple[str, ...] = (),
    transferred_from_server: str | None = None,
    fleet: Any | None = None,
    home: Path | None = None,
    fleet_cfg: Any | None = None,
) -> list[dict[str, Any]]:
    """Find live (`Archived: false`, non-worker) candidate leads for `repo`. Every result is a heuristic (`verified: false`)."""
    clean = validate_repo(repo)
    e = _env(env)
    phome = home if home is not None else succ.default_home(e)
    cfg = fleet_cfg if fleet_cfg is not None else _load_fleet_config_for_env(e)
    excluded = set(exclude)
    transferred_ids = {aid for aid in transferred_from_ids if isinstance(aid, str) and UUID_RE.fullmatch(aid)}
    expected_from_server = (
        transferred_from_server
        if isinstance(transferred_from_server, str) and SERVER_ID_RE.fullmatch(transferred_from_server)
        else None
    )
    try:
        rows = list_agents()
    except Exception:  # noqa: BLE001
        return []
    if not isinstance(rows, list):
        return []

    ws_by_id = _workspaces_by_id(list_workspaces)

    eff_ws_state_dir = ws_state_dir
    if eff_ws_state_dir is None:
        raw_ws_dir = e.get("ADE_WORKER_RUN_STATE")
        if isinstance(raw_ws_dir, str) and raw_ws_dir.strip():
            eff_ws_state_dir = Path(raw_ws_dir)

    reg: dict[str, dict[str, Any]] = {}
    registered_lead_ws: set[str] = set()
    try:
        loaded = ws_names.all_registered_windows(eff_ws_state_dir)
        if isinstance(loaded, dict):
            reg = loaded
            for wks_id, entry in reg.items():
                if isinstance(entry, dict) and entry.get("box") == "LEAD" and entry.get("repo") == clean:
                    registered_lead_ws.add(wks_id)
    except Exception:  # noqa: BLE001
        pass

    scored: list[tuple[int, str, dict[str, Any]]] = []
    seen_ids: set[tuple[str | None, str]] = set()
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        aid = row.get("id") or row.get("Id")
        row_server = row.get("serverId") if isinstance(row.get("serverId"), str) and row.get("serverId") else None
        address = (row_server, aid)
        if not isinstance(aid, str) or not UUID_RE.fullmatch(aid) or aid in excluded or address in seen_ids:
            continue
        raw_ws_id = row.get("workspaceId") if isinstance(row.get("workspaceId"), str) else row.get("WorkspaceId")
        ws_id = raw_ws_id if isinstance(raw_ws_id, str) else None
        local = local_server is None or row_server == local_server
        is_reg_lead = bool(local and ws_id and ws_id in registered_lead_ws)
        if _is_archived_row(row) or _is_worker_row(row) or lead_state(row) in ("closed", "error"):
            continue
        labels = row.get("labels") if isinstance(row.get("labels"), Mapping) else row.get("Labels")
        labels = labels if isinstance(labels, Mapping) else {}
        ws_row = ws_by_id.get((row_server, ws_id or ""), {})
        raw_ws_name = ws_row.get("name") if isinstance(ws_row.get("name"), str) else ws_row.get("title")
        ws_name = raw_ws_name if isinstance(raw_ws_name, str) and raw_ws_name.strip() else None
        tab = str(row.get("title") or row.get("name") or row.get("Name") or "").strip() or None
        cwd = row.get("cwd") if isinstance(row.get("cwd"), str) else row.get("Cwd")
        cwd_repo = _clean_cwd_repo(cwd)

        reg_entry = reg.get(ws_id) if local and ws_id else None
        reg_non_lead = bool(
            isinstance(reg_entry, dict)
            and (
                reg_entry.get("box") in ("WORKER", "OTHER")
                or (isinstance(reg_entry.get("repo"), str) and reg_entry["repo"] and reg_entry["repo"] != clean)
            )
        )

        if reg_non_lead:
            continue

        transferred = _parse_transferred_from(labels.get("ade.transferred_from"))
        label_repo = labels.get("ade.repo")
        repo_corroborated = (label_repo == clean) or (not label_repo and cwd_repo == clean)
        different_host_transfer = bool(transferred is not None and (row_server is None or row_server != transferred[0]))
        matches_stale_transfer = bool(
            different_host_transfer
            and repo_corroborated
            and transferred[1] in transferred_ids
            and (expected_from_server is None or transferred[0] == expected_from_server)
        )
        has_lead_label = labels.get("ade.box") == "LEAD" or labels.get("ade.role") or labels.get("ade.chain")
        if label_repo == clean and has_lead_label:
            tier, reason = 1, "label:ade.repo"
        elif matches_stale_transfer:
            tier, reason = 2, "label:ade.transferred_from"
        elif is_reg_lead:
            tier, reason = 3, "registry:lead-window"
        elif cwd_repo == clean and has_lead_label and not label_repo:
            tier, reason = 4, "chain+cwd"
        elif repo_corroborated and different_host_transfer:
            tier, reason = 5, "transferred+cwd"
        else:
            continue
        seen_ids.add(address)
        cand_host, cand_sid = _resolve_host_and_server_id(
            server_id=row_server,
            explicit_host=row.get("host") if isinstance(row.get("host"), str) else row.get("Host"),
            is_local=(local and row_server is None),
            fleet=fleet,
            env=e,
            home=phome,
            fleet_cfg=cfg,
        )
        scored.append((
            tier,
            aid,
            {
                "id": aid,
                "short_id": aid[:7],
                "reason": reason,
                "workspace_id": ws_id,
                "window": ws_name,
                "tab": tab,
                "cwd": cwd if isinstance(cwd, str) else None,
                "status": str(row.get("status") or row.get("Status") or ""),
                **({"host": cand_host} if cand_host else {}),
                **({"server_id": cand_sid} if cand_sid else {}),
            },
        ))
    scored.sort(key=lambda item: (item[0], item[1]))
    if not scored:
        return []
    # Return all candidates in the highest-confidence tier.
    best_tier = scored[0][0]
    return [item[2] for item in scored if item[0] == best_tier]


def live_rivals_in_repo(
    repo: str,
    rows: Any,
    *,
    exclude: set[str] | tuple[str, ...] = (),
) -> list[str]:
    """Ids of every live, non-worker, top-level agent in `rows` whose `ade.repo` label or cwd names `repo`.

    Unlike `discover_live_candidates`, no lead label, registered window or `ade.chain` is needed: a fresh lead that has
    never handed off carries none of them, yet it is exactly the live lead a takeover must not displace (adversary M1,
    2026-12-05). A `background` row still counts (this guard fails closed; `_is_worker_row` would drop it). Not a
    candidate finder: nothing here proposes a successor, it only says "someone else lives here"."""
    clean = validate_repo(repo)
    excluded = set(exclude)
    if not isinstance(rows, list):
        return []
    out: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        aid = row.get("id") or row.get("Id")
        if not isinstance(aid, str) or not UUID_RE.fullmatch(aid) or aid in excluded or aid in out:
            continue
        if _is_archived_row(row):
            continue
        if _is_worker_row({k: v for k, v in row.items() if k != "background"}):
            continue
        if infer_repo_from_agent(row) == clean:
            out.append(aid)
    return out


def _follow_live_acknowledged(
    current: str,
    inspect: Callable[[str], dict[str, Any]],
    state_dir: Path | None,
    home: Path | None,
) -> str:
    seen = {current}
    while True:
        nxt = succ.successor_of(current, state_dir, home, statuses=succ.ACKNOWLEDGED)
        if nxt is None:
            return current
        try:
            rec = inspect(nxt)
        except Exception:  # noqa: BLE001
            return current
        if not isinstance(rec, dict) or rec.get("Archived") is not False:
            return current
        end = succ.effective_lead(nxt, state_dir, home)
        if end != nxt:
            try:
                end_rec = inspect(end)
            except Exception:  # noqa: BLE001
                return current
            if not isinstance(end_rec, dict) or end_rec.get("Archived") is not False:
                return current
        if end in seen:
            raise succ.SuccessionError(f"lead succession from {current} is cyclic")
        seen.update((nxt, end))
        current = end


def _inspect_lead_on_server(
    agent_id: str,
    server_id: str | None,
    *,
    fleet: Any | None,
    local_server_id: str | None,
    inspect: Callable[[str], dict[str, Any]],
) -> dict[str, Any] | None:
    """Verify `agent_id` on `server_id` (using `fleet` for remote hosts; never probing remote IDs against local-only `inspect`)."""
    if not isinstance(agent_id, str) or not UUID_RE.fullmatch(agent_id):
        return None
    if fleet is not None:
        try:
            info = fleet.inspect(agent_id, server_id)
        except (LookupError, paseo_client.DaemonError, OSError):
            return None
        return info if isinstance(info, dict) else None
    if server_id is None or (local_server_id is not None and server_id == local_server_id):
        try:
            info = inspect(agent_id)
        except (LookupError, OSError, ValueError):
            return None
        return info if isinstance(info, dict) else None
    return None


def _resolve_role_record_lead(
    clean: str,
    *,
    fleet: Any | None,
    fleet_lead_client: Any | None,
    local_server_id: str | None,
    inspect: Callable[[str], dict[str, Any]],
    env: Mapping[str, str],
    home: Path,
    excluded: set[str],
) -> tuple[str, dict[str, Any], str, str | None] | None:
    """Check enrolled coordination role `lead_<repo>` and `ADE_FLEET_LEADS_V1` for a live verified lead.

    Returns `(agent_id, inspect_info, source, explicit_host)` when verified live, None when no active role/fleet
    record exists or the owner host is unreachable, and raises `CoordinationError` on coordination/authority errors
    or non-active role/transfer states so callers fail closed instead of falling back to heuristics.
    """
    coord = _coord()
    owner_addr_fn = getattr(coord, "message_owner_address", None)
    if callable(owner_addr_fn):
        owner = owner_addr_fn(f"lead_{clean}", allow_draining=False)
        if isinstance(owner, Mapping):
            aid = owner.get("agent")
            srv = owner.get("server")
            host = owner.get("host") if isinstance(owner.get("host"), str) else None
            if (
                isinstance(aid, str)
                and UUID_RE.fullmatch(aid)
                and aid not in excluded
                and isinstance(srv, str)
                and SERVER_ID_RE.fullmatch(srv)
            ):
                info = _inspect_lead_on_server(
                    aid, srv, fleet=fleet, local_server_id=local_server_id, inspect=inspect,
                )
                if isinstance(info, dict) and info.get("Archived") is False:
                    if not info.get("ServerId"):
                        info = {**info, "ServerId": srv}
                    return aid, info, "role-record", host

    try:
        fclient, fprobe = _probe_fleet_lead_client(clean, explicit_client=fleet_lead_client, env=env, home=home)
    except Exception as exc:  # noqa: BLE001
        raise coord.CoordinationError(f"fleet lead authority error: {type(exc).__name__}") from None
    if fclient is not None:
        try:
            _seq, f_rec, f_err = fprobe if fprobe is not None else fclient.get_lead(clean)
        except Exception as exc:  # noqa: BLE001
            raise coord.CoordinationError(f"fleet lead authority error: {type(exc).__name__}") from None
        if f_err is not None:
            raise coord.CoordinationError(f"fleet lead authority error: {f_err}")
        if isinstance(f_rec, Mapping):
            f_state = f_rec.get("state")
            if f_state in ("transferring", "creating"):
                raise coord.CoordinationError(f"fleet lead for {clean} is {f_state}")
            if f_state == "active":
                owner = f_rec.get("owner")
                if isinstance(owner, Mapping):
                    aid = owner.get("agent_id")
                    srv = owner.get("server_id")
                    host = owner.get("host") if isinstance(owner.get("host"), str) else None
                    if (
                        isinstance(aid, str)
                        and UUID_RE.fullmatch(aid)
                        and aid not in excluded
                        and isinstance(srv, str)
                        and SERVER_ID_RE.fullmatch(srv)
                    ):
                        info = _inspect_lead_on_server(
                            aid, srv, fleet=fleet, local_server_id=local_server_id, inspect=inspect,
                        )
                        if isinstance(info, dict) and info.get("Archived") is False:
                            if not info.get("ServerId"):
                                info = {**info, "ServerId": srv}
                            return aid, info, "fleet-lead-record", host
    return None


def resolve_repo_lead(
    repo: str,
    *,
    inspect: Callable[[str], dict[str, Any]],
    list_agents: Callable[[], list[dict[str, Any]]],
    list_workspaces: Callable[[], list[dict[str, Any]]] | None = None,
    state_dir: Path | None = None,
    repo_leads_dir: Path | None = None,
    home: Path | None = None,
    ws_state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    exclude: set[str] | tuple[str, ...] = (),
    fleet: Any | None = None,
    fleet_lead_client: Any | None = None,
    include_role_records: bool = True,
) -> dict[str, Any]:
    """Resolve the current lead of `repo`: authoritative repo-keyed record first (`verified: true`),
    then enrolled/fleet lead role records (`verified: true`), else live fallback (`verified: false`)."""
    clean = validate_repo(repo)
    e = _env(env)
    sdir = state_dir if state_dir is not None else succ.default_state_dir(e)
    phome = home if home is not None else succ.default_home(e)
    rdir = repo_leads_dir if repo_leads_dir is not None else default_repo_leads_dir(sdir, e)
    excluded = set(exclude)
    fleet_cfg = _load_fleet_config_for_env(e)
    fleet_local = getattr(fleet, "local_server", None) if fleet is not None else None
    local_server_id = (
        fleet_local
        if isinstance(fleet_local, str) and SERVER_ID_RE.fullmatch(fleet_local)
        else _resolve_local_server_id(e, phome, fleet_cfg=fleet_cfg)
    )

    def _finalize(result: dict[str, Any]) -> dict[str, Any]:
        unavail = getattr(fleet, "unavailable", None) if fleet is not None else None
        if unavail and "unavailable_servers" not in result:
            result["unavailable_servers"] = sorted(unavail)
        return result

    def _verified_result(
        resolved_id: str,
        info: dict[str, Any],
        *,
        source: str,
        rec_obj: dict[str, Any] | None,
        explicit_host: str | None = None,
    ) -> dict[str, Any]:
        raw_sid = info.get("ServerId") or info.get("serverId") or info.get("server_id")
        is_local = (
            raw_sid is None
            or (fleet_local is not None and raw_sid == fleet_local)
            or (fleet is None and local_server_id is not None and raw_sid == local_server_id)
        )
        host, server_id = _resolve_host_and_server_id(
            server_id=raw_sid if isinstance(raw_sid, str) else None,
            explicit_host=explicit_host or (info.get("Host") if isinstance(info.get("Host"), str) else info.get("host")),
            is_local=is_local,
            fleet=fleet,
            env=e,
            home=phome,
            fleet_cfg=fleet_cfg,
        )
        ws_id = info.get("WorkspaceId") or info.get("workspaceId")
        if not isinstance(ws_id, str) or not ws_id:
            ws_id = _resolve_agent_workspace_id(resolved_id, list_agents=list_agents, home=phome if is_local else None)
        ws_map = _workspaces_by_id(list_workspaces) if isinstance(ws_id, str) else {}
        ws_row = ws_map.get((info.get("ServerId"), ws_id), {})
        if not ws_row and server_id and info.get("ServerId") != server_id:
            ws_row = ws_map.get((server_id, ws_id), {})
        if not ws_row and is_local:
            ws_row = ws_map.get((None, ws_id), {})
        raw_wn = ws_row.get("name") or ws_row.get("title")
        ws_name = raw_wn if isinstance(raw_wn, str) and raw_wn.strip() else None
        return _finalize({
            "repo": clean,
            "lead": resolved_id,
            "short_id": resolved_id[:7],
            "verified": True,
            "state": lead_state(info),
            "source": source,
            "record": rec_obj,
            "workspace_id": ws_id,
            "window": ws_name,
            "tab": info.get("Name") or info.get("title"),
            **({"host": host} if host else {}),
            **({"server_id": server_id} if server_id else {}),
            "stale_record": None,
            "candidates": [],
        })

    rec = read_repo_lead(clean, repo_leads_dir=rdir, state_dir=sdir, home=phome, env=e)
    stale_record: str | None = None
    recorded_lineage: set[str] = set()
    recorded_server_id: str | None = local_server_id if rec is not None else None
    if rec is not None:
        recorded_id = rec["lead"]
        recorded_lineage.add(recorded_id)
        try:
            resolved = recorded_id
            if fleet is None:
                resolved = succ.effective_lead(recorded_id, sdir, phome)
                resolved = _follow_live_acknowledged(resolved, inspect, sdir, phome)
            else:
                try:
                    recorded_lineage.update(succ.chain(recorded_id, sdir, phome))
                except succ.SuccessionError:
                    pass
        except succ.SuccessionError as exc:
            return _finalize({
                "repo": clean,
                "lead": None,
                "short_id": None,
                "verified": False,
                "source": "error",
                "reason": str(exc),
                "stale_record": recorded_id,
                "candidates": [],
            })
        recorded_lineage.add(resolved)
        try:
            info = succ.registered_lead(resolved, fleet, sdir, phome) if fleet else inspect(resolved)
            if fleet:
                resolved = info["Id"]
                recorded_lineage.add(resolved)
                if isinstance(info.get("ServerId"), str) and SERVER_ID_RE.fullmatch(info["ServerId"]):
                    recorded_server_id = info["ServerId"]
        except LookupError:
            stale_record = resolved
            info = None
        except (succ.SuccessionError, _coord().CoordinationError) as exc:
            return _finalize({
                "repo": clean,
                "lead": None,
                "short_id": None,
                "verified": False,
                "source": "error",
                "reason": str(exc),
                "stale_record": recorded_id,
                "candidates": [],
            })
        except Exception as exc:  # noqa: BLE001 - Paseo/remote unavailable or ambiguous: cannot confirm recorded lead
            unavail = getattr(fleet, "unavailable", None) if fleet is not None else None
            if isinstance(exc, paseo_client.DaemonError) and type(exc).__name__ == "AmbiguousAgentError":
                reason = str(exc)
            elif unavail:
                reason = "registered host unreachable to confirm recorded lead is live"
            else:
                reason = "paseo unavailable to confirm recorded lead is live"
            return _finalize({
                "repo": clean,
                "lead": resolved,
                "short_id": resolved[:7],
                "verified": False,
                "source": "record-unconfirmed",
                "reason": reason,
                "record": rec,
                "stale_record": None,
                "candidates": [],
            })
        if isinstance(info, dict) and info.get("Archived") is False and resolved not in excluded:
            return _verified_result(
                resolved,
                info,
                source="record+succession" if resolved != recorded_id else "record",
                rec_obj=rec,
            )
        stale_record = resolved

    if include_role_records:
        try:
            role_hit = _resolve_role_record_lead(
                clean,
                fleet=fleet,
                fleet_lead_client=fleet_lead_client,
                local_server_id=local_server_id,
                inspect=inspect,
                env=e,
                home=phome,
                excluded=excluded,
            )
        except _coord().CoordinationError as exc:
            return _finalize({
                "repo": clean,
                "lead": None,
                "short_id": None,
                "verified": False,
                "source": "error",
                "reason": str(exc),
                "stale_record": stale_record,
                "candidates": [],
            })
        if role_hit is not None:
            role_id, role_info, role_source, role_host = role_hit
            return _verified_result(
                role_id,
                role_info,
                source=role_source,
                rec_obj=rec,
                explicit_host=role_host,
            )

    candidates = discover_live_candidates(
        clean,
        list_agents=list_agents,
        list_workspaces=list_workspaces,
        ws_state_dir=ws_state_dir,
        env=e,
        exclude=excluded,
        local_server=fleet.local_server if fleet else None,
        transferred_from_ids=recorded_lineage,
        transferred_from_server=recorded_server_id,
        fleet=fleet,
        home=phome,
        fleet_cfg=fleet_cfg,
    )
    if len(candidates) == 1:
        c = candidates[0]
        return _finalize({
            "repo": clean,
            "lead": c["id"],
            "short_id": c["short_id"],
            "verified": False,
            "source": f"fallback:{c['reason']}",
            "workspace_id": c["workspace_id"],
            "window": c["window"],
            "tab": c["tab"],
            **({"host": c["host"]} if c.get("host") else {}),
            **({"server_id": c["server_id"]} if c.get("server_id") else {}),
            "stale_record": stale_record,
            "candidates": candidates,
        })
    if len(candidates) > 1:
        return _finalize({
            "repo": clean,
            "lead": None,
            "short_id": None,
            "verified": False,
            "source": "ambiguous",
            "stale_record": stale_record,
            "candidates": candidates,
        })
    return _finalize({
        "repo": clean,
        "lead": None,
        "short_id": None,
        "verified": False,
        "source": "none",
        "stale_record": stale_record,
        "candidates": [],
    })


def walk_handoff_successors(
    recorded: str,
    resolved: str,
    *,
    inspect: Callable[[str], dict[str, Any]],
    state_dir: Path | None = None,
    home: Path | None = None,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Walk every handoff hop reachable from `recorded` and `resolved` (any status, any age) and confirm each is archived.

    Returns `(problem, tails)`. `problem` is None when every reachable agent is archived; else a partial assessment:
    `{"state": "live", "resolved": ID, "reason": ...}` for a live successor, or `{"reason": ...}` (no state: the caller keeps
    its own `unknown`) when a hop cannot be read or seen, so death is unproven. `tails` are the visited agents with no handoff
    record of their own. Shared by `assess_repo_lead` and `ensure` so the two never disagree about who is dead."""
    seen = {recorded, resolved}
    queue = [recorded, resolved]
    tails: list[str] = []  # visited agents with no handoff record of their own: the nodes `link --predecessor` can still name
    while queue:
        node = queue.pop()
        path = Path(state_dir if state_dir is not None else succ.default_state_dir()) / f"handoff-{node}.json"
        raw = succ._read_record(path)
        if raw is None:
            if os.path.lexists(path):
                return {"reason": f"handoff record of {node} exists but is unreadable"}, tails
            tails.append(node)
            continue
        nxt = raw.get("successor")
        if raw.get("kind") != "handoff" or raw.get("predecessor") != node or not isinstance(nxt, str) \
                or not UUID_RE.fullmatch(nxt) or nxt == node:
            continue
        if home is not None:
            try:
                if Path(str(raw.get("home"))).resolve() != Path(home).resolve():
                    continue
            except (OSError, RuntimeError, ValueError):  # which home the hop belongs to is unknown: cannot rule out a live successor
                return {"reason": f"handoff record of {node} has an unresolvable home"}, tails
        if nxt in seen:
            continue
        seen.add(nxt)
        if len(seen) > 64:
            return {"reason": "handoff chain too long to verify"}, tails
        try:
            nxt_info = inspect(nxt)
        except Exception as exc:  # noqa: BLE001 - LookupError included: a hop we cannot see is not proof
            return {"reason": f"successor {nxt} unverifiable ({type(exc).__name__})"}, tails
        flag = nxt_info.get("Archived") if isinstance(nxt_info, dict) else None
        if flag is False:
            return {"state": "live", "resolved": nxt, "reason": f"successor {nxt} is live (unfinished or stale handoff record)"}, tails
        if flag is not True:
            return {"reason": f"successor {nxt} not confirmed archived"}, tails
        queue.append(nxt)
    return None, tails


def assess_repo_lead(
    rec: Mapping[str, Any],
    *,
    inspect: Callable[[str], dict[str, Any]],
    state_dir: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Classify a recorded repo lead without writing anything.

    `state` is one of: `live` (the end of the recorded lead's succession is `Archived: false`);
    `stale` (that end is `Archived: true` and no acknowledged successor of it is live: the lead is dead);
    `missing` (Paseo does not know the agent: reported by `check`, never auto-replaced);
    `unknown` (Paseo unreadable or an unexpected answer: fail closed); `error` (cyclic succession).
    Only `stale` licenses a takeover."""
    recorded = rec["lead"]
    out: dict[str, Any] = {"recorded": recorded, "resolved": None, "state": "unknown", "reason": ""}
    try:
        resolved = succ.effective_lead(recorded, state_dir, home)
        resolved = _follow_live_acknowledged(resolved, inspect, state_dir, home)
    except succ.SuccessionError as exc:
        return {**out, "state": "error", "reason": str(exc)}
    except Exception as exc:  # noqa: BLE001 - unreadable succession state: cannot prove death
        return {**out, "reason": f"succession unreadable ({type(exc).__name__})"}
    out["resolved"] = resolved
    try:
        info = inspect(resolved)
    except LookupError:
        return {**out, "state": "missing", "reason": "agent not found (or ambiguous) in Paseo"}
    except Exception as exc:  # noqa: BLE001 - Paseo unavailable: fail closed
        return {**out, "reason": f"paseo unavailable ({type(exc).__name__})"}
    archived = info.get("Archived") if isinstance(info, dict) else None
    if archived is False:
        return {**out, "state": "live"}
    if archived is not True:
        return {**out, "reason": "paseo returned no Archived flag"}
    # The succession readers ignore a handoff record that is unfinished, stale (over an hour) or `archive-unknown`, so a
    # live agent can sit behind a hop they do not count. Death needs more than "the resolved end is archived": every
    # agent reachable through ANY readable handoff record of this home (any status, any age) must be confirmed archived.
    if recorded != resolved:  # the succession end is archived, but the recorded lead itself may have been unarchived since
        try:
            rec_info = inspect(recorded)
        except Exception as exc:  # noqa: BLE001 - LookupError included: a recorded lead we cannot see is not proof of death
            return {**out, "reason": f"recorded lead {recorded} unverifiable ({type(exc).__name__})"}
        rec_flag = rec_info.get("Archived") if isinstance(rec_info, dict) else None
        if rec_flag is False:
            return {**out, "state": "live", "reason": f"recorded lead {recorded} is live (unarchived) though its succession ends at {resolved}"}
        if rec_flag is not True:
            return {**out, "reason": f"recorded lead {recorded} not confirmed archived"}
    problem, tails = walk_handoff_successors(recorded, resolved, inspect=inspect, state_dir=state_dir, home=home)
    if problem is not None:
        return {**out, **problem}
    dead_end = resolved if resolved in tails else (tails[0] if tails else None)
    return {**out, "state": "stale", "dead_end": dead_end,
            "reason": "recorded lead and every handoff successor is archived"}


def check_repo_leads(
    *,
    inspect: Callable[[str], dict[str, Any]],
    list_agents: Callable[[], list[dict[str, Any]]],
    list_workspaces: Callable[[], list[dict[str, Any]]] | None = None,
    repos: list[str] | None = None,
    state_dir: Path | None = None,
    repo_leads_dir: Path | None = None,
    home: Path | None = None,
    ws_state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Read-only staleness check of every recorded repo lead (or of `repos`): one row per record.

    Each row has `repo`, `recorded`, `state` (`assess_repo_lead`), `resolved`, `reason`, `candidates`
    (live lead-looking agents of the repo, heuristic) and, for `stale` and `missing`, a `remedy` command line
    (plus `ensure_command` when no live candidate exists)."""
    records = list_repo_leads(repo_leads_dir=repo_leads_dir, state_dir=state_dir, home=home, env=env)
    if repos is not None:
        wanted = set(repos)
        records = [r for r in records if r["repo"] in wanted]
    rows: list[dict[str, Any]] = []
    for rec in records:
        row = assess_repo_lead(rec, inspect=inspect, state_dir=state_dir, home=home)
        row["repo"] = rec["repo"]
        row["candidates"] = []
        if row["state"] in ("stale", "missing"):
            row["candidates"] = discover_live_candidates(
                rec["repo"], list_agents=list_agents, list_workspaces=list_workspaces,
                ws_state_dir=ws_state_dir, env=env, exclude={rec["lead"]},
            )
            row["remedy"] = _stale_remedy(
                rec["repo"], row.get("dead_end") or row.get("resolved") or rec["lead"],
                row["candidates"], row["state"],
            )
            if not row["candidates"]:
                row["ensure_command"] = ensure_command(rec["repo"], cwd=rec.get("cwd"))
        rows.append(row)
    return rows


def _stale_remedy(repo: str, dead: str, candidates: list[dict[str, Any]], state: str = "stale") -> str:
    """The operator-attested `link` command: names the sole candidate only for `stale` (confirmed dead), never for `missing`."""
    successor = candidates[0]["id"] if (state == "stale" and len(candidates) == 1) else "NEW_LEAD_UUID"
    return (f"ade-self-session link --predecessor {dead} --successor {successor} "
            f"--operator-attested --repo {repo}")


def _format_check_row(row: Mapping[str, Any]) -> str:
    head = f"{row['repo']}: {row['state']} (recorded lead {row['recorded']}"
    if row.get("resolved") and row["resolved"] != row["recorded"]:
        head += f", succession ends at {row['resolved']}"
    head += ")"
    if row.get("reason"):
        head += f" {row['reason']}"
    if row.get("remedy"):
        cands = row.get("candidates") or []
        hint = f"; {len(cands)} unverified live candidate(s)" if cands else "; no live candidate found"
        head += f"{hint}. Remedy (operator-attested; verify the successor first): {row['remedy']}"
        if row.get("ensure_command"):
            head += f" Or open a fresh lead: `{row['ensure_command']}`"
    return head


NOTIFY_MAX_PINGS = 3  # per run: the sweep gives a step 180 s, so a mass of stale records drains over several runs
NOTIFY_PING_TIMEOUT = 20


def _notify_stale(rows: list[Mapping[str, Any]], *, ledger: Path, hermes_ping: Path | None, dry_run: bool,
                  full_run: bool = False) -> list[str]:
    """Ping once per (repo, recorded lead) that is a real stale record: `stale` (the lead and everything behind it proven
    archived) AND at least one live lead-looking candidate of the repo, so a live lead exists that the record fails to
    name. Never `missing` (Paseo cannot resolve the lead: it may be a role held on another host) and never a repo with no
    live lead (an idle repo whose last lead archived itself is the normal lifecycle). Such rows stay in `check` output.

    The ledger entry of a repo is dropped only on a positive `live` row (so a recurrence pings as new) or, on a run over every
    record (`full_run`), when the record is gone: an outage (`unknown`, `error`) or a run limited to some repos never clears
    other repos' entries. The ledger is rewritten after each delivered ping, so a step killed by the sweep's timeout cannot
    repeat pings already delivered."""
    events: list[str] = []
    raw = _read_regular_json(ledger)
    data: dict[str, Any] = {k: v for k, v in (raw or {}).items() if isinstance(k, str) and isinstance(v, dict)}
    by_repo = {r["repo"]: r for r in rows}
    changed = False
    for repo in list(data):
        row = by_repo.get(repo)
        if (row is not None and row["state"] == "live") or (row is None and full_run):
            data.pop(repo)
            changed = True

    def save() -> bool:
        try:
            _write_atomic(ledger, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"))
        except OSError as exc:
            events.append(f"notice ledger not written: {exc}")
            return False
        return True

    due = [(k, v) for k, v in sorted(by_repo.items())
           if v["state"] == "stale" and v.get("candidates") and data.get(k, {}).get("lead") != v["recorded"]]
    if not dry_run and (changed or due) and not save():
        return events  # an unwritable ledger would re-ping the same records every run: ping nothing, fail the run
    pings = 0
    for repo, row in due:
        ens = f" (or open a fresh lead: `{row['ensure_command']}`)" if row.get("ensure_command") else ""
        text = f"{repo}: repo-lead record names {row['recorded']} ({row['state']}). {row.get('remedy', '')}{ens}"
        if dry_run:
            events.append(f"dry-run: would hermes-ping: {text}")
            continue
        if hermes_ping is None:
            events.append("no hermes-ping path configured: not pinged")
            continue
        if pings >= NOTIFY_MAX_PINGS:
            events.append(f"ping cap ({NOTIFY_MAX_PINGS} per run): {repo} waits for the next run")
            continue
        pings += 1
        try:
            proc = subprocess.run([str(hermes_ping), text], capture_output=True, text=True, timeout=NOTIFY_PING_TIMEOUT,
                                  stdin=subprocess.DEVNULL, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            events.append(f"hermes-ping failed for {repo}: {exc}")
            continue
        if proc.returncode == 0:
            data[repo] = {"lead": row["recorded"], "notified_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            events.append(f"pinged: {repo}")
            if not save():
                break  # the delivered ping cannot be recorded: stop here rather than ping more records
        else:
            events.append(f"hermes-ping rc={proc.returncode} for {repo}")
    return events


def _resolve_agent_workspace_id(
    agent_id: str,
    *,
    list_agents: Callable[[], list[dict[str, Any]]] | None = None,
    home: Path | None = None,
) -> str | None:
    """Resolve `workspaceId` when `inspect()` omits it (both `snapshot_to_inspect_dict` and CLI `agent inspect` do)."""
    if list_agents is not None:
        try:
            rows = list_agents()
            if isinstance(rows, list):
                for r in rows:
                    if isinstance(r, Mapping) and (r.get("id") or r.get("Id")) == agent_id:
                        ws = r.get("workspaceId") or r.get("WorkspaceId")
                        if isinstance(ws, str) and ws:
                            return ws
        except Exception:  # noqa: BLE001
            pass
    if home is not None and UUID_RE.fullmatch(agent_id):
        try:
            for path in sorted((Path(home) / "agents").glob(f"*/{agent_id}.json")):
                data = _read_regular_json(path)
                if isinstance(data, dict):
                    ws = data.get("workspaceId")
                    if isinstance(ws, str) and ws:
                        return ws
        except OSError:
            pass
    return None


def candidates_hint_for_refusal(
    target_record: Mapping[str, Any] | None,
    *,
    inspect: Callable[[str], dict[str, Any]],
    list_agents: Callable[[], list[dict[str, Any]]],
    list_workspaces: Callable[[], list[dict[str, Any]]] | None = None,
    state_dir: Path | None = None,
    repo_leads_dir: Path | None = None,
    home: Path | None = None,
    ws_state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Build an informational refusal suffix naming recorded or live candidate leads for the target's repo (never a redirect)."""
    repo = infer_repo_from_agent(target_record)
    if not repo:
        return ""
    target_id = str(target_record.get("Id") or "") if isinstance(target_record, Mapping) else ""
    res = resolve_repo_lead(
        repo,
        inspect=inspect,
        list_agents=list_agents,
        list_workspaces=list_workspaces,
        state_dir=state_dir,
        repo_leads_dir=repo_leads_dir,
        home=home,
        ws_state_dir=ws_state_dir,
        env=env,
        exclude={target_id} if target_id else (),
    )
    if res.get("verified") and res.get("lead"):
        lead = res["lead"]
        desig = format_designation(
            lead,
            workspace_id=res.get("workspace_id"),
            window=res.get("window"),
            tab=res.get("tab"),
        )
        link_hint = (
            f" (or record succession: `ade-self-session link --predecessor {target_id} --successor {lead} --operator-attested`)"
            if UUID_RE.fullmatch(target_id) else ""
        )
        return f" Recorded live lead for {repo} (not auto-redirected — verify before sending): {desig}{link_hint}"
    cands = res.get("candidates") or []
    if cands:
        formatted = "; ".join(
            format_designation(c["id"], workspace_id=c.get("workspace_id"), window=c.get("window"), tab=c.get("tab"))
            + f" ({c['reason']})"
            for c in cands[:5]
        )
        return (
            f" Unverified live candidate lead(s) for {repo} (not redirected — verify before sending): {formatted}"
        )
    if res.get("source") == "none":  # no live lead at all: when the refused target IS that lead, say what to run
        rec = read_repo_lead(repo, repo_leads_dir=repo_leads_dir, state_dir=state_dir, home=home, env=env)
        recorded = rec.get("lead") if rec else None
        row = dict(target_record) if isinstance(target_record, Mapping) else {}
        is_lead = target_id in (recorded, res.get("stale_record")) or (target_id and not _is_worker_row(row))
        if target_id and is_lead:
            ref_cwd = (row.get("Cwd") if isinstance(row.get("Cwd"), str) and row.get("Cwd")
                       else (rec.get("cwd") if isinstance(rec, Mapping) and isinstance(rec.get("cwd"), str) else None))
            e_map = _env(env)
            phome = home if home is not None else succ.default_home(e_map)
            local_sid = _resolve_local_server_id(e_map, phome)
            owner_insp = _make_owner_inspect(inspect, local_sid, env=e_map)
            return " " + dead_lead_text(
                repo, target_id, lead_state(row) if lead_state(row) != "unknown" else "archived",
                inspect, cwd=ref_cwd, owner_inspect=owner_insp, local_server_id=local_sid,
            )
    return ""


def paseo_inspect_fn(paseo: str = "paseo", timeout: int = 5, env: Mapping[str, str] | None = None):
    tenv = _env(env)
    use_cli = paseo_client.transport_mode(cli_override=paseo, env=tenv) == "cli"
    if not use_cli:
        client = None

        def inspect_daemon(ident: str) -> dict[str, Any]:
            nonlocal client
            try:
                if client is None:
                    client = paseo_client.PaseoClient(env=tenv, timeout=timeout)
                snap = client.inspect_agent(ident, cli_shape=False)
                out = paseo_client.snapshot_to_inspect_dict(snap)
                ws_id = snap.get("workspaceId")
                if isinstance(ws_id, str) and ws_id:
                    out["WorkspaceId"] = ws_id
                return out
            except paseo_client.AgentNotFoundError as exc:
                raise LookupError(ident) from exc
            except paseo_client.DaemonError as exc:
                raise OSError(f"paseo daemon inspect failed: {exc}") from exc

        return inspect_daemon

    def inspect_cli(ident: str) -> dict[str, Any]:
        try:
            proc = subprocess.run([paseo, "agent", "inspect", ident, "--json"], capture_output=True, text=True,
                                  timeout=timeout, check=False, env=dict(tenv))
        except subprocess.TimeoutExpired as exc:
            raise OSError(f"paseo agent inspect timed out after {timeout}s") from exc
        if proc.returncode != 0:
            text = (proc.stderr + proc.stdout).lower()
            if "not found" in text or "no agent" in text or "ambiguous" in text:
                raise LookupError(ident)
            raise OSError(f"paseo agent inspect exited {proc.returncode}")
        try:
            data = json.loads(proc.stdout)
        except ValueError as exc:
            raise OSError(f"paseo agent inspect returned invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise OSError("paseo agent inspect did not return a JSON object")
        return data

    return inspect_cli


def paseo_list_agents_fn(paseo: str = "paseo", timeout: int = 10, env: Mapping[str, str] | None = None):
    tenv = _env(env)
    use_cli = paseo_client.transport_mode(cli_override=paseo, env=tenv) == "cli"
    if not use_cli:
        client = None

        def ls_daemon() -> list[dict[str, Any]]:
            nonlocal client
            try:
                if client is None:
                    client = paseo_client.PaseoClient(env=tenv, timeout=timeout)
                rows = client.list_agents(include_background=True, include_archived=False, cli_rows=False)
            except paseo_client.DaemonError as exc:
                raise OSError(f"paseo daemon list_agents failed: {exc}") from exc
            return rows if isinstance(rows, list) else []

        return ls_daemon

    def ls_cli() -> list[dict[str, Any]]:
        try:
            proc = subprocess.run([paseo, "ls", "-g", "--json"], capture_output=True, text=True,
                                  timeout=timeout, check=False, env=dict(tenv))
        except subprocess.TimeoutExpired as exc:
            raise OSError(f"paseo ls timed out after {timeout}s") from exc
        if proc.returncode != 0:
            raise OSError(f"paseo ls exited {proc.returncode}")
        try:
            data = json.loads(proc.stdout)
        except ValueError as exc:
            raise OSError(f"paseo ls returned invalid JSON: {exc}") from exc
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and isinstance(data.get("agents"), list):
            return data["agents"]
        return []

    return ls_cli


def paseo_list_workspaces_fn(paseo: str = "paseo", timeout: int = 10, env: Mapping[str, str] | None = None):
    tenv = _env(env)
    use_cli = paseo_client.transport_mode(cli_override=paseo, env=tenv) == "cli"
    if not use_cli:
        client = None

        def ws_daemon() -> list[dict[str, Any]]:
            nonlocal client
            try:
                if client is None:
                    client = paseo_client.PaseoClient(env=tenv, timeout=timeout)
                try:
                    # Full descriptors include the derived sidebar name even when the raw title is null.
                    rows = client.list_workspaces(include_background=False, include_pin_state=True)
                except paseo_client.DaemonError:
                    rows = client.list_workspaces(include_background=False)
            except paseo_client.DaemonError as exc:
                raise OSError(f"paseo daemon list_workspaces failed: {exc}") from exc
            return rows if isinstance(rows, list) else []

        return ws_daemon

    def ws_cli() -> list[dict[str, Any]]:
        try:
            proc = subprocess.run([paseo, "workspace", "ls", "--json"], capture_output=True, text=True,
                                  timeout=timeout, check=False, env=dict(tenv))
        except subprocess.TimeoutExpired as exc:
            raise OSError(f"paseo workspace ls timed out after {timeout}s") from exc
        if proc.returncode != 0:
            raise OSError(f"paseo workspace ls exited {proc.returncode}")
        try:
            data = json.loads(proc.stdout)
        except ValueError as exc:
            raise OSError(f"paseo workspace ls returned invalid JSON: {exc}") from exc
        return data if isinstance(data, list) else []

    return ws_cli


class _CliFleet:
    """Fleet-compatible read-only adapter over `paseo --host` for CLI transport mode."""

    def __init__(
        self,
        *,
        paseo: str,
        env: Mapping[str, str],
        local_server: str | None,
        self_host: Mapping[str, Any],
        hosts: dict[str, dict[str, Any]],
        local_inspect: Callable[[str], dict[str, Any]],
        timeout: int = 5,
    ) -> None:
        self.paseo = paseo
        self.env = dict(env)
        self.local_server = local_server
        self.self_host = dict(self_host)
        self.hosts = hosts
        self._local_inspect = local_inspect
        self.timeout = timeout
        self.unavailable: set[str] = set()

    def host_name(self, server_id: str) -> str | None:
        if not isinstance(server_id, str) or not server_id:
            return None
        row = self.self_host if server_id == self.local_server else self.hosts.get(server_id)
        if isinstance(row, Mapping):
            for key in ("name", "label", "hostname", "displayName"):
                val = row.get(key)
                if isinstance(val, str) and val.strip() != server_id:
                    valid = _valid_host_label(val)
                    if valid:
                        return valid
        return None

    def _run_json(self, args: list[str], *, target: str | None = None, timeout: int | None = None) -> tuple[int, Any, str]:
        cmd = [self.paseo]
        if target is not None:
            cmd.extend(["--host", target])
        cmd.extend(args)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
                check=False,
                env=self.env,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return -1, None, str(exc)
        if proc.returncode != 0:
            return proc.returncode, None, (proc.stderr + proc.stdout).strip()
        try:
            return 0, json.loads(proc.stdout), ""
        except ValueError as exc:
            return -2, None, str(exc)

    def _peer_target(self, server_id: str) -> str | None:
        row = self.hosts.get(server_id)
        if not isinstance(row, Mapping):
            return None
        if row.get("status") in {"offline", "error", "connecting"}:
            return None
        td = row.get("targetDescription")
        if not isinstance(td, str) or not td.strip() or td.strip().startswith("-"):
            return None
        return td.strip()

    def inspect(self, agent_id: str, server: str | None = None) -> dict[str, Any]:
        if not isinstance(agent_id, str) or not UUID_RE.fullmatch(agent_id):
            raise LookupError("registered-host lookup requires a full lowercase agent UUID")
        servers = [server] if server is not None else [self.local_server, *self.hosts]
        found: list[dict[str, Any]] = []
        unavailable: list[str] = []
        for candidate in servers:
            if candidate == self.local_server:
                try:
                    data = self._local_inspect(agent_id)
                    if isinstance(data, dict):
                        row = dict(data)
                        if self.local_server and not row.get("ServerId"):
                            row["ServerId"] = self.local_server
                        found.append(row)
                except LookupError:
                    continue
                except (OSError, ValueError):
                    if self.local_server:
                        unavailable.append(self.local_server)
                continue
            if not isinstance(candidate, str) or candidate not in self.hosts:
                continue
            target = self._peer_target(candidate)
            if target is None:
                unavailable.append(candidate)
                continue
            rc, data, err = self._run_json(["agent", "inspect", agent_id, "--json"], target=target)
            if rc == 0 and isinstance(data, dict):
                found.append({**data, "ServerId": candidate})
            elif rc > 0 and any(tok in err.lower() for tok in ("not found", "no agent", "ambiguous")):
                continue
            else:
                unavailable.append(candidate)
        self.unavailable.update(unavailable)
        if len(found) > 1:
            from ade_paseo_fleet import AmbiguousAgentError

            raise AmbiguousAgentError(f"agent {agent_id} exists on multiple registered hosts")
        if found:
            return found[0]
        if unavailable:
            raise paseo_client.DaemonError("agent lookup incomplete: a registered host is unreachable")
        raise LookupError(agent_id)

    def _collect_rows(self, args: list[str], *, list_key: str | None = None) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        rc, local_data, _ = self._run_json(args, timeout=max(self.timeout, 10))
        if rc == 0:
            items = local_data if isinstance(local_data, list) else (
                local_data.get(list_key) if isinstance(local_data, dict) and list_key else []
            )
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        rows.append({**item, **({"serverId": self.local_server} if self.local_server else {})})
        for server in self.hosts:
            target = self._peer_target(server)
            if target is None:
                self.unavailable.add(server)
                continue
            rc, data, _ = self._run_json(args, target=target, timeout=max(self.timeout, 10))
            if rc != 0:
                self.unavailable.add(server)
                continue
            items = data if isinstance(data, list) else (
                data.get(list_key) if isinstance(data, dict) and list_key else []
            )
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        rows.append({**item, "serverId": server})
        return rows

    def agents(self, *, include_archived: bool = False) -> list[dict[str, Any]]:
        args = ["ls", "-a", "-g", "--json"] if include_archived else ["ls", "-g", "--json"]
        return self._collect_rows(args, list_key="agents")

    def workspaces(self) -> list[dict[str, Any]]:
        return [
            {**row, "workspaceId": row.get("workspaceId") or row.get("id")}
            for row in self._collect_rows(["workspace", "ls", "--json"])
        ]


def _cli_fleet_from_paseo(
    paseo: str,
    *,
    env: Mapping[str, str],
    home: Path,
    local_inspect: Callable[[str], dict[str, Any]],
    timeout: int = 5,
) -> _CliFleet | None:
    """Build a `_CliFleet` from `paseo host ls --json` when paired remote hosts exist, else None."""
    tenv = dict(env)
    try:
        proc = subprocess.run(
            [paseo, "host", "ls", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=tenv,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    try:
        raw_hosts = json.loads(proc.stdout)
    except ValueError:
        return None
    if not isinstance(raw_hosts, list):
        return None

    self_host: dict[str, Any] = {}
    local_server: str | None = None
    try:
        st_proc = subprocess.run(
            [paseo, "status", "--json"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env=tenv,
        )
        if st_proc.returncode == 0:
            st = json.loads(st_proc.stdout)
            if isinstance(st, dict):
                self_host = st
                sid = st.get("serverId")
                if isinstance(sid, str) and SERVER_ID_RE.fullmatch(sid):
                    local_server = sid
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    if local_server is None:
        local_server = _resolve_local_server_id(tenv, home)

    hosts: dict[str, dict[str, Any]] = {}
    for row in raw_hosts:
        if not isinstance(row, dict) or row.get("enabled") is False:
            continue
        sid = row.get("serverId")
        if not isinstance(sid, str) or not SERVER_ID_RE.fullmatch(sid) or sid == local_server:
            continue
        hosts[sid] = row
    if not hosts:
        return None
    return _CliFleet(
        paseo=paseo,
        env=tenv,
        local_server=local_server,
        self_host=self_host,
        hosts=hosts,
        local_inspect=local_inspect,
        timeout=timeout,
    )


class EnsureError(Exception):
    """`ensure` could not decide or open (Paseo, router or launch failure); nothing is recorded."""


def _launch_env(env: Mapping[str, str] | None) -> dict[str, str]:
    return {k: v for k, v in _env(env).items() if k not in STRIPPED_ENV}


LEAD_LAUNCH_REQUIRED_KEYS = ("provider", "model", "thinking")
LEAD_LAUNCH_OPTIONAL_KEYS = ("mode",)
LEAD_LAUNCH_KEYS = (*LEAD_LAUNCH_REQUIRED_KEYS, *LEAD_LAUNCH_OPTIONAL_KEYS)
_LEAD_LAUNCH_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@+-]*")
HERMES_PROVIDER = "hermes"
# A short host name as `[lead_launch].hosts` lists it and as the host guard compares it: lowercase, no domain part.
LEAD_HOST_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
# Placeholders that name no host: a target that resolves only to one of these is refused (fail closed).
_UNRESOLVED_HOSTS = frozenset({"local", "localhost"})


def _validate_launch_entry(
    table: Any,
    label: str,
    *,
    allowed_extra: tuple[str, ...] = (),
    forbid_hermes: bool = False,
) -> dict[str, str]:
    if not isinstance(table, dict):
        raise EnsureError(f"{label} must be a table; no lead opened")
    unknown = sorted(set(table) - {*LEAD_LAUNCH_KEYS, *allowed_extra})
    bad = [k for k in LEAD_LAUNCH_REQUIRED_KEYS
           if not (isinstance(table.get(k), str) and _LEAD_LAUNCH_TOKEN_RE.fullmatch(table[k]))]
    for k in LEAD_LAUNCH_OPTIONAL_KEYS:
        if k in table and not (isinstance(table.get(k), str) and _LEAD_LAUNCH_TOKEN_RE.fullmatch(table[k])):
            bad.append(k)
    if unknown or bad:
        raise EnsureError(f"{label} is malformed (bad or missing {bad}, unknown {unknown}); "
                          f"required {list(LEAD_LAUNCH_REQUIRED_KEYS)} and optional {list(LEAD_LAUNCH_OPTIONAL_KEYS)} "
                          f"must be non-empty plain strings; no lead opened")
    out = {k: table[k] for k in LEAD_LAUNCH_KEYS if k in table}
    if forbid_hermes and is_hermes_provider(out["provider"]):
        raise EnsureError(f"{label}.provider cannot be Hermes ({out['provider']!r}); fallback must be non-Hermes; no lead opened")
    return out


def _lead_launch_table(env: Mapping[str, str] | None, root: Path | None, home: Path | None) -> dict[str, Any]:
    """Read the validated repository `[lead_launch]` table without user or routing-file overlays."""
    import ade_config  # noqa: PLC0415 - sibling module, imported lazily like route_agent used to be
    try:
        eff = ade_config.load_effective(
            root=root, home=home if home is not None else (Path(env["HOME"]) if env and env.get("HOME") else None),
            include_local=False, environ={}, domains=frozenset({"routing"}))
    except Exception as exc:  # noqa: BLE001 - any config failure means no lead is opened on a guess
        raise EnsureError(f"cannot read ADE config for [lead_launch] ({type(exc).__name__}); no lead opened") from None
    table = eff.data.get("lead_launch")
    if not isinstance(table, dict):
        raise EnsureError("config/ade.toml has no [lead_launch] table (provider, model, thinking, hosts); no lead opened")
    _validate_launch_entry(table, "[lead_launch]", allowed_extra=("hosts", "fallback"))
    hosts = table.get("hosts")
    if not (isinstance(hosts, list) and hosts and all(isinstance(h, str) and LEAD_HOST_RE.fullmatch(h)
                                                      and h not in _UNRESOLVED_HOSTS for h in hosts)):
        raise EnsureError("[lead_launch].hosts is missing or malformed; it must be a non-empty list of short lowercase host "
                          "names (operator 2026-12-13: Hermes leads run on bigmac only); no lead opened")
    if "fallback" in table:
        _validate_launch_entry(table["fallback"], "[lead_launch.fallback]", forbid_hermes=True)
    return table


def load_lead_launch(env: Mapping[str, str] | None = None, *, root: Path | None = None, home: Path | None = None) -> dict[str, str]:
    """The validated launch keys of `[lead_launch]` (operator 2026-12-13: repo leads on bigmac are Hermes agents).

    `mode` is optional per table. Fails closed with `EnsureError` when the table is missing or malformed (its `hosts` list
    and optional `fallback` table included). `load_lead_hosts` reads the allowed hosts and `load_lead_fallback` reads the
    sanctioned non-Hermes fallback table."""
    table = _lead_launch_table(env, root, home)
    return {k: table[k] for k in LEAD_LAUNCH_KEYS if k in table}


def load_lead_fallback(
    env: Mapping[str, str] | None = None, *, root: Path | None = None, home: Path | None = None,
) -> dict[str, str] | None:
    """The validated `[lead_launch.fallback]` table (non-Hermes fallback for hosts outside `[lead_launch].hosts`), or None."""
    table = _lead_launch_table(env, root, home)
    fb = table.get("fallback")
    if fb is None:
        return None
    return {k: fb[k] for k in LEAD_LAUNCH_KEYS if k in fb}


def load_lead_hosts(env: Mapping[str, str] | None = None, *, root: Path | None = None, home: Path | None = None) -> tuple[str, ...]:
    """The hosts a Hermes lead may run on, `[lead_launch].hosts` (operator 2026-12-13: bigmac only); EnsureError when missing."""
    return tuple(_lead_launch_table(env, root, home)["hosts"])


def normalize_host(name: object) -> str | None:
    """`name` as a short lowercase host name (domain part dropped), or None when it names no host (empty, `local`, odd)."""
    if not isinstance(name, str):
        return None
    short = name.strip().split(".", 1)[0].lower()
    if short in _UNRESOLVED_HOSTS or not LEAD_HOST_RE.fullmatch(short):
        return None
    return short


def local_host_name() -> str | None:
    """This machine's short OS hostname, or None if it cannot be determined."""
    try:
        return normalize_host(socket.gethostname())
    except OSError:
        return None


def check_hermes_host(
    provider: str | None,
    target_host: str | None,
    *,
    env: Mapping[str, str] | None = None,
    root: Path | None = None,
    home: Path | None = None,
) -> None:
    """Refuse (EnsureError) a Hermes launch whose target host is not in `[lead_launch].hosts` (operator ruling 2026-12-13:
    Hermes runs on bigmac only; a hermes/* Paseo agent on mac spawns an unmanaged Hermes gateway that breaks bigmac
    Telegram). A target host that cannot be determined is refused too. Any other provider passes untouched."""
    if not is_hermes_provider(provider):
        return
    _check_hermes_target(target_host, load_lead_hosts(env, root=root, home=home))


def _check_hermes_target(target_host: str | None, allowed: tuple[str, ...]) -> None:
    host = normalize_host(target_host)
    if host is None:
        raise EnsureError(f"hermes leads run only on {list(allowed)} (operator ruling 2026-12-13); target host "
                          f"{target_host!r} cannot be determined, refused; no lead opened")
    if host not in allowed:
        raise EnsureError(f"hermes leads run only on {list(allowed)} (operator ruling 2026-12-13); target host {host!r} "
                          f"refused; no lead opened")


def lead_launch_for_repo(
    repo: str, env: Mapping[str, str] | None = None, *, root: Path | None = None, home: Path | None = None,
) -> dict[str, str]:
    cfg = load_lead_launch(env, root=root, home=home)
    try:
        cfg.update(profile_launch(repo, root=root) or {})
    except (OSError, ValueError) as exc:
        raise EnsureError(f"cannot read lead profile registry: {exc}; no lead opened") from None
    return cfg


def _flags_from_launch_cfg(cfg: Mapping[str, str]) -> list[str]:
    mode = cfg.get("mode")
    mode_flags = [] if (not mode or is_hermes_profile(cfg["provider"])) else ["--mode", mode]
    return ["--provider", f"{cfg['provider']}/{cfg['model']}", "--thinking", cfg["thinking"], *mode_flags,
            "--label", "ade.kind=judgment", "--no-wait"]


def plan_lead_launch_with_choice(
    repo: str,
    *,
    cwd: str,
    lead_hint: str,
    target_host: str | None = None,
    env: Mapping[str, str] | None = None,
    root: Path | None = None,
    home: Path | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Return `(paseo_run_flags, launch_choice_dict)` from `[lead_launch]` / `[lead_launch.fallback]`.

    Rule (lead ruling 2026-12-21):
    - When `target_host` is None: returns the primary `[lead_launch]` flags (with repo profile override if any).
    - When `target_host` is given:
      * Unresolvable host -> fails closed (`EnsureError`).
      * Host in `[lead_launch].hosts` (e.g. `bigmac`) -> primary `[lead_launch]` (Hermes).
      * Host outside `[lead_launch].hosts` (e.g. `vps-hub`, `mac`) -> `[lead_launch.fallback]` (non-Hermes, optional `mode`
        omitted for modeless providers such as Pi) when configured; fails closed when `[lead_launch.fallback]` is absent.
    """
    _ = (cwd, lead_hint)
    table = _lead_launch_table(env, root, home)
    allowed = tuple(table["hosts"])
    if target_host is None:
        cfg = lead_launch_for_repo(repo, env, root=root, home=home)
        return _flags_from_launch_cfg(cfg), {
            "policy": "primary",
            "provider": cfg["provider"],
            "model": cfg["model"],
            "thinking": cfg["thinking"],
            "mode": None if is_hermes_profile(cfg["provider"]) else cfg.get("mode"),
            "target_host": None,
            "reason": "primary [lead_launch] configuration",
        }
    norm_host = normalize_host(target_host)
    if norm_host is None:
        _check_hermes_target(target_host, allowed)
    if norm_host in allowed:
        cfg = lead_launch_for_repo(repo, env, root=root, home=home)
        return _flags_from_launch_cfg(cfg), {
            "policy": "primary",
            "provider": cfg["provider"],
            "model": cfg["model"],
            "thinking": cfg["thinking"],
            "mode": None if is_hermes_profile(cfg["provider"]) else cfg.get("mode"),
            "target_host": norm_host,
            "reason": f"target host {norm_host!r} is in [lead_launch].hosts ({list(allowed)})",
        }
    fb = load_lead_fallback(env, root=root, home=home)
    if fb is None:
        _check_hermes_target(target_host, allowed)
    assert fb is not None
    return _flags_from_launch_cfg(fb), {
        "policy": "fallback",
        "provider": fb["provider"],
        "model": fb["model"],
        "thinking": fb["thinking"],
        "mode": fb.get("mode"),
        "target_host": norm_host,
        "reason": f"target host {norm_host!r} is outside [lead_launch].hosts ({list(allowed)}); using [lead_launch.fallback] for local checkout",
    }


def plan_lead_launch(
    repo: str,
    *,
    cwd: str,
    lead_hint: str,
    env: Mapping[str, str] | None = None,
    root: Path | None = None,
    home: Path | None = None,
    target_host: str | None = None,
) -> list[str]:
    """The `paseo run` flags of a fresh repo lead, built from `[lead_launch]` (or `[lead_launch.fallback]` off bigmac)."""
    flags, _ = plan_lead_launch_with_choice(
        repo, cwd=cwd, lead_hint=lead_hint, target_host=target_host, env=env, root=root, home=home,
    )
    return flags


_REAL_PLAN = plan_lead_launch  # `ensure_repo_lead` uses host-aware fallback planning when neither caller nor test overrides it


def _flags_provider(flags: list[str]) -> str | None:
    """The provider part of the `--provider PROVIDER/MODEL` flag, or None."""
    for i, f in enumerate(flags):
        if f == "--provider" and i + 1 < len(flags):
            spec = flags[i + 1]
        elif f.startswith("--provider="):
            spec = f.split("=", 1)[1]
        else:
            continue
        return spec.partition("/")[0].replace("\ufeff", " ").strip()
    return None


def identity_followup(agent_id: str) -> str:
    """The queued message that gives a Hermes lead its own agent id (Hermes does not put PASEO_AGENT_ID in its shell)."""
    return (
        f"Your Paseo agent id is {agent_id}. Hermes does not export PASEO_AGENT_ID into your shell, but ADE tools need it "
        f"(workspace claims, the send guard, `ade-worker-run`, `ade-self-session`). Start every shell command that runs an ADE "
        f"tool with `export PASEO_AGENT_ID={agent_id};` (or `PASEO_AGENT_ID={agent_id} <cmd>`). No reply is needed."
    )


def lead_brief(repo: str, cwd: str, predecessor: str | None, state: str) -> str:
    who = f"{predecessor} (now {state})" if predecessor else "none on record"
    return (
        f"You are the new lead of the `{repo}` repository, opened by `ade-lead-of ensure {repo}` because its recorded lead "
        f"({who}) was not live (operator ruling 2026-12-05: a repo's lead is opened by default when it does not exist). "
        f"Your cwd is the primary checkout {cwd}: read its AGENTS.md first, then the session-handoff Tier 1 pointer for it "
        f"(`/baton` reader protocol) and the repo's queue, and carry on the repo's open work under its standing orders. "
        f"You are recorded as the repo lead already (`~/src/djbclark-ade/bin/ade-lead-of {repo}` shows you). Name your window "
        f"with `ade-worker-run rename-lead`. Never message, resume or un-archive the predecessor: it is not a peer. "
        f"Do your own edits only in a claimed worktree, never in the shared checkout. "
        f"If you run on Hermes, it does not put PASEO_AGENT_ID in your shell and ADE tools need it: a queued follow-up message "
        f"after this one gives your agent id; until it arrives, `echo $PASEO_AGENT_ID` may be empty. Then start every "
        f"shell command that runs an ADE tool with `export PASEO_AGENT_ID=<that id>;`."
    )


def standby_lead_brief(repo: str, cwd: str, attempt_id: str) -> str:
    """Standby prompt for Phase 2D standby-before-CAS creation (`docs/fleet-load-distribution.md` §XII.E.2)."""
    return (
        f"STANDBY lead candidate for `{repo}` (cwd {cwd}, attempt `{attempt_id}`). "
        f"Do NOT start repository work, edit files, run builds, or dispatch workers yet. "
        f"Wait cleanly for the activation message confirming your `ADE_FLEET_LEADS_V1` CAS commit; "
        f"if activation never arrives and you are archived as an orphan standby, exit silently."
    )


def launch_top_level_lead(
    repo: str,
    *,
    cwd: str,
    flags: list[str],
    brief: str,
    predecessor: str | None,
    paseo: str = "paseo",
    env: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
    remote_host: str | None = None,
    creating_attempt: str | None = None,
    headless: bool = True,
    workspace_id: str | None = None,
    tab_title: str | None = None,
) -> str:
    """`paseo run` the routed flags as a top-level lead (own or existing LEAD workspace, caller's agent variables removed); returns the new agent id."""
    host_prefix: list[str] = []
    if remote_host:
        if not SERVER_ID_RE.fullmatch(remote_host):
            raise EnsureError(f"invalid remote_host selector: {remote_host!r}")
        host_prefix = ["--host", remote_host]
    placement = ["--workspace", workspace_id] if workspace_id else ["--new-workspace", "local", "--cwd", cwd]
    title = tab_title if isinstance(tab_title, str) and tab_title.strip() else f"lead {repo}"
    argv = [paseo, *host_prefix, "run", *placement, *flags,
            "--label", f"ade.repo={repo}", "--label", "ade.box=LEAD", "--title", title]
    if headless:
        argv += ["--label", "ade.lead_mode=headless"]
    if creating_attempt:
        argv += ["--label", f"ade.creating_attempt={creating_attempt}"]
    if predecessor:
        argv += ["--label", f"ade.predecessor={predecessor}"]
    argv += ["--json", "--", brief]
    try:
        proc = runner(argv, env=_launch_env(env), capture_output=True, text=True, timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EnsureError(f"paseo run did not finish ({type(exc).__name__}); check `paseo ls -g --json` before retrying") from None
    if proc.returncode != 0:
        raise EnsureError(f"paseo run failed (rc {proc.returncode}): {(proc.stdout or proc.stderr or '').strip()[:300]}")
    try:
        payload = json.loads(proc.stdout)
        agent_id = payload["agentId"]
        created_ws = payload.get("workspaceId")
    except (ValueError, KeyError, TypeError):
        agent_id = None
        created_ws = None
    if not isinstance(agent_id, str) or not UUID_RE.fullmatch(agent_id):
        raise EnsureError("paseo run exited 0 but printed no usable agentId; find the new lead with `paseo ls -g --json` "
                          f"and record it with `{ENSURE_BIN} set {repo} <id>`")
    if not workspace_id and isinstance(created_ws, str) and created_ws and title.startswith(f"LEAD {repo}"):
        try:
            runner([paseo, *host_prefix, "workspace", "rename", created_ws, f"LEAD {repo}"],
                   env=_launch_env(env), capture_output=True, text=True, timeout=30, check=False)
        except Exception:  # noqa: BLE001
            pass
    return agent_id


_REAL_LAUNCH = launch_top_level_lead  # `ensure_repo_lead` sends the id message only after this real launcher, never after a test double


def send_lead_identity(agent_id: str, *, paseo: str = "paseo", remote_host: str | None = None,
                       env: Mapping[str, str] | None = None, runner: Callable[..., Any] = subprocess.run) -> bool:
    """Queue the id message to an opened (recorded, and in the fleet path committed and activated) Hermes lead.

    Best effort: the lead already exists, so a failed send is a warning on stderr and `False`, never an error that would orphan
    it; the lead's brief says to ask for it. Returns whether the send was queued."""
    host_prefix: list[str] = []
    if remote_host:
        if not SERVER_ID_RE.fullmatch(remote_host):
            return False
        host_prefix = ["--host", remote_host]
    argv = [paseo, *host_prefix, "send", "--json", "--no-wait", "--behavior", "queue", "--", agent_id, identity_followup(agent_id)]
    try:
        proc = runner(argv, env=origin_env_for_argv("ade:lead-of", argv, _launch_env(env)), capture_output=True, text=True, timeout=60, check=False)
        ok = proc.returncode in (0, 5)
    except Exception:  # noqa: BLE001 - never let a failed notice orphan an opened lead
        ok = False
    if not ok:
        print(f"warning: lead {agent_id} opened but its agent-id follow-up could not be queued; send it: "
              f"paseo send --json --no-wait --behavior queue {agent_id} 'Your Paseo agent id is {agent_id}; "
              f"export PASEO_AGENT_ID={agent_id} in ADE shell commands'", file=sys.stderr)
    return ok


def activate_standby_lead(
    agent_id: str,
    brief: str,
    *,
    paseo: str = "paseo",
    remote_host: str | None = None,
    env: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> None:
    """Deliver the activation turn to a standby lead ONLY after its `ADE_FLEET_LEADS_V1` CAS commit succeeds."""
    if not UUID_RE.fullmatch(agent_id):
        raise EnsureError(f"cannot activate invalid agent_id: {agent_id!r}")
    host_prefix: list[str] = []
    if remote_host:
        if not SERVER_ID_RE.fullmatch(remote_host):
            raise EnsureError(f"invalid remote_host selector: {remote_host!r}")
        host_prefix = ["--host", remote_host]
    argv = [paseo, *host_prefix, "send", "--json", "--no-wait", "--behavior", "queue", "--", agent_id, brief]
    try:
        proc = runner(argv, env=origin_env_for_argv("ade:lead-of", argv, _launch_env(env)), capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise EnsureError(f"committed lead {agent_id} but activation send failed ({type(exc).__name__})") from None
    if proc.returncode not in (0, 5):
        raise EnsureError(
            f"committed lead {agent_id} but activation send failed (rc {proc.returncode}): "
            f"{(proc.stderr or proc.stdout or '').strip()[:200]}"
        )


def archive_orphan_standby(
    agent_id: str,
    *,
    paseo: str = "paseo",
    remote_host: str | None = None,
    env: Mapping[str, str] | None = None,
    runner: Callable[..., Any] = subprocess.run,
) -> bool:
    """Best-effort archive of an aborted standby candidate after a failed `commit_lead_create` CAS."""
    if not UUID_RE.fullmatch(agent_id):
        return False
    host_prefix: list[str] = []
    if remote_host:
        if not SERVER_ID_RE.fullmatch(remote_host):
            return False
        host_prefix = ["--host", remote_host]
    try:
        proc = runner(
            [paseo, *host_prefix, "agent", "archive", agent_id],
            env=_launch_env(env),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _local_server_id_for_lead(env: Mapping[str, str], home: Path) -> str:
    explicit = (env.get("ADE_LOCAL_SERVER_ID") or "").strip()
    if explicit and SERVER_ID_RE.fullmatch(explicit):
        return explicit
    try:
        sid = (Path(home) / "server-id").read_text(encoding="utf-8").strip()
        if sid and SERVER_ID_RE.fullmatch(sid):
            return sid
    except OSError:
        pass
    try:
        fcfg = _load_sibling("ade_fleet_config")
        cfg = fcfg.load_fleet_config()
        detected = cfg.detect_local_host()
        hcfg = cfg.host_by_name(detected) if detected else None
        if hcfg and hcfg.server_id and SERVER_ID_RE.fullmatch(hcfg.server_id):
            return hcfg.server_id
    except Exception:  # noqa: BLE001
        pass
    return "local"


def _fleet_inspect_owner_fn(
    *,
    paseo: str,
    local_server_id: str,
    local_inspect: Callable[[str], dict[str, Any]],
    env: Mapping[str, str],
) -> Callable[[dict[str, Any]], str]:
    """Inspect a fleet lead owner on its own server: returns 'live', 'absent', or 'unreachable' (fail-closed)."""
    def _inspect_owner(owner: dict[str, Any]) -> str:
        aid = owner.get("agent_id")
        srv = owner.get("server_id")
        if not isinstance(aid, str) or not UUID_RE.fullmatch(aid):
            return "absent"
        if not isinstance(srv, str) or not srv.strip() or srv == local_server_id:
            st, _ = probe_state(local_inspect, aid)
            if st == "live":
                return "live"
            if st in DEAD_STATES:
                return "absent"
            return "unreachable"
        if not SERVER_ID_RE.fullmatch(srv):
            return "unreachable"
        try:
            proc = subprocess.run(
                [paseo, "--host", srv, "agent", "inspect", aid, "--json"],
                env=_launch_env(env),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return "unreachable"
        if proc.returncode != 0:
            text = (proc.stderr + proc.stdout).lower()
            if "agent_not_found" in text or "agent not found" in text or "no agent" in text:
                return "absent"
            return "unreachable"
        try:
            info = json.loads(proc.stdout)
        except ValueError:
            return "unreachable"
        st = lead_state(info)
        if st == "live":
            return "live"
        if st in DEAD_STATES:
            return "absent"
        return "unreachable"
    return _inspect_owner


def _select_fleet_lead_host(
    repo: str,
    cwd: str,
    *,
    env: Mapping[str, str],
    home: Path,
    fleet_host_selector: Callable[..., tuple[str, str]] | None = None,
    provider_hint: str | None = None,
    model_hint: str | None = None,
    allowed_hosts: tuple[str, ...] | None = None,
    resolved_local_host: str | None = None,
) -> tuple[str, str, bool]:
    """Select `(target_host, target_server_id, is_remote)` honoring `.ade/fleet.toml` `lead_host = 'local'`."""
    local_sid = _local_server_id_for_lead(env, home)
    explicit_host = (env.get("ADE_LOCAL_HOST") or "").strip()
    local_host = (resolved_local_host if allowed_hosts is not None else explicit_host) or "local"
    repo_lead_host = "auto"
    repo_memory_class = "normal"
    try:
        fcfg = _load_sibling("ade_fleet_config")
    except Exception:  # noqa: BLE001
        fcfg = None
    if fcfg is not None:
        try:
            rcfg = fcfg.load_repo_fleet_config(cwd)
            repo_lead_host = str(rcfg.get("lead_host") or "auto")
            repo_memory_class = rcfg.get("memory_class", "normal")
        except fcfg.FleetConfigError as exc:
            raise EnsureError(f"invalid .ade/fleet.toml in {cwd}: {exc}") from None
        except Exception:  # noqa: BLE001
            pass
        if allowed_hosts is None and not explicit_host:
            try:
                cfg = fcfg.load_fleet_config()
                detected = cfg.detect_local_host()
                if detected:
                    local_host = detected
            except Exception:  # noqa: BLE001
                pass

    if repo_lead_host == "local":
        return local_host, local_sid, False

    if fleet_host_selector is not None:
        thost, tsrv = fleet_host_selector(repo, cwd)
        same_host = (normalize_host(thost) if allowed_hosts is not None else thost) == local_host
        return thost, tsrv, bool(tsrv and tsrv != local_sid and not same_host)

    try:
        frouter = _load_sibling("ade_fleet_router")
        snap = frouter.load_fleet_snapshot()
        if snap.get("settings", {}).get("enabled"):
            if allowed_hosts is not None:
                snap = {**snap, "hosts": {name: cfg for name, cfg in snap["hosts"].items()
                                          if name in allowed_hosts}}
            if provider_hint:
                cands = [
                    {
                        "service": provider_hint,
                        "provider": provider_hint,
                        "model": model_hint or "",
                        "rank": 1,
                    }
                ]
            else:
                cands = [
                    {"service": "claude", "provider": "claude", "model": "", "rank": 1},
                    {"service": "codex", "provider": "codex", "model": "", "rank": 2},
                    {"service": "antigravity", "provider": "antigravity", "model": "", "rank": 3},
                ]
            caller = local_host if local_host != "local" else None
            online_ids = frouter.read_online_server_ids()
            repo_cfg = frouter.load_repo_constraints(Path(cwd))
            req_os = repo_cfg.get("worker_os") if isinstance(repo_cfg.get("worker_os"), str) else None
            req_caps = (
                [str(x) for x in repo_cfg["required_capabilities"]]
                if isinstance(repo_cfg.get("required_capabilities"), list)
                else None
            )
            hp = frouter.select_host_for_slice(
                kind="lead",
                mem=repo_memory_class,
                ranked_candidates=cands,
                snapshot=snap,
                caller_host=caller,
                requested_host="auto",
                requested_os=req_os,
                required_caps=req_caps,
                online_server_ids=online_ids,
                repo_name=repo,
            )
            chosen_name = getattr(hp, "target_host", None)
            chosen_srv = getattr(hp, "target_server_id", None)
            if isinstance(chosen_name, str) and chosen_name and isinstance(chosen_srv, str) and chosen_srv:
                is_rem = bool(getattr(hp, "is_remote", False) and chosen_srv != local_sid and chosen_name != local_host)
                return chosen_name, chosen_srv, is_rem
    except Exception:  # noqa: BLE001
        pass
    return local_host, local_sid, False


def _probe_fleet_lead_client(
    clean: str,
    *,
    explicit_client: Any,
    env: Mapping[str, str],
    home: Path,
) -> tuple[Any, tuple[int, dict[str, Any] | None, str | None] | None]:
    """Return `(client, initial_get_tuple)` when `ADE_FLEET_LEADS_V1` is active/provisioned or configured-but-unreachable.

    Confirmed non-provisioning (`fleet_leads_not_provisioned`, `UNKNOWN_COMMAND`, `FLEET_NOT_PROVISIONED`) or an
    unconfigured local host returns `(None, None)` so legacy single-host flows keep working; transport/socket
    failures on a configured coordination host fail closed by returning `(client, (0, None, err))`.
    """
    if explicit_client is not None:
        return explicit_client, explicit_client.get_lead(clean)
    if (env.get("ADE_FLEET_DISABLE_LEADS") or "").strip() == "1":
        return None, None
    eff_home = Path(env["HOME"]).expanduser() if env.get("HOME") else Path.home()
    explicit_sock = (env.get("ADE_FLEET_COORD_SOCK") or "").strip()
    explicit_cfg = (env.get("ADE_COORD_CONFIG") or "").strip()
    marker = Path(env.get("ADE_COORD_ENROLLMENT_MARKER") or str(eff_home / ".local/state/ade-coord/enrollment.json"))
    default_sock = eff_home / ".local/state/ade-coord/coord.sock"
    configured = bool(explicit_sock or explicit_cfg or marker.is_file() or default_sock.exists())
    if not configured:
        return None, None
    try:
        fleads = _load_sibling("ade_fleet_leads")
        client = fleads.CoordFleetLeadClient(environ=dict(env), home=eff_home, timeout_s=2.0)
        seq, rec, err = client.get_lead(clean)
    except Exception as exc:  # noqa: BLE001
        return object(), (0, None, f"fleet_authority_error:{type(exc).__name__}")
    if err == "fleet_leads_not_provisioned":
        return None, None
    if isinstance(err, str) and err.startswith(("coord_error:UNKNOWN_COMMAND", "coord_error:FLEET_NOT_PROVISIONED", "coord_error:UNSUPPORTED")):
        return None, None
    # Transport/socket outage on a configured coordination host MUST fail closed (never bypass fleet CAS).
    return client, (seq, rec, err)


def ensure_repo_lead(
    repo: str,
    *,
    inspect: Callable[[str], dict[str, Any]],
    list_agents: Callable[[], list[dict[str, Any]]],
    list_workspaces: Callable[[], list[dict[str, Any]]] | None = None,
    plan: Callable[..., list[str]] | None = None,
    launch: Callable[..., str] | None = None,
    cwd: str | None = None,
    dry_run: bool = False,
    lock_timeout: float | None = 300.0,
    paseo: str = "paseo",
    state_dir: Path | None = None,
    repo_leads_dir: Path | None = None,
    home: Path | None = None,
    ws_state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    fleet_lead_client: Any = None,
    fleet_host_selector: Callable[..., tuple[str, str]] | None = None,
    fleet_inspect_owner: Callable[[dict[str, Any]], str] | None = None,
    fleet_activate: Callable[..., None] | None = None,
    fleet_archive: Callable[..., bool] | None = None,
    fleet_now_ms: Callable[[], int] | None = None,
    identify: Callable[..., bool] | None = None,
    host_resolver: Callable[[Mapping[str, str]], str | None] | None = None,
    workspace_id: str | None = None,
    tab_title: str | None = None,
    brief_builder: Callable[[str, str, str | None, str], str] | None = None,
    owner_inspect: Callable[[str, str | None], dict[str, Any]] | None = None,
    coord_takeover: Callable[..., list[dict[str, Any]]] | None = None,
    enrolled_hold_fn: Callable[..., str | None] | None = None,
    fleet: Any | None = None,
) -> dict[str, Any]:
    """Open and record a fresh top-level lead of `repo` whenever it has no live lead (dead, archived, gone, or none ever).

    Universal host launch policy (operator 2026-12-13 + lead ruling 2026-12-21):
    - On hosts in `[lead_launch].hosts` (`bigmac`): opens a Hermes lead (`[lead_launch]`).
    - On any other host (e.g. `vps-hub`, `mac`) when opening on this host's checkout: opens the sanctioned non-Hermes
      `[lead_launch.fallback]` (default: Pi `anthropic/claude-opus-5-5`, thinking `high`, no `--mode`) and logs
      `launch_choice` in the result JSON. Hermes leads remain strictly refused off `[lead_launch].hosts`.

    Stale coordination enrollments (lead ruling 2026-12-21): when `ade-coord` names an enrolled owner with a known host/server,
    `owner_inspect` verifies it live on its own host; if `archived` or `gone`, the enrollment is treated as stale and taken
    over through `ade-coord` (`role transition -> draining` + `role recover-transfer`) after the new lead opens. Fails closed
    whenever the authority or the owner's host cannot be read.

    Everything runs under the per-repo lock that `finish`, `link` and `set` share, so two callers never open two leads: the
    second waits, re-reads the record the first wrote and gets `status: live`. Dead means closed, archived or gone in Paseo
    (never judged from the record alone), and no live candidate lead of the repo exists. Returns `status: opened` (with `lead`),
    `dry-run`, `live` (a live lead exists: use it), `candidate` (unrecorded live lead(s): record one with `set`), or `enrolled`
    (the coordination authority holds the lead on a live/unarchived owner); raises EnsureError when Paseo, the planner or the
    launch cannot answer. Never sends a message to a dead/predecessor agent and never un-archives anything."""
    clean = validate_repo(repo)
    plan = plan if plan is not None else plan_lead_launch  # looked up at call time, so a test can replace the module's launchers
    launch = launch if launch is not None else launch_top_level_lead
    e = _env(env)
    sdir = state_dir if state_dir is not None else succ.default_state_dir(e)
    phome = home if home is not None else succ.default_home(e)
    rdir = repo_leads_dir if repo_leads_dir is not None else default_repo_leads_dir(sdir, e)
    local_sid = _resolve_local_server_id(e, phome)
    eff_owner_inspect = (
        owner_inspect
        if owner_inspect is not None
        else _make_owner_inspect(inspect, local_sid, fleet=fleet, paseo=paseo, env=e)
    )
    stale_enrollments: list[dict[str, Any]] = []

    def resolve_host() -> str | None:
        return normalize_host(host_resolver(e)) if host_resolver is not None else local_host_name()

    def held_refusal(dead: str | None, st: str, src: Any, extra_ids: tuple[str, ...] = ()) -> dict[str, Any] | None:
        """A refusal result when the coordination authority holds `dead` or the repo's role (see `enrolled_hold`); EnsureError when
        it cannot be read."""
        try:
            if enrolled_hold_fn is not None:
                why = enrolled_hold_fn(dead, st, clean, inspect, extra_ids=extra_ids)
            else:
                why = enrolled_hold(
                    dead,
                    st,
                    clean,
                    inspect,
                    extra_ids=extra_ids,
                    owner_inspect=eff_owner_inspect,
                    local_server_id=local_sid,
                    stale_out=stale_enrollments,
                )
        except Exception as exc:  # noqa: BLE001 - fail closed: a configured authority that cannot answer is never "not enrolled"
            code = f" {exc}" if type(exc).__name__ == "CoordinationError" and re.fullmatch(r"[A-Z][A-Z_]+", str(exc)) else ""
            raise EnsureError(f"cannot read the coordination authority for {dead or clean} ({type(exc).__name__}{code}); refusing to "
                              f"open a lead on a guess (`{ENSURE_BIN} set {clean} <full id>` records a lead without opening one)") from None
        if why is None:
            return None
        lead = f"recorded lead {dead[:7]} ({dead}) reads {st} on this Paseo, but " if dead else "has no recorded lead here, but "
        return {"status": "enrolled", "repo": clean, "lead": dead, "state": st, "source": src,
                "message": f"{clean}'s {lead}{why}; nothing opened (a second lead would sit beside the owner). Message or resume "
                           "the owner (on its host when it is not on this Paseo)."}

    def tell_identity(new_id: str, flags: list[str], remote_sel: str | None) -> bool | None:
        """After the lead is recorded (fleet path: committed and activated), queue it its own agent id; `None` when not due."""
        if not is_hermes_provider(_flags_provider(flags)):
            return None
        fn = identify if identify is not None else (send_lead_identity if launch is _REAL_LAUNCH else None)
        return None if fn is None else bool(fn(new_id, paseo=paseo, remote_host=remote_sel, env=e))

    def do_coord_takeover(new_id: str, host_name: str | None, server_id: str | None) -> list[dict[str, Any]] | None:
        if not stale_enrollments:
            return None
        takeover_fn = coord_takeover if coord_takeover is not None else takeover_stale_enrollments
        return takeover_fn(
            list(stale_enrollments),
            new_agent_id=new_id,
            new_host=host_name or local_host_name() or "unknown",
            new_server_id=server_id or local_sid or "local",
        )

    def decide() -> tuple[dict[str, Any] | None, str | None, str, str]:
        """`(refusal, dead_id, state, cwd)`: a refusal result, or what to replace and where to open the new lead."""
        stale_enrollments.clear()
        try:
            agents = list_agents()
        except Exception as exc:  # noqa: BLE001
            raise EnsureError(f"paseo cannot list agents ({type(exc).__name__}); refusing to open a lead on a guess") from None
        rec = read_repo_lead(clean, repo_leads_dir=rdir, state_dir=sdir, home=phome, env=e)
        if rec is None:
            raw_rec = _read_regular_json(repo_record_path(clean, repo_leads_dir=rdir, state_dir=sdir, env=e))
            if (isinstance(raw_rec, dict) and raw_rec.get("kind") == "repo-lead" and raw_rec.get("repo") == clean
                    and isinstance(raw_rec.get("lead"), str) and UUID_RE.fullmatch(raw_rec["lead"])
                    and isinstance(raw_rec.get("home"), str) and os.path.isabs(raw_rec["home"])):
                try:
                    other_home = Path(raw_rec["home"]).resolve() != Path(phome).resolve()
                except (OSError, RuntimeError, ValueError):
                    raise EnsureError(
                        f"repo lead record for {clean} has an unresolvable Paseo home; "
                        "refusing to overwrite it (pass --repo-leads-dir to use a separate store)"
                    ) from None
                if other_home:
                    raise EnsureError(
                        f"repo lead record for {clean} belongs to another Paseo home ({raw_rec['home']}); "
                        "refusing to overwrite it (pass --repo-leads-dir to use a separate store)"
                    )
        try:
            res = resolve_repo_lead(clean, inspect=inspect, list_agents=lambda: agents, list_workspaces=list_workspaces,
                                    state_dir=sdir, repo_leads_dir=rdir, home=phome, ws_state_dir=ws_state_dir, env=e,
                                    include_role_records=False)
        except Exception as exc:  # noqa: BLE001
            if type(exc).__name__ == "CoordinationError":
                rec_id = rec["lead"] if rec else None
                rec_st = probe_state(inspect, rec_id)[0] if rec_id else "none"
                held = held_refusal(rec_id, rec_st, "record" if rec_id else "none")
                if held is not None:
                    return held, None, "enrolled", ""
                code = f" {exc}" if re.fullmatch(r"[A-Z][A-Z_]+", str(exc)) else ""
                raise EnsureError(f"cannot read the coordination authority for {rec_id or clean} (CoordinationError{code}); refusing to "
                                  f"open a lead on a guess (`{ENSURE_BIN} set {clean} <full id>` records a lead without opening one)") from None
            raise
        src = res.get("source")
        if src == "error":
            raise EnsureError(f"lead succession is inconsistent ({res.get('reason')}); ask the operator")
        if src == "record-unconfirmed":
            raise EnsureError("paseo cannot confirm the recorded lead; refusing to open a lead on a guess")
        dead_id: str | None = None
        state = "none"
        rec_extra = (rec["lead"],) if rec and isinstance(rec.get("lead"), str) else ()
        if res.get("verified") and res.get("lead"):
            st, _ = probe_state(inspect, res["lead"])
            if st in ("closed", "error"):
                dead_id, state = res["lead"], st
                held = held_refusal(dead_id, st, src, extra_ids=rec_extra)
                if held is not None:
                    return held, None, "enrolled", ""
                cands = discover_live_candidates(clean, list_agents=lambda: agents, list_workspaces=list_workspaces,
                                                 ws_state_dir=ws_state_dir, env=e, exclude={dead_id})
                if cands:
                    ids = ", ".join(f"{c['id'][:7]} ({c['id']})" for c in cands[:5])
                    return {"status": "candidate", "repo": clean, "lead": cands[0]["id"] if len(cands) == 1 else None,
                            "candidates": cands, "source": f"fallback:{cands[0]['reason']}" if len(cands) == 1 else "ambiguous",
                            "message": (f"{clean} has live unrecorded lead candidate(s): {ids}; nothing opened. If one is the lead, record "
                                        f"it: `{ENSURE_BIN} set {clean} <full id>`")}, None, "candidate", ""
            elif st == "live":
                return {"status": "live", "repo": clean, "lead": res["lead"], "state": "live", "source": src,
                        "message": f"{clean} already has a live lead {res['lead'][:7]} ({res['lead']}); nothing opened"}, None, st, ""
            else:
                raise EnsureError(f"cannot tell whether {res['lead']} is live (state {st}); refusing to open a lead on a guess")
        elif res.get("lead") or res.get("candidates"):
            cands = res.get("candidates") or [{"id": res["lead"]}]
            ids = ", ".join(f"{c['id'][:7]} ({c['id']})" for c in cands[:5])
            return {"status": "candidate", "repo": clean, "lead": res.get("lead"), "candidates": cands, "source": src,
                    "message": (f"{clean} has live unrecorded lead candidate(s): {ids}; nothing opened. If one is the lead, record "
                                f"it: `{ENSURE_BIN} set {clean} <full id>`")}, None, "candidate", ""
        else:
            stale = res.get("stale_record") or (rec["lead"] if rec else None)
            if stale:
                st, _ = probe_state(inspect, stale)
                if st in ("live", "unknown"):
                    raise EnsureError(f"cannot confirm that {stale} is dead (state {st}); refusing to open a lead")
                dead_id, state = stale, st
                held = held_refusal(dead_id, st, src, extra_ids=rec_extra)
                if held is not None:
                    return held, None, "enrolled", ""
        if dead_id is None:  # no recorded lead at all: the repo's own role may still be active and owned elsewhere
            held = held_refusal(None, "none", src)
            if held is not None:
                return held, None, "enrolled", ""
        # Never open beside a lead #1315's own death test still sees: `assess_repo_lead` and `finish` count a live agent behind a
        # handoff hop of ANY status or age (archive-unknown, started, an old acknowledged), and `live_rivals_in_repo` counts a
        # live top-level agent of the repo with no lead label. Same walk, same rivals, so `ensure` and `finish` never disagree.
        if dead_id is not None:
            recorded_id = rec["lead"] if rec else dead_id
            problem, _tails = walk_handoff_successors(recorded_id, dead_id, inspect=inspect, state_dir=sdir, home=phome)
            if problem is not None:
                if problem.get("state") == "live":
                    succ_id = problem["resolved"]
                    return {"status": "live", "repo": clean, "lead": succ_id, "state": "live", "source": "handoff-successor",
                            "message": (f"{clean}'s recorded lead {dead_id[:7]} is {state}, but its handoff successor {succ_id[:7]} "
                                        f"({succ_id}) is live ({problem['reason']}); nothing opened. Use it, or record it: "
                                        f"`{ENSURE_BIN} set {clean} {succ_id}`")}, None, "live", ""
                raise EnsureError(f"cannot prove {dead_id} has no live successor ({problem.get('reason')}); refusing to open a lead on a guess")
        # `ensure` keeps its rule that a closed or errored agent is dead (it cannot be a lead to use), so such rows are not rivals
        running = [r for r in agents if not (isinstance(r, Mapping) and str(r.get("status") or r.get("Status") or "").lower() in ("closed", "error"))]
        rivals = live_rivals_in_repo(clean, running, exclude={dead_id} if dead_id else ())
        if rivals:
            ids = ", ".join(f"{r[:7]} ({r})" for r in rivals[:5])
            return {"status": "candidate", "repo": clean, "lead": None, "source": "live-rival",
                    "candidates": [{"id": r, "reason": "live agent of the repo"} for r in rivals],
                    "message": (f"{clean} has live agent(s) of its own that would sit beside a new lead: {ids}; nothing opened. If one "
                                f"is the lead, record it: `{ENSURE_BIN} set {clean} <full id>`")}, None, "candidate", ""
        where = _lead_cwd(clean, cwd, rec, e)
        return None, dead_id, state, where

    def open_one(dead_id: str | None, state: str, where: str) -> dict[str, Any]:
        hint = dead_id if (dead_id and UUID_RE.fullmatch(dead_id)) else (e.get("PASEO_AGENT_ID") or NIL_UUID)
        fclient, fprobe = _probe_fleet_lead_client(clean, explicit_client=fleet_lead_client, env=e, home=phome)
        if fclient is not None:
            # Read-only check before planning. begin_lead_create re-reads authority before any write.
            _seq, cur_rec, f_err = fprobe if fprobe is not None else fclient.get_lead(clean)
            if f_err is not None:
                raise EnsureError(f"fleet lead authority unavailable for {clean} ({f_err}); refusing to bypass fleet CAS")
            cur_rec = cur_rec if isinstance(cur_rec, dict) else {}
            fleads = _load_sibling("ade_fleet_leads")
            fleet_local_sid = _local_server_id_for_lead(e, phome)
            inspect_owner = (
                fleet_inspect_owner
                if fleet_inspect_owner is not None
                else _fleet_inspect_owner_fn(paseo=paseo, local_server_id=fleet_local_sid, local_inspect=inspect, env=e)
            )
            now_fn = fleet_now_ms if fleet_now_ms is not None else (lambda: int(time.time() * 1000))

            def fleet_live(owner: dict[str, Any], epoch: int | None, source: str = "fleet-leads") -> dict[str, Any]:
                aid = owner["agent_id"]
                return {
                    "status": "live",
                    "repo": clean,
                    "lead": aid,
                    "host": owner.get("host"),
                    "server_id": owner.get("server_id"),
                    "epoch": epoch,
                    "source": source,
                    "message": f"{clean} already has a live fleet lead {aid[:7]} ({aid}) on {owner.get('host')}; nothing opened",
                }

            f_state = cur_rec.get("state")
            cand = cur_rec["candidate"] if isinstance(cur_rec.get("candidate"), dict) else {}
            fence_dl = int(cand.get("fence_deadline_ms") or 0)
            if f_state in ("creating", "transferring") and now_fn() < fence_dl:
                return {
                    "status": "in_progress",
                    "repo": clean,
                    "state": f_state,
                    "epoch": cur_rec.get("epoch"),
                    "fence_deadline_ms": fence_dl,
                    "message": f"{clean} lead {f_state} already in progress (epoch {cur_rec.get('epoch')}); nothing opened",
                }
            owner = cur_rec.get("owner")
            if isinstance(owner, dict) and (f_state == "active" or (dry_run and f_state == "transferring")):
                ost = inspect_owner(owner)
                if ost == "live":
                    return fleet_live(owner, cur_rec.get("epoch"))
                if ost != "absent":
                    if dry_run:
                        raise EnsureError(f"fleet lead owner server unreachable ({ost}); failing closed")
                    raise EnsureError(f"fleet lead creation fenced (owner_unreachable): "
                                      f"owner server inspection returned {ost!r}; failing closed")

            try:
                if plan is _REAL_PLAN:
                    allowed = load_lead_hosts(e)
                    local_host = resolve_host()
                    t_host, t_srv, is_remote = _select_fleet_lead_host(
                        clean, where, env=e, home=phome, fleet_host_selector=fleet_host_selector,
                        provider_hint=HERMES_PROVIDER, allowed_hosts=allowed, resolved_local_host=local_host,
                    )
                    if is_remote and normalize_host(t_host) not in allowed and local_host in allowed:
                        t_host, t_srv, is_remote = local_host, fleet_local_sid, False
                    eff_target = t_host if is_remote else local_host
                    flags, launch_choice = plan_lead_launch_with_choice(
                        clean, cwd=where, lead_hint=hint, target_host=eff_target, env=e,
                    )
                    if not is_remote and local_host:
                        t_host = local_host
                else:
                    flags = plan(clean, cwd=where, lead_hint=hint, env=e)
                    provider = _flags_provider(flags)
                    hermes = is_hermes_provider(provider)
                    allowed = load_lead_hosts(e) if hermes else None
                    local_host = resolve_host() if hermes else None
                    t_host, t_srv, is_remote = _select_fleet_lead_host(
                        clean, where, env=e, home=phome, fleet_host_selector=fleet_host_selector,
                        provider_hint=HERMES_PROVIDER if hermes else None,
                        allowed_hosts=allowed, resolved_local_host=local_host,
                    )
                    if allowed is not None:
                        if is_remote and normalize_host(t_host) not in allowed and local_host in allowed:
                            t_host, t_srv, is_remote = local_host, fleet_local_sid, False
                        _check_hermes_target(t_host if is_remote else local_host, allowed)
                        if not is_remote:  # record the same OS hostname used to authorize the local launch
                            t_host = local_host
                    launch_choice = {
                        "policy": "custom",
                        "provider": provider,
                        "target_host": t_host if is_remote else (local_host or t_host),
                        "reason": "caller-supplied launch planner",
                    }
            except EnsureError:
                # A live predecessor still covers an expired transfer even when this caller cannot launch.
                # When launch is allowed, begin_lead_create retains the fenced rollback to that predecessor.
                if not dry_run and f_state == "transferring" and isinstance(owner, dict) and inspect_owner(owner) == "live":
                    return fleet_live(owner, cur_rec.get("epoch"))
                raise
            if dry_run:
                return {
                    "repo": clean,
                    "predecessor": dead_id,
                    "predecessor_state": state,
                    "cwd": where,
                    "flags": flags,
                    "launch_choice": launch_choice,
                    **({"stale_enrollments": list(stale_enrollments)} if stale_enrollments else {}),
                    "status": "dry-run",
                    "target_host": t_host,
                    "target_server_id": t_srv,
                    "fleet_lead": True,
                    "message": f"would open a fresh {clean} fleet lead on {t_host} ({t_srv}) in {where} [{launch_choice['policy']}:{launch_choice['provider']}]",
                }

            attempt_id = f"ens-{uuid.uuid4().hex[:12]}"
            begin_res = fleads.begin_lead_create(
                fclient,
                clean,
                attempt_id=attempt_id,
                target_host=t_host,
                target_server_id=t_srv,
                inspect_owner_fn=inspect_owner,
                now_ms=now_fn(),
            )
            bstatus = begin_res.get("status")
            if bstatus in ("already_active", "rolled_back"):
                source = "fleet-leads" if bstatus == "already_active" else "fleet-leads-rollback"
                return fleet_live(begin_res["owner"], begin_res.get("epoch"), source)
            if bstatus == "in_progress":
                return {
                    "status": "in_progress",
                    "repo": clean,
                    "state": begin_res.get("state"),
                    "epoch": begin_res.get("epoch"),
                    "fence_deadline_ms": begin_res.get("fence_deadline_ms"),
                    "message": f"{clean} lead {begin_res.get('state')} already in progress (epoch {begin_res.get('epoch')}); nothing opened",
                }
            if bstatus != "creating":
                raise EnsureError(
                    f"fleet lead creation fenced ({bstatus}): {begin_res.get('error') or 'CAS conflict or unreachable owner'}"
                )

            brief_fn = brief_builder if brief_builder is not None else lead_brief
            brief = brief_fn(clean, where, dead_id, state)
            out: dict[str, Any] = {
                "repo": clean,
                "predecessor": dead_id,
                "predecessor_state": state,
                "cwd": where,
                "flags": flags,
                "launch_choice": launch_choice,
                **({"stale_enrollments": list(stale_enrollments)} if stale_enrollments else {}),
            }
            standby = standby_lead_brief(clean, where, attempt_id)
            remote_sel = t_srv if is_remote else None
            if launch is _REAL_LAUNCH:
                new_id = launch_top_level_lead(
                    clean,
                    cwd=where,
                    flags=flags,
                    brief=standby,
                    predecessor=dead_id,
                    paseo=paseo,
                    env=e,
                    remote_host=remote_sel,
                    creating_attempt=attempt_id,
                    headless=True,
                    workspace_id=workspace_id if not is_remote else None,
                    tab_title=tab_title,
                )
            else:
                new_id = launch(clean, cwd=where, flags=flags, brief=standby, predecessor=dead_id, paseo=paseo, env=e)

            commit_res = fleads.commit_lead_create(
                fclient,
                clean,
                expected_seq=begin_res["seq"],
                epoch=begin_res["epoch"],
                attempt_id=attempt_id,
                host=t_host,
                server_id=t_srv,
                agent_id=new_id,
                predecessor=begin_res["record"].get("predecessor"),
                now_ms=now_fn(),
            )
            if commit_res.get("status") != "active":
                arch_fn = fleet_archive if fleet_archive is not None else archive_orphan_standby
                arch_fn(new_id, paseo=paseo, remote_host=remote_sel, env=e)
                raise EnsureError(
                    f"standby lead creation CAS aborted ({commit_res.get('status')}:{commit_res.get('reason') or 'conflict'}); "
                    f"archived orphan standby {new_id}"
                )
            act_fn = fleet_activate if fleet_activate is not None else activate_standby_lead
            act_fn(new_id, brief, paseo=paseo, remote_host=remote_sel, env=e)
            if not is_remote:
                try:
                    _write_repo_lead_unlocked(
                        clean,
                        new_id,
                        source="auto-open",
                        predecessor=dead_id if dead_id and UUID_RE.fullmatch(dead_id) else None,
                        cwd=where,
                        repo_leads_dir=rdir,
                        state_dir=sdir,
                        home=phome,
                        env=e,
                    )
                except OSError as exc:
                    raise EnsureError(f"opened lead {new_id} but could not record it ({exc}); run `{ENSURE_BIN} set {clean} {new_id}`") from None
            takeover_res = do_coord_takeover(new_id, t_host, t_srv)
            return {
                **out,
                "status": "opened",
                "identity_message": tell_identity(new_id, flags, remote_sel),
                **({"coord_takeover": takeover_res} if takeover_res is not None else {}),
                "lead": new_id,
                "host": t_host,
                "server_id": t_srv,
                "epoch": begin_res["epoch"],
                "fleet_lead": True,
                "message": f"opened a fresh {clean} fleet lead {new_id[:7]} ({new_id}) on {t_host} (epoch {begin_res['epoch']})",
            }

        local_host = resolve_host()
        if plan is _REAL_PLAN:
            flags, launch_choice = plan_lead_launch_with_choice(
                clean, cwd=where, lead_hint=hint, target_host=local_host, env=e,
            )
        else:
            flags = plan(clean, cwd=where, lead_hint=hint, env=e)
            provider = _flags_provider(flags)
            if is_hermes_provider(provider):
                check_hermes_host(provider, local_host, env=e)
            launch_choice = {
                "policy": "custom",
                "provider": provider,
                "target_host": local_host,
                "reason": "caller-supplied launch planner",
            }
        brief_fn = brief_builder if brief_builder is not None else lead_brief
        brief = brief_fn(clean, where, dead_id, state)
        out = {
            "repo": clean,
            "predecessor": dead_id,
            "predecessor_state": state,
            "cwd": where,
            "flags": flags,
            "launch_choice": launch_choice,
            **({"stale_enrollments": list(stale_enrollments)} if stale_enrollments else {}),
        }
        if dry_run:
            return {
                **out,
                "status": "dry-run",
                "message": (
                    f"would open a fresh {clean} lead in {where} [{launch_choice['policy']}:{launch_choice['provider']}] "
                    f"with: paseo run {' '.join(shlex.quote(f) for f in flags)}"
                ),
            }
        if launch is _REAL_LAUNCH:
            new_id = launch_top_level_lead(
                clean,
                cwd=where,
                flags=flags,
                brief=brief,
                predecessor=dead_id,
                paseo=paseo,
                env=e,
                workspace_id=workspace_id,
                tab_title=tab_title,
            )
        else:
            new_id = launch(clean, cwd=where, flags=flags, brief=brief, predecessor=dead_id, paseo=paseo, env=e)
        try:
            _write_repo_lead_unlocked(clean, new_id, source="auto-open", predecessor=dead_id if dead_id and UUID_RE.fullmatch(dead_id) else None,
                                      cwd=where, repo_leads_dir=rdir, state_dir=sdir, home=phome, env=e)
        except OSError as exc:
            raise EnsureError(f"opened lead {new_id} but could not record it ({exc}); run `{ENSURE_BIN} set {clean} {new_id}`") from None
        takeover_res = do_coord_takeover(new_id, local_host, local_sid)
        return {
            **out,
            "status": "opened",
            "lead": new_id,
            "identity_message": tell_identity(new_id, flags, None),
            **({"coord_takeover": takeover_res} if takeover_res is not None else {}),
            "message": f"opened a fresh {clean} lead {new_id[:7]} ({new_id}), replacing "
                       f"{(dead_id[:7] + ' (' + state + ')') if dead_id else 'none on record'}",
        }

    if dry_run:
        refusal, dead_id, state, where = decide()
        return refusal if refusal is not None else open_one(dead_id, state, where)
    with _repo_lead_lock(clean, repo_leads_dir=rdir, state_dir=sdir, env=e, timeout=lock_timeout):
        refusal, dead_id, state, where = decide()  # re-checked under the lock: the loser of a race lands in `live` here
        return refusal if refusal is not None else open_one(dead_id, state, where)


def _lead_cwd(repo: str, cwd: str | None, rec: Mapping[str, Any] | None, env: Mapping[str, str]) -> str:
    """The repo's primary checkout: `--cwd`, else `~/src/<repo>`, else the recorded lead's cwd resolved to its primary checkout."""
    cands: list[str] = []
    if cwd:
        cands.append(os.path.expanduser(cwd))
    else:
        home = env.get("HOME") or str(Path.home())
        cands.append(str(Path(home) / "src" / repo))
        if rec and isinstance(rec.get("cwd"), str) and rec["cwd"]:
            cands.append(ws_names.primary_checkout_of(rec["cwd"]))
    for c in cands:
        if os.path.isabs(c) and os.path.isdir(c):
            return os.path.realpath(c)
    raise EnsureError(f"no checkout of {repo} found (tried {', '.join(cands)}); pass --cwd DIR")


def _format_location(host: Any, server_id: Any) -> str:
    h = _valid_host_label(host)
    raw_s = server_id.strip() if isinstance(server_id, str) and server_id.strip() else None
    s = raw_s if raw_s is not None and SERVER_ID_RE.fullmatch(raw_s) else None
    if h and s and h != s:
        return f" on {h} ({s})"
    if h:
        return f" on {h}"
    if s:
        return f" on {s}"
    return ""


def _format_human(
    res: dict[str, Any],
    stale_state: str = "unknown",
    inspect: Callable[[str], dict[str, Any]] | None = None,
    *,
    owner_inspect: Callable[[str, str | None], dict[str, Any]] | None = None,
    local_server_id: str | None = None,
) -> str:
    repo = res["repo"]
    rec_cwd = (res.get("record") or {}).get("cwd") if isinstance(res.get("record"), Mapping) else None
    rec_cwd = rec_cwd if isinstance(rec_cwd, str) and rec_cwd.strip() else None
    stale = f" (stale record: {res['stale_record']})" if res.get("stale_record") else ""
    unavail_list = res.get("unavailable_servers")
    unavail = (
        f" (unreachable hosts: {', '.join(unavail_list)})"
        if isinstance(unavail_list, list) and unavail_list
        else ""
    )
    extra = f" (reason: {res['reason']})" if res.get("reason") else ""
    if res.get("lead"):
        desig = format_designation(
            res["lead"],
            workspace_id=res.get("workspace_id"),
            window=res.get("window"),
            tab=res.get("tab"),
        )
        tag = "verified" if res.get("verified") else f"unverified ({res.get('source')})"
        loc = _format_location(res.get("host"), res.get("server_id"))
        suffix = f"{stale}{unavail}"
        if not res.get("verified") and extra:
            suffix += extra
        text = f"{repo}: {desig}{loc} [{tag}]{suffix}"
        if res.get("verified") and res.get("state") in ("closed", "error"):
            text += "\n  " + dead_lead_text(
                repo, res["lead"], res["state"], inspect,
                cwd=rec_cwd, owner_inspect=owner_inspect, local_server_id=local_server_id,
            )
        return text
    cands = res.get("candidates") or []
    if cands:
        lines = [f"{repo}: ambiguous ({len(cands)} unverified live candidates){stale}{unavail}:"]
        for c in cands:
            loc = _format_location(c.get("host"), c.get("server_id"))
            lines.append("  " + format_designation(
                c["id"], workspace_id=c.get("workspace_id"), window=c.get("window"), tab=c.get("tab")
            ) + f"{loc} [{c['reason']}]")
        return "\n".join(lines)
    text = f"{repo}: no live lead found{stale}{unavail}{extra}"
    if res.get("source") == "none":
        hold = _hold_for_hint(
            res.get("stale_record"), stale_state, repo, inspect,
            owner_inspect=owner_inspect, local_server_id=local_server_id,
        )
        text += (f"\n  No live {repo} lead here, but {hold}: `ensure` does not apply." if hold else
                 f"\n  No live {repo} lead: open and record a fresh one with `{ensure_command(repo, cwd=rec_cwd)}`")
    return text


_GLOBAL_VALUE_OPTS = frozenset(("--state-dir", "--repo-leads-dir", "--paseo-home", "--paseo"))


def _insert_default_get(argv: list[str]) -> list[str]:
    """Allow shorthand `ade-lead-of [global opts] REPO [get opts]` alongside explicit `get`/`set`/`list`/`ensure`."""
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok in ("-h", "--help"):
            return argv
        if tok in _GLOBAL_VALUE_OPTS:
            idx += 2
            continue
        if any(tok.startswith(opt + "=") for opt in _GLOBAL_VALUE_OPTS):
            idx += 1
            continue
        if tok.startswith("-"):
            return argv
        if tok not in ("get", "set", "list", "ensure", "check"):
            return [*argv[:idx], "get", *argv[idx:]]
        return argv
    return argv


def main(argv: list[str] | None = None) -> int:
    raw = _insert_default_get(list(sys.argv[1:] if argv is None else argv))
    p = argparse.ArgumentParser(prog="ade-lead-of", description=__doc__)
    p.add_argument("--state-dir", type=Path, default=None)
    p.add_argument("--repo-leads-dir", type=Path, default=None)
    p.add_argument("--paseo-home", type=Path, default=None)
    p.add_argument("--paseo", default="paseo")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("get", help="look up the current lead of REPO")
    g.add_argument("repo")
    g.add_argument("--json", action="store_true")
    g.add_argument("--allow-unverified", action="store_true",
                   help="exit 0 on a single unverified fallback candidate (default exits 3)")

    s = sub.add_parser("set", help="record AGENT_ID as the lead of REPO")
    s.add_argument("repo")
    s.add_argument("agent_id")
    s.add_argument("--cwd", default=None)
    s.add_argument("--offline", action="store_true", help="skip live Paseo liveness verification")
    s.add_argument("--json", action="store_true")

    ls_p = sub.add_parser("list", help="list all recorded repo leads")
    ls_p.add_argument("--json", action="store_true")
    ls_p.add_argument("--check", action="store_true",
                      help="also read each recorded lead's live state from Paseo (live, closed, archived, gone) and name the command for a dead one")

    en = sub.add_parser("ensure", help="open and record a fresh lead of REPO when it has no live lead (dead, archived, gone, or none ever)")
    en.add_argument("repo")
    en.add_argument("--cwd", default=None, help="the repo's primary checkout (default ~/src/REPO)")
    en.add_argument("--dry-run", action="store_true", help="decide and route, but launch and record nothing")
    en.add_argument("--json", action="store_true")

    ck = sub.add_parser("check", help="read-only: flag recorded repo leads that are archived with no live successor")
    ck.add_argument("repo", nargs="*", help="limit to these repos (default: every recorded repo lead)")
    ck.add_argument("--json", action="store_true")
    ck.add_argument("--notify", action="store_true",
                    help="hermes-ping each real stale record once (archived lead AND a live lead the record does not name; never missing or idle repos); exit 0 unless a ping or the ledger failed (for ade-agent-sweep)")
    ck.add_argument("--dry-run", action="store_true", help="with --notify: print the pings, send and record nothing")
    ck.add_argument("--hermes-ping", type=Path, default=Path.home() / ".local" / "bin" / "hermes-ping")

    args = p.parse_args(raw)
    sdir = args.state_dir or succ.default_state_dir()
    phome = args.paseo_home or succ.default_home()
    cli_env = {**os.environ, "PASEO_HOME": str(phome)} if args.paseo_home is not None else os.environ
    rdir = args.repo_leads_dir or default_repo_leads_dir(sdir, env=cli_env)

    if args.cmd == "list":
        rows = list_repo_leads(repo_leads_dir=rdir, state_dir=sdir, home=phome, env=cli_env)
        if args.check:
            check_inspect = paseo_inspect_fn(args.paseo, env=cli_env)
            local_sid = _resolve_local_server_id(cli_env, phome)
            owner_insp = _make_owner_inspect(check_inspect, local_sid, paseo=args.paseo, env=cli_env)
            for r in rows:
                effective = r["lead"]
                try:
                    effective = succ.effective_lead(r["lead"], sdir, phome)
                    effective = _follow_live_acknowledged(effective, check_inspect, sdir, phome)
                except succ.SuccessionError:
                    r["state"] = "unknown"
                    continue
                except Exception as exc:  # noqa: BLE001
                    if type(exc).__name__ != "CoordinationError":
                        r["state"] = "unknown"
                        continue
                if effective != r["lead"]:
                    r["effective_lead"] = effective
                r["state"] = probe_state(check_inspect, effective)[0]
                if r["state"] in DEAD_STATES:
                    extra = (r["lead"],) if effective != r["lead"] else ()
                    hold = _hold_for_hint(
                        effective, r["state"], r["repo"], check_inspect, extra_ids=extra,
                        owner_inspect=owner_insp, local_server_id=local_sid,
                    )
                    if hold:
                        r["held"] = hold
                    else:
                        r["ensure_command"] = ensure_command(r["repo"], cwd=r.get("cwd"))
        if args.json:
            print(json.dumps(rows, indent=2, sort_keys=True))
        else:
            for r in rows:
                line = f"{r['repo']}\t{r['lead'][:7]} ({r['lead']})\t{r.get('source', '')}\t{r.get('updated_at', '')}"
                if args.check:
                    line += f"\t{r['state']}" + (f"\t{r['ensure_command']}" if r.get("ensure_command") else f"\theld: {r['held']}" if r.get("held") else "")
                print(line)
        return EXIT_OK

    if args.cmd == "ensure":
        try:
            clean = validate_repo(args.repo)
        except ValueError as exc:
            print(f"ade-lead-of: {exc}", file=sys.stderr)
            return EXIT_USAGE
        try:
            out = ensure_repo_lead(
                clean,
                inspect=paseo_inspect_fn(args.paseo, env=cli_env),
                list_agents=paseo_list_agents_fn(args.paseo, env=cli_env),
                list_workspaces=paseo_list_workspaces_fn(args.paseo, env=cli_env),
                cwd=args.cwd, dry_run=args.dry_run, paseo=args.paseo,
                state_dir=sdir, repo_leads_dir=rdir, home=phome, env=cli_env,
            )
        except (EnsureError, OSError) as exc:
            print(f"ade-lead-of: ensure {clean}: {exc}", file=sys.stderr)
            return EXIT_NOT_FOUND
        if args.json:
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            print(out["message"])
        return EXIT_LIVE if out["status"] in ("live", "candidate", "enrolled", "in_progress") else EXIT_OK

    if args.cmd == "check":
        try:
            for name in args.repo:
                validate_repo(name)
        except ValueError as exc:
            print(f"ade-lead-of: {exc}", file=sys.stderr)
            return EXIT_USAGE
        rows = check_repo_leads(
            inspect=paseo_inspect_fn(args.paseo, env=cli_env),
            list_agents=paseo_list_agents_fn(args.paseo, env=cli_env),
            list_workspaces=paseo_list_workspaces_fn(args.paseo, env=cli_env),
            repos=list(args.repo) or None,
            state_dir=sdir, repo_leads_dir=rdir, home=phome, env=cli_env,
        )
        if args.json:
            print(json.dumps(rows, indent=2, sort_keys=True))
        else:
            for row in rows:
                print(_format_check_row(row))
        if args.notify:
            events = _notify_stale(rows, ledger=Path(sdir) / "repo-lead-stale-notices.json",
                                   hermes_ping=args.hermes_ping, dry_run=args.dry_run, full_run=not args.repo)
            for event in events:
                print(f"ade-lead-of: {event}", file=sys.stderr)
            return EXIT_NOT_FOUND if any(e.startswith(("hermes-ping", "no hermes-ping", "notice ledger")) for e in events) else EXIT_OK
        if any(r["state"] in ("stale", "missing") for r in rows):
            return EXIT_STALE
        if any(r["state"] in ("unknown", "error") for r in rows):
            return EXIT_UNVERIFIED
        return EXIT_OK

    if args.cmd == "set":
        try:
            clean = validate_repo(args.repo)
            if not UUID_RE.fullmatch(args.agent_id):
                raise ValueError(f"agent_id must be a full lowercase UUID (got {args.agent_id!r})")
        except ValueError as exc:
            print(f"ade-lead-of: {exc}", file=sys.stderr)
            return EXIT_USAGE
        cwd = args.cwd
        if not args.offline:
            inspect = paseo_inspect_fn(args.paseo, env=cli_env)
            try:
                info = inspect(args.agent_id)
            except LookupError:
                print(f"ade-lead-of: agent {args.agent_id} not found in Paseo", file=sys.stderr)
                return EXIT_NOT_FOUND
            except (OSError, ValueError) as exc:
                print(f"ade-lead-of: cannot inspect {args.agent_id} ({exc}); pass --offline to skip live check", file=sys.stderr)
                return EXIT_NOT_FOUND
            if not isinstance(info, dict) or info.get("Archived") is not False:
                print(f"ade-lead-of: refusing to record archived agent {args.agent_id} as lead of {clean}", file=sys.stderr)
                return EXIT_NOT_FOUND
            if cwd is None and isinstance(info.get("Cwd"), str):
                cwd = info["Cwd"]
        try:
            rec = write_repo_lead(clean, args.agent_id, source="manual", cwd=cwd,
                                  repo_leads_dir=rdir, state_dir=sdir, home=phome, env=cli_env)
        except OSError as exc:
            print(f"ade-lead-of: failed to write repo lead record for {clean}: {exc}", file=sys.stderr)
            return EXIT_NOT_FOUND
        if args.json:
            print(json.dumps(rec, indent=2, sort_keys=True))
        else:
            print(f"recorded lead of {clean}: {rec['lead'][:7]} ({rec['lead']})")
        return EXIT_OK

    # cmd == "get"
    try:
        validate_repo(args.repo)
    except ValueError as exc:
        print(f"ade-lead-of: {exc}", file=sys.stderr)
        return EXIT_USAGE
    get_inspect = paseo_inspect_fn(args.paseo, env=cli_env)
    opts = dict(state_dir=sdir, repo_leads_dir=rdir, home=phome, env=cli_env)
    mode = paseo_client.transport_mode(cli_override=args.paseo, env=cli_env)
    res = None
    if mode == "daemon":
        from ade_paseo_fleet import Fleet

        try:
            with Fleet(paseo_client.PaseoClient(env=cli_env, timeout=5)) as fleet:
                res = resolve_repo_lead(
                    args.repo, inspect=fleet.inspect, list_agents=fleet.agents,
                    list_workspaces=fleet.workspaces, fleet=fleet, **opts,
                )
                if fleet.unavailable:
                    res["unavailable_servers"] = sorted(fleet.unavailable)
        except (paseo_client.DaemonError, OSError):
            pass
    if res is None:
        res = resolve_repo_lead(
            args.repo, inspect=get_inspect,
            list_agents=paseo_list_agents_fn(args.paseo, env=cli_env),
            list_workspaces=paseo_list_workspaces_fn(args.paseo, env=cli_env), **opts,
        )
        if mode == "cli" and not (res.get("verified") and res.get("lead")):
            cli_fleet = _cli_fleet_from_paseo(
                args.paseo, env=cli_env, home=phome, local_inspect=get_inspect,
            )
            if cli_fleet is not None:
                res = resolve_repo_lead(
                    args.repo, inspect=cli_fleet.inspect, list_agents=cli_fleet.agents,
                    list_workspaces=cli_fleet.workspaces, fleet=cli_fleet, **opts,
                )
    if args.json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        stale = res.get("stale_record")
        local_sid = _resolve_local_server_id(cli_env, phome)
        owner_insp = _make_owner_inspect(get_inspect, local_sid, paseo=args.paseo, env=cli_env)
        print(_format_human(
            res,
            probe_state(get_inspect, stale)[0] if stale and res.get("source") == "none" else "unknown",
            get_inspect,
            owner_inspect=owner_insp,
            local_server_id=local_sid,
        ))
    if res.get("verified") and res.get("lead"):
        return EXIT_OK
    if res.get("lead"):
        return EXIT_OK if args.allow_unverified else EXIT_UNVERIFIED
    return EXIT_NOT_FOUND


if __name__ == "__main__":
    raise SystemExit(main())
