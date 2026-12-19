"""Joint (model pool x host) fleet router for bin/route_agent.py plan (Phase 1B-2).

Implements docs/fleet-load-distribution.md §V.A:
- Zero live SSH probes inside `plan`: reads ONLY local cached beacons, local fleet config overlay,
  and local/cached interactive-host state (< 50 ms).
- Enforces hard host gates: eligible_workers, online peer, beacon validity (-10 s <= age <= 90 s),
  admit_workers_ok, running+reserved < max_agents, OS affinity (ui-automation -> macos),
  required capabilities, allow_private_repos, Phase-1B launch transport (Mac-origin SSH; Linux stays local),
  and target-host provider_catalogs availability.
- Quality-preserving two-tier ranking:
  * `frontier`: pool choice is 100% lexicographically primary; host tier only chooses WHERE to run it.
  * `judgment`, `code`, `research`, `ui-automation`: Tier 1 (non-interactive) beats Tier 2 (interactive)
    only when `tier1_rank - tier2_rank <= max_host_rank_tradeoff` (default 2).
  * `bulk`, `mechanical`: Tier 1 preferred across all eligible pools.
"""
from __future__ import annotations

import json
import math
import os
import platform
import re
import shlex
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


DEFAULT_STALE_S = 90.0
DEFAULT_FUTURE_SKEW_S = 10.0
DEFAULT_MAX_RANK_TRADEOFF = 2
# Mirrors config/fleet.toml [fleet.profiles.headless] admit_per_core; used only when a beacon omits `admit_per_core`.
DEFAULT_HEADLESS_ADMIT_PER_CORE = 2.0
RANK_BOUNDED_KINDS = frozenset({"judgment", "code", "research", "ui-automation"})
HEAVY_CAPS = frozenset({"xcode", "swift", "browser", "tart", "apple-container"})
BACKGROUND_LINUX_KINDS = frozenset({"bulk", "mechanical", "research", "code", "lead"})
ABS_MEM_SATURATION_MB = 16384.0
WARM_REPO_BONUS = 0.20


@dataclass
class HostPlacement:
    target_host: str
    target_server_id: str | None
    is_remote: bool
    host_tier: str  # "non-interactive" | "interactive" | "local"
    host_reason: str
    host_candidates_rejected: dict[str, list[str]] = field(default_factory=dict)
    selected_service: str | None = None
    selected_model: str | None = None
    constraint_warnings: list[str] = field(default_factory=list)
    # True when no eligible host may take the slice now because every candidate, the caller's own host
    # included, is over its load ceiling. `target_host` then names the caller's host only so consumers
    # that need a name keep working; a launcher must queue or refuse, never start the worker there.
    deferred: bool = False


def local_host_name() -> str:
    env = (
        os.environ.get("ADE_FLEET_LOCAL_HOST")
        or os.environ.get("ADE_FLEET_HOST_NAME")
        or os.environ.get("LW_HOST_NAME")
    )
    if env and env.strip():
        return env.strip()
    return socket.gethostname().split(".", 1)[0].lower()


def _safe_float(val: Any, default: float | None = None) -> float | None:
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, (int, float)):
        f = float(val)
        return f if math.isfinite(f) else default
    if isinstance(val, str):
        try:
            f = float(val.strip())
            return f if math.isfinite(f) else default
        except ValueError:
            return default
    return default


def _safe_int(val: Any, default: int | None = None) -> int | None:
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val) if math.isfinite(val) else default
    if isinstance(val, str):
        try:
            return int(val.strip())
        except ValueError:
            return default
    return default


def _load_json_safe(path: Path) -> Any:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _load_toml_safe(path: Path) -> dict[str, Any] | None:
    if tomllib is None:
        return None
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _state_order_key(rec: dict[str, Any] | None) -> tuple[int, int, str]:
    if not isinstance(rec, dict):
        return (-1, -1, "")
    hlc = _safe_int(rec.get("hlc_ms"), 0)
    nseq = _safe_int(rec.get("nats_seq"), 0)
    if hlc is None or nseq is None:
        return (-1, -1, "")
    return (hlc, nseq, str(rec.get("writer_host") or ""))


def _unwrap_interactive(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    if isinstance(raw.get("record"), dict):
        rec = dict(raw["record"])
        if isinstance(raw.get("seq"), int) and not isinstance(raw.get("seq"), bool):
            raw_ns = rec.get("nats_seq", 0)
            if isinstance(raw_ns, bool):
                return None
            try:
                inner_seq = int(raw_ns or 0)
            except (TypeError, ValueError):
                return None
            if inner_seq < 0:
                return None
            rec["nats_seq"] = max(inner_seq, raw["seq"])
        return rec
    return raw


def _discover_coord_state_dir() -> Path | None:
    cfg_env = os.environ.get("ADE_COORD_CONFIG", "").strip()
    cfg_path: Path | None = Path(cfg_env).expanduser() if cfg_env else None
    if cfg_path is None:
        marker_env = os.environ.get("ADE_COORD_ENROLLMENT_MARKER", "").strip()
        marker = Path(marker_env).expanduser() if marker_env else (Path.home() / ".local/state/ade-coord/enrollment.json")
        mdata = _load_json_safe(marker)
        if isinstance(mdata, dict) and isinstance(mdata.get("config"), str) and mdata["config"]:
            cfg_path = Path(mdata["config"]).expanduser()
    if cfg_path is None:
        return None
    cdata = _load_json_safe(cfg_path)
    if isinstance(cdata, dict) and isinstance(cdata.get("state_dir"), str) and cdata["state_dir"]:
        return Path(cdata["state_dir"]).expanduser()
    return None


def load_fleet_snapshot(
    *,
    overlay_path: Path | None = None,
    tracked_path: Path | None = None,
    fleet_state_dir: Path | None = None,
    coord_state_dir: Path | None = None,
    local_beacon_path: Path | None = None,
) -> dict[str, Any]:
    """Read local tracked+overlay fleet config, interactive state, and cached beacons (< 50 ms, zero SSH)."""
    ade_root = Path(__file__).resolve().parent.parent
    t_path = ade_root / "config" / "fleet.toml" if tracked_path is None else tracked_path
    o_env = os.environ.get("ADE_FLEET_OVERLAY", "").strip()
    o_path = (Path(o_env).expanduser() if o_env else Path.home() / ".config/djbclark-ade/fleet.toml") if overlay_path is None else overlay_path

    settings: dict[str, Any] = {
        "enabled": False,
        "beacon_stale_seconds": DEFAULT_STALE_S,
        "beacon_future_skew_seconds": DEFAULT_FUTURE_SKEW_S,
        "max_host_rank_tradeoff": DEFAULT_MAX_RANK_TRADEOFF,
        "default_interactive": "bigmac",
    }
    hosts: dict[str, dict[str, Any]] = {}

    for src in (_load_toml_safe(t_path), _load_toml_safe(o_path)):
        if not isinstance(src, dict):
            continue
        fl = src.get("fleet")
        if not isinstance(fl, dict):
            continue
        for k, v in fl.items():
            if k not in ("host", "profiles", "sync_deny"):
                settings[k] = v
        raw_hosts = fl.get("host")
        if isinstance(raw_hosts, list):
            for h in raw_hosts:
                if isinstance(h, dict) and isinstance(h.get("name"), str) and h["name"]:
                    prev = hosts.get(h["name"])
                    hosts[h["name"]] = {**prev, **h} if isinstance(prev, dict) else dict(h)

    env_en = os.environ.get("ADE_FLEET_ENABLED", "").strip().lower()
    if env_en in ("1", "true", "yes"):
        settings["enabled"] = True
    elif env_en in ("0", "false", "no"):
        settings["enabled"] = False

    fstate_env = os.environ.get("ADE_FLEET_STATE_DIR", "").strip()
    fstate = (Path(fstate_env).expanduser() if fstate_env else Path.home() / ".local/state/djbclark-ade/fleet") if fleet_state_dir is None else fleet_state_dir
    cdir = _discover_coord_state_dir() if coord_state_dir is None else coord_state_dir

    candidates: list[dict[str, Any]] = []
    loc_i = _unwrap_interactive(_load_json_safe(fstate / "interactive-host.json"))
    if isinstance(loc_i, dict) and isinstance(loc_i.get("interactive_host"), str):
        candidates.append(loc_i)
    if cdir is not None:
        cac_i = _unwrap_interactive(_load_json_safe(cdir / "fleet_interactive_cache.json"))
        if isinstance(cac_i, dict) and isinstance(cac_i.get("interactive_host"), str):
            candidates.append(cac_i)
    interactive_rec = max(candidates, key=_state_order_key) if candidates else None
    interactive_host = (
        str(interactive_rec["interactive_host"])
        if interactive_rec is not None
        else str(settings.get("default_interactive") or "")
    )

    beacons: dict[str, dict[str, Any]] = {}
    if cdir is not None:
        raw_b = _load_json_safe(cdir / "fleet_beacons.json")
        if isinstance(raw_b, dict):
            bmap = raw_b.get("beacons") if isinstance(raw_b.get("beacons"), dict) else raw_b
            if isinstance(bmap, dict):
                for hname, entry in bmap.items():
                    if not isinstance(entry, dict):
                        continue
                    inner = entry.get("beacon") if isinstance(entry.get("beacon"), dict) else entry
                    if isinstance(inner, dict):
                        beacons[str(hname)] = inner
    # Also read local load-watch beacon.json so self always has a fresh beacon even without coord daemon.
    lb_path = (Path.home() / ".local/state/load-watch/beacon.json") if local_beacon_path is None else local_beacon_path
    loc_b = _load_json_safe(lb_path)
    if isinstance(loc_b, dict) and isinstance(loc_b.get("host"), str):
        h = str(loc_b["host"])
        prev = beacons.get(h)
        loc_ts = _safe_float(loc_b.get("ts_epoch"), 0.0) or 0.0
        prev_ts = _safe_float(prev.get("ts_epoch"), 0.0) if isinstance(prev, dict) else 0.0
        if prev is None or loc_ts >= (prev_ts or 0.0):
            beacons[h] = loc_b

    return {
        "settings": settings,
        "hosts": hosts,
        "interactive_host": interactive_host,
        "interactive_record": interactive_rec,
        "beacons": beacons,
    }


def load_repo_constraints(repo_dir: Path | None) -> dict[str, Any]:
    if repo_dir is None:
        return {}
    p = repo_dir / ".ade" / "fleet.toml"
    data = _load_toml_safe(p)
    if not isinstance(data, dict):
        return {}
    return data


def read_online_server_ids(paseo_cli: str = "paseo") -> set[str] | None:
    """Fast local daemon peer table read (`paseo host ls --json`), returning online serverIds or None."""
    try:
        r = subprocess.run([paseo_cli, "host", "ls", "--json"], capture_output=True, text=True, timeout=3.0, check=False)
        if r.returncode != 0:
            return None
        rows = json.loads(r.stdout or "[]")
        if not isinstance(rows, list):
            return None
        return {
            str(row["serverId"])
            for row in rows
            if isinstance(row, dict) and row.get("status") == "online" and isinstance(row.get("serverId"), str)
        }
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def _beacon_age_ok(beacon: dict[str, Any], now_ts: float, stale_s: float, skew_s: float) -> tuple[bool, str]:
    ts = _safe_float(beacon.get("ts_epoch"))
    if ts is None:
        return False, "missing_beacon_ts"
    age = now_ts - ts
    if age < -skew_s:
        return False, f"clock_skew({age:.1f}s)"
    if age > stale_s:
        return False, f"stale_beacon({age:.1f}s)"
    return True, "ok"


def _has_warm_repo(beacon: dict[str, Any], repo_name: str | None) -> bool:
    if not repo_name or not isinstance(repo_name, str):
        return False
    target = repo_name.strip().lower()
    if not target:
        return False
    raw = beacon.get("warm_repos")
    if not isinstance(raw, list):
        return False
    for item in raw:
        if isinstance(item, str) and item.strip().lower() == target:
            return True
    return False


def _effective_memory_mb(beacon: dict[str, Any], cap_gb: float) -> tuple[float, float]:
    raw_mem_avail = _safe_float(beacon.get("mem_avail_mb"))
    mem_avail = raw_mem_avail if raw_mem_avail is not None else 0.0
    mem_total = max(1024.0, _safe_float(beacon.get("mem_total_mb"), cap_gb * 1024.0) or (cap_gb * 1024.0))

    slice_max = _safe_float(beacon.get("slice_mem_max_mb"))
    slice_used = _safe_float(beacon.get("slice_non_reclaimable_mb"))
    eff_avail = mem_avail
    eff_total = mem_total
    if slice_max is not None and slice_max > 0:
        eff_total = max(1024.0, min(mem_total, slice_max))
        if slice_used is not None and slice_used >= 0:
            slice_avail = max(0.0, slice_max - slice_used)
            eff_avail = min(eff_avail, slice_avail) if raw_mem_avail is not None else slice_avail
    return eff_avail, eff_total


def heavy_host_sort_key(
    host: dict[str, Any], beacon: dict[str, Any]
) -> tuple[bool, float]:
    """Ascending key for eligible worker or build hosts."""
    cap_gb = _safe_float(host.get("memory_cap_gb"), 16.0) or 16.0
    available, _ = _effective_memory_mb(beacon, cap_gb)
    return host.get("memory_preferred") is not True, -available


def _capacity_score(
    beacon: dict[str, Any],
    host_cfg: dict[str, Any],
    *,
    warm_repo: bool = False,
    extra_reserved: int = 0,
    kind: str | None = None,
    required_caps: list[str] | None = None,
) -> float:
    b_max = _safe_int(beacon.get("max_agents"))
    h_max = _safe_int(host_cfg.get("max_agents_headless"), 10) or 10
    max_a = max(1, b_max if (b_max is not None and b_max > 0) else h_max)
    used_a = max(
        0,
        (_safe_int(beacon.get("running_agents"), 0) or 0)
        + (_safe_int(beacon.get("reserved_agents"), 0) or 0)
        + max(0, int(extra_reserved)),
    )
    free_ratio = max(0.0, (max_a - used_a) / max_a)

    lpc = _safe_float(beacon.get("load1_per_core"), 0.0) or 0.0
    cap_gb = _safe_float(host_cfg.get("memory_cap_gb"), 16.0) or 16.0
    host_os = str(host_cfg.get("os") or beacon.get("os") or "").lower()
    is_interactive = bool(beacon.get("interactive") is True or beacon.get("profile") == "interactive")
    load_limit = _safe_float(beacon.get("admit_per_core"))
    if load_limit is None or load_limit <= 0:
        if is_interactive:
            load_limit = 2.5
        elif host_os == "macos" and cap_gb >= 32.0:
            load_limit = 6.0
        else:
            load_limit = DEFAULT_HEADLESS_ADMIT_PER_CORE
    load_headroom = max(0.0, min(1.0, (load_limit - lpc) / load_limit))

    eff_avail, eff_total = _effective_memory_mb(beacon, cap_gb)

    mem_ratio = max(0.0, min(1.0, eff_avail / eff_total))
    mem_abs = max(0.0, min(1.0, eff_avail / ABS_MEM_SATURATION_MB))
    mem_headroom = 0.4 * mem_ratio + 0.6 * mem_abs

    pressure_penalty = 0.0
    churn = _safe_float(beacon.get("compressor_churn_pages_s"), 0.0) or 0.0
    if churn > 5000.0:
        pressure_penalty += min(0.35, 0.35 * (churn - 5000.0) / 25000.0)
    pageins = _safe_float(beacon.get("pageins_s"), 0.0) or 0.0
    if pageins > 1000.0:
        pressure_penalty += min(0.25, 0.25 * (pageins - 1000.0) / 3000.0)
    swapins = _safe_float(beacon.get("swapins_s"), 0.0) or 0.0
    if swapins > 50.0:
        pressure_penalty += min(0.25, 0.25 * (swapins - 50.0) / 250.0)
    psi_full = _safe_float(beacon.get("slice_psi_full_avg10"), 0.0) or 0.0
    if psi_full > 5.0:
        pressure_penalty += min(0.50, 0.50 * (psi_full - 5.0) / 45.0)
    pressure_penalty = min(0.75, pressure_penalty)

    affinity_bonus = 0.0
    req_cap_set = {c.strip().lower() for c in (required_caps or []) if isinstance(c, str) and c.strip()}
    if req_cap_set & HEAVY_CAPS and cap_gb >= 32.0:
        affinity_bonus = 0.25
    elif (
        kind in BACKGROUND_LINUX_KINDS
        and not req_cap_set
        and host_os == "linux"
        and not host_cfg.get("interactive_candidate")
    ):
        affinity_bonus = 0.15

    score = (
        free_ratio * 2.0
        + load_headroom * 1.0
        + mem_headroom * 1.0
        + (WARM_REPO_BONUS if warm_repo else 0.0)
        + affinity_bonus
        - pressure_penalty
    )
    return round(score, 4)


_CLAUDE_CLI_ALIASES = frozenset({"opus", "sonnet", "haiku", "fable"})
_EFFORT_SUFFIX_RE = re.compile(r"-(?:low|medium|high|max|xhigh)$", re.IGNORECASE)


def _catalog_matches_model(models: list[Any], model_spec: str) -> bool:
    tok = model_spec.split()[0].strip()
    if not tok or tok.lower() in _CLAUDE_CLI_ALIASES:
        return True
    bare_tok = tok.split("/")[-1]
    stripped_tok = _EFFORT_SUFFIX_RE.sub("", bare_tok)
    if "*" in tok or "?" in tok:
        # Match version-only wildcards (* = dotted digits, ? = single digit) per bin/model_family.py.
        pat_str = "^" + re.escape(bare_tok).replace(r"\*", r"[0-9]+(?:\.[0-9]+)*").replace(r"\?", r"[0-9]") + "$"
        pat = re.compile(pat_str)
        return any(
            pat.match(str(m)) is not None or pat.match(str(m).split("/")[-1]) is not None
            for m in models
        )
    for m in models:
        ms = str(m)
        ms_bare = ms.split("/")[-1]
        if ms == tok or ms_bare == bare_tok or (stripped_tok and ms_bare == stripped_tok):
            return True
    return False


def host_supports_provider(
    beacon: dict[str, Any],
    provider: str,
    *,
    mcp_profile: str | None = None,
    model_family: str | None = None,
    is_remote: bool = False,
) -> tuple[bool, str]:
    avail = beacon.get("providers_available")
    if isinstance(avail, list) and avail:
        if provider not in avail:
            return False, f"provider_unavailable:{provider}"
    elif is_remote:
        return False, f"provider_inventory_empty:{provider}"
    if mcp_profile:
        raw_mcps = beacon.get("mcp_profiles")
        mcps = raw_mcps if isinstance(raw_mcps, list) else []
        if mcp_profile not in mcps and (not isinstance(avail, list) or mcp_profile not in avail):
            return False, f"mcp_unavailable:{mcp_profile}"
    if model_family:
        cats = beacon.get("provider_catalogs")
        if isinstance(cats, dict) and isinstance(cats.get(provider), dict):
            models = cats[provider].get("models")
            if isinstance(models, list) and models:
                if not _catalog_matches_model(models, model_family):
                    tok = model_family.split()[0].strip()
                    return False, f"model_unavailable:{provider}/{tok}"
    return True, "ok"


def _resolve_caller_rpc_ready(explicit: bool | None) -> bool:
    """True iff caller has a live, trusted, accepting `coord.sock` for Phase 2C Core NATS RPC."""
    if explicit is not None:
        return bool(explicit)
    import socket  # noqa: PLC0415
    import stat  # noqa: PLC0415

    try:
        import ade_fleet_state as _fs  # noqa: PLC0415

        sock_path = _fs.resolve_coord_sock()
        if sock_path is None:
            return False
        pst = os.lstat(sock_path.parent)
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.geteuid():
            return False
        sst = os.lstat(sock_path)
        if stat.S_ISLNK(sst.st_mode) or not stat.S_ISSOCK(sst.st_mode) or sst.st_uid != os.geteuid():
            return False
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(0.2)
            sock.connect(str(sock_path))
            return True
        finally:
            sock.close()
    except Exception:  # noqa: BLE001 - fail closed when daemon is stopped or socket is stale
        return False


def filter_candidate_hosts(
    snapshot: dict[str, Any],
    *,
    caller_host: str,
    caller_os: str | None = None,
    requested_host: str = "auto",
    required_os: str = "any",
    required_caps: list[str] | None = None,
    repo_private: bool | None = True,
    online_server_ids: set[str] | None = None,
    extra_reserved_by_host: dict[str, int] | None = None,
    caller_rpc_ready: bool | None = None,
    now_ts: float | None = None,
) -> tuple[list[tuple[dict[str, Any], dict[str, Any], str]], dict[str, list[str]]]:
    """Return `(eligible_list, rejected_reasons)` where each eligible item is `(host_cfg, beacon, tier)`."""
    t = time.time() if now_ts is None else now_ts
    settings = snapshot["settings"]
    hosts = snapshot["hosts"]
    beacons = snapshot["beacons"]
    interactive_host = snapshot["interactive_host"]
    stale_s = _safe_float(settings.get("beacon_stale_seconds"), DEFAULT_STALE_S)
    if stale_s is None or stale_s <= 0:
        stale_s = DEFAULT_STALE_S
    skew_s = _safe_float(settings.get("beacon_future_skew_seconds"), DEFAULT_FUTURE_SKEW_S)
    if skew_s is None or skew_s < 0:
        skew_s = DEFAULT_FUTURE_SKEW_S
    req_caps = set(required_caps or [])
    c_os = (caller_os or ("macos" if platform.system().lower() == "darwin" else platform.system().lower())).lower()

    eligible: list[tuple[dict[str, Any], dict[str, Any], str]] = []
    rejected: dict[str, list[str]] = {}
    if requested_host not in ("auto", "local") and requested_host not in hosts:
        rejected[requested_host] = ["unknown_host"]
        return eligible, rejected

    for name, hcfg in sorted(hosts.items()):
        if requested_host not in ("auto", "local") and name != requested_host:
            continue
        if requested_host == "local" and name != caller_host:
            continue

        reasons: list[str] = []
        if not hcfg.get("eligible_workers", False):
            reasons.append("not_eligible_workers")

        is_local = name == caller_host
        srv_id = hcfg.get("server_id")
        if not is_local:
            if not isinstance(srv_id, str) or not srv_id.strip():
                reasons.append("missing_server_id")
            elif online_server_ids is None:
                reasons.append("peer_status_unknown")
            elif srv_id not in online_server_ids:
                reasons.append("peer_offline")

        # Phase 1B / 2C launch transport gate: Linux-origin (vps-hub) stays local unless the target beacon
        # advertises `rpc_exec_ready: true` AND caller has live Core NATS RPC (`coord.sock`).
        beacon_for_transport = beacons.get(name) if isinstance(beacons.get(name), dict) else {}
        if not is_local:
            if c_os != "macos":
                if not (
                    beacon_for_transport.get("rpc_exec_ready") is True
                    and _resolve_caller_rpc_ready(caller_rpc_ready)
                ):
                    reasons.append("no_phase1_transport_from_linux")
            elif not (hcfg.get("ssh_alias") or hcfg.get("ssh_target")):
                if not (
                    beacon_for_transport.get("rpc_exec_ready") is True
                    and _resolve_caller_rpc_ready(caller_rpc_ready)
                ):
                    reasons.append("missing_ssh_alias")

        host_os = str(hcfg.get("os") or "").lower()
        if required_os != "any" and host_os != required_os.lower():
            reasons.append(f"os_mismatch:{host_os}!={required_os}")

        raw_caps = hcfg.get("capabilities")
        host_caps = {x for x in raw_caps if isinstance(x, str)} if isinstance(raw_caps, list) else set()
        missing_caps = sorted(req_caps - host_caps)
        if missing_caps:
            reasons.append(f"missing_caps:{','.join(missing_caps)}")

        if repo_private is not False and not hcfg.get("allow_private_repos", False):
            reasons.append("private_repo_disallowed")

        beacon = beacons.get(name)
        if not isinstance(beacon, dict):
            reasons.append("no_beacon")
        else:
            ok_age, why_age = _beacon_age_ok(beacon, t, stale_s, skew_s)
            if not ok_age:
                reasons.append(why_age)
            if beacon.get("admit_workers_ok") is not True:
                bref = beacon.get("refused_reasons") or ["admit_refused"]
                reasons.append(f"admit_workers_refused:{','.join(str(x) for x in bref)}")
            raw_max = beacon.get("max_agents")
            raw_run = beacon.get("running_agents")
            raw_res = beacon.get("reserved_agents")
            max_a = 0 if raw_max is None else _safe_int(raw_max)
            run_a = 0 if raw_run is None else _safe_int(raw_run)
            res_a = 0 if raw_res is None else _safe_int(raw_res)
            if max_a is None or run_a is None or res_a is None or max_a < 0 or run_a < 0 or res_a < 0:
                reasons.append("malformed_beacon")
            else:
                extra_res = max(0, int((extra_reserved_by_host or {}).get(name, 0)))
                if max_a > 0 and (run_a + res_a + extra_res) >= max_a:
                    reasons.append(f"agents_full:{run_a + res_a + extra_res}/{max_a}")

        if reasons:
            rejected[name] = reasons
            continue

        assert beacon is not None
        is_interactive = (
            name == interactive_host
            or beacon.get("profile") == "interactive"
            or beacon.get("interactive") is True
        )
        tier = "interactive" if is_interactive else "non-interactive"
        eligible.append((hcfg, beacon, tier))

    return eligible, rejected


def _check_local_constraints(
    local_hcfg: dict[str, Any] | None,
    caller_os: str,
    eff_os: str,
    required_caps: list[str] | None,
) -> list[str]:
    """Check whether the local fallback host satisfies explicit OS and capability hard constraints."""
    violations: list[str] = []
    local_os = str((local_hcfg or {}).get("os") or caller_os or "").lower()
    if eff_os != "any" and local_os != eff_os.lower():
        violations.append(f"os_mismatch:{local_os or 'unknown'}!={eff_os}")
    req_caps = set(required_caps or [])
    if req_caps:
        raw_caps = (local_hcfg or {}).get("capabilities")
        local_caps = {x for x in raw_caps if isinstance(x, str)} if isinstance(raw_caps, list) else set()
        missing = sorted(req_caps - local_caps)
        if missing:
            violations.append(f"missing_caps:{','.join(missing)}")
    return violations


def _over_load_ceiling(reasons: list[str] | None) -> bool:
    """True when a host's rejection reasons say its beacon refused new workers for load."""
    for r in reasons or []:
        head, _, tail = str(r).partition(":")
        if head == "admit_workers_refused" and "load" in {x.strip() for x in tail.split(",")}:
            return True
    return False


def _local_fallback_placement(
    *,
    chost: str,
    local_srv: str | None,
    local_hcfg: dict[str, Any] | None,
    caller_os: str,
    eff_os: str,
    required_caps: list[str] | None,
    reason: str,
    rejected: dict[str, list[str]] | None = None,
    selected_service: str | None = None,
    selected_model: str | None = None,
) -> HostPlacement:
    rej = dict(rejected or {})
    over = _over_load_ceiling(rej.get(chost))
    violations = _check_local_constraints(local_hcfg, caller_os, eff_os, required_caps)
    eff_reason = reason
    if over:
        # Every other host was ruled out and the caller's own host is over its load ceiling too:
        # placing the worker here is the pile-on the ceiling exists to stop. Queue or refuse instead.
        return HostPlacement(
            target_host=chost,
            target_server_id=local_srv,
            is_remote=False,
            host_tier="deferred",
            host_reason=f"all_hosts_over_load_ceiling_defer({reason})",
            host_candidates_rejected=rej,
            selected_service=selected_service,
            selected_model=selected_model,
            constraint_warnings=violations,
            deferred=True,
        )
    if violations:
        eff_reason = f"{reason};constraint_unsatisfied:{','.join(violations)}"
        existing = list(rej.get(chost) or [])
        for v in violations:
            if v not in existing:
                existing.append(v)
        rej[chost] = existing
    return HostPlacement(
        target_host=chost,
        target_server_id=local_srv,
        is_remote=False,
        host_tier="local",
        host_reason=eff_reason,
        host_candidates_rejected=rej,
        selected_service=selected_service,
        selected_model=selected_model,
        constraint_warnings=violations,
    )


def _select_heavy_host(
    eligible: list[tuple[dict[str, Any], dict[str, Any], str]],
    candidates: list[dict[str, Any]],
    *,
    caller_host: str,
    mcp_profile: str | None,
    rejected: dict[str, list[str]],
) -> HostPlacement | None:
    # Preserve the planner's candidate order for a given host.
    for host, beacon, tier in sorted(
        eligible, key=lambda row: (*heavy_host_sort_key(row[0], row[1]), row[0]["name"])
    ):
        provider_reasons = []
        for candidate in candidates:
            ok, reason = host_supports_provider(
                beacon,
                str(candidate.get("provider") or ""),
                mcp_profile=mcp_profile,
                model_family=str(candidate.get("model") or "") or None,
                is_remote=host["name"] != caller_host,
            )
            if ok:
                return HostPlacement(
                    target_host=host["name"],
                    target_server_id=host.get("server_id"),
                    is_remote=host["name"] != caller_host,
                    host_tier=tier,
                    host_reason=(
                        f"memory_heavy_preferred({host['name']})"
                        if host.get("memory_preferred") is True
                        else "memory_heavy_fallback:no_eligible_memory_preferred_host"
                    ),
                    host_candidates_rejected=rejected,
                    selected_service=candidate.get("service"),
                    selected_model=candidate.get("model"),
                )
            provider_reasons.append(reason)
        rejected[host["name"]] = list(dict.fromkeys(provider_reasons))
    return None


def select_host_for_slice(
    *,
    kind: str,
    mem: str = "normal",
    ranked_candidates: list[dict[str, Any]],
    snapshot: dict[str, Any],
    caller_host: str | None = None,
    caller_os: str | None = None,
    requested_host: str = "auto",
    requested_os: str | None = None,
    required_caps: list[str] | None = None,
    repo_private: bool | None = True,
    mcp_profile: str | None = None,
    online_server_ids: set[str] | None = None,
    extra_reserved_by_host: dict[str, int] | None = None,
    repo_name: str | None = None,
    caller_rpc_ready: bool | None = None,
    now_ts: float | None = None,
) -> HostPlacement:
    """Jointly pick `(service, host)` honoring frontier pool primacy and `max_host_rank_tradeoff`."""
    chost = local_host_name() if caller_host is None else caller_host
    c_os = (caller_os or ("macos" if platform.system().lower() == "darwin" else platform.system().lower())).lower()
    settings = snapshot["settings"]
    hosts = snapshot["hosts"]
    local_hcfg = hosts.get(chost) if isinstance(hosts.get(chost), dict) else None
    local_srv = (local_hcfg or {}).get("server_id")
    eff_os = requested_os or ("macos" if kind == "ui-automation" else "any")

    def fallback_reason(reason: str) -> str:
        return f"memory_heavy_fallback:{reason}" if mem == "heavy" else reason

    if requested_host == "local":
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason=fallback_reason("pinned_local"),
        )

    if settings.get("enabled") is not True and requested_host == "auto":
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=requested_os or "any",
            required_caps=required_caps,
            reason=fallback_reason("fleet_disabled"),
        )

    eligible, rejected = filter_candidate_hosts(
        snapshot,
        caller_host=chost,
        caller_os=c_os,
        requested_host=requested_host,
        required_os=eff_os,
        required_caps=required_caps,
        repo_private=repo_private,
        online_server_ids=online_server_ids,
        extra_reserved_by_host=extra_reserved_by_host,
        caller_rpc_ready=caller_rpc_ready,
        now_ts=now_ts,
    )

    if not eligible or not ranked_candidates:
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason=fallback_reason(
                "no_eligible_fleet_host_fallback_local" if requested_host == "auto"
                else f"requested_host_ineligible:{requested_host}"
            ),
            rejected=rejected,
        )

    if mem == "heavy":
        primary = ranked_candidates[0]
        if kind == "frontier":
            candidates = [primary]
        elif kind in RANK_BOUNDED_KINDS:
            primary_rank = _safe_int(primary.get("rank"), 999)
            max_tradeoff = _safe_int(settings.get("max_host_rank_tradeoff"), DEFAULT_MAX_RANK_TRADEOFF)
            if max_tradeoff < 0:
                max_tradeoff = DEFAULT_MAX_RANK_TRADEOFF
            candidates = [primary] + [
                candidate for candidate in ranked_candidates[1:]
                if _safe_int(candidate.get("rank"), 999) - primary_rank <= max_tradeoff
            ]
        else:
            candidates = ranked_candidates
        placement = _select_heavy_host(
            eligible, candidates, caller_host=chost, mcp_profile=mcp_profile, rejected=rejected
        )
        if placement is not None:
            return placement
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason=fallback_reason("no_matching_provider_on_eligible_hosts_fallback_local"),
            rejected=rejected,
            selected_service=primary.get("service"),
            selected_model=primary.get("model"),
        )

    extra_map = extra_reserved_by_host or {}

    # 1. FRONTIER: 100% pool-primary (never downgrade winning frontier model to avoid interactive Mac).
    if kind == "frontier":
        winner = ranked_candidates[0]
        prov = str(winner.get("provider") or "")
        mfam = str(winner.get("model") or "") or None
        t1: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
        t2: list[tuple[float, dict[str, Any], dict[str, Any]]] = []
        for hcfg, beacon, tier in eligible:
            ok_p, why_p = host_supports_provider(
                beacon, prov, mcp_profile=mcp_profile, model_family=mfam, is_remote=(hcfg["name"] != chost)
            )
            if not ok_p:
                rejected.setdefault(hcfg["name"], []).append(why_p)
                continue
            cap = _capacity_score(
                beacon,
                hcfg,
                warm_repo=_has_warm_repo(beacon, repo_name),
                extra_reserved=extra_map.get(hcfg["name"], 0),
                kind=kind,
                required_caps=required_caps,
            )
            (t1 if tier == "non-interactive" else t2).append((cap, hcfg, beacon))
        if t1:
            t1.sort(key=lambda x: (-x[0], x[1]["name"]))
            cap, hcfg, _b = t1[0]
            return HostPlacement(
                target_host=hcfg["name"],
                target_server_id=hcfg.get("server_id"),
                is_remote=hcfg["name"] != chost,
                host_tier="non-interactive",
                host_reason=f"frontier_pool_primary_tier1(cap={cap})",
                host_candidates_rejected=rejected,
                selected_service=winner.get("service"),
                selected_model=winner.get("model"),
            )
        if t2:
            t2.sort(key=lambda x: (-x[0], x[1]["name"]))
            cap, hcfg, _b = t2[0]
            return HostPlacement(
                target_host=hcfg["name"],
                target_server_id=hcfg.get("server_id"),
                is_remote=hcfg["name"] != chost,
                host_tier="interactive",
                host_reason=f"frontier_pool_primary_tier2_spillover(cap={cap})",
                host_candidates_rejected=rejected,
                selected_service=winner.get("service"),
                selected_model=winner.get("model"),
            )
        return _local_fallback_placement(
            chost=chost,
            local_srv=local_srv,
            local_hcfg=local_hcfg,
            caller_os=c_os,
            eff_os=eff_os,
            required_caps=required_caps,
            reason="frontier_no_host_with_winning_pool_fallback_local",
            rejected=rejected,
            selected_service=winner.get("service"),
            selected_model=winner.get("model"),
        )

    # 2. Non-frontier kinds: preserve plan()'s primary service (plan_order=0) within each tier;
    # only consider a Tier-1 alternative (plan_order > 0) when the primary has no Tier-1 host,
    # bounded by max_host_rank_tradeoff for quality-sensitive kinds.
    max_tradeoff = _safe_int(settings.get("max_host_rank_tradeoff"), DEFAULT_MAX_RANK_TRADEOFF)
    if max_tradeoff is None or max_tradeoff < 0:
        max_tradeoff = DEFAULT_MAX_RANK_TRADEOFF
    tier1_pairs: list[tuple[int, int, float, dict[str, Any], dict[str, Any]]] = []
    tier2_pairs: list[tuple[int, int, float, dict[str, Any], dict[str, Any]]] = []

    for plan_order, cand in enumerate(ranked_candidates):
        rank = _safe_int(cand.get("rank"), 999)
        if rank is None:
            rank = 999
        prov = str(cand.get("provider") or "")
        mfam = str(cand.get("model") or "") or None
        for hcfg, beacon, tier in eligible:
            ok_p, _why_p = host_supports_provider(
                beacon, prov, mcp_profile=mcp_profile, model_family=mfam, is_remote=(hcfg["name"] != chost)
            )
            if not ok_p:
                continue
            cap = _capacity_score(
                beacon,
                hcfg,
                warm_repo=_has_warm_repo(beacon, repo_name),
                extra_reserved=extra_map.get(hcfg["name"], 0),
                kind=kind,
                required_caps=required_caps,
            )
            entry = (plan_order, rank, -cap, cand, hcfg)
            (tier1_pairs if tier == "non-interactive" else tier2_pairs).append(entry)

    # Order within each tier by plan_order first (preserving plan()'s quota/pressure/wave-cap choice),
    # then capacity descending, then host name for determinism.
    tier1_pairs.sort(key=lambda x: (x[0], x[2], x[4]["name"]))
    tier2_pairs.sort(key=lambda x: (x[0], x[2], x[4]["name"]))

    best_t1 = tier1_pairs[0] if tier1_pairs else None
    best_t2 = tier2_pairs[0] if tier2_pairs else None
    primary_cand = ranked_candidates[0]
    primary_rank = _safe_int(primary_cand.get("rank"), 999)
    if primary_rank is None:
        primary_rank = 999

    if best_t1 is not None:
        t1_ord, t1_rank, neg_cap, cand, hcfg = best_t1
        if t1_ord > 0 and kind in RANK_BOUNDED_KINDS:
            baseline_rank = best_t2[1] if (best_t2 is not None and best_t2[0] == 0) else primary_rank
            if (t1_rank - baseline_rank) > max_tradeoff:
                if best_t2 is not None and (best_t2[0] == 0 or (best_t2[1] - primary_rank) <= max_tradeoff):
                    _t2_ord, t2_rank, _t2_neg_cap, t2_cand, t2_hcfg = best_t2
                    return HostPlacement(
                        target_host=t2_hcfg["name"],
                        target_server_id=t2_hcfg.get("server_id"),
                        is_remote=t2_hcfg["name"] != chost,
                        host_tier="interactive",
                        host_reason=f"rank_tradeoff_exceeded(t1_r{t1_rank}-t2_r{t2_rank}>{max_tradeoff})",
                        host_candidates_rejected=rejected,
                        selected_service=t2_cand.get("service"),
                        selected_model=t2_cand.get("model"),
                    )
                return _local_fallback_placement(
                    chost=chost,
                    local_srv=local_srv,
                    local_hcfg=local_hcfg,
                    caller_os=c_os,
                    eff_os=eff_os,
                    required_caps=required_caps,
                    reason=f"rank_tradeoff_exceeded_fallback_local(t1_r{t1_rank}-p_r{primary_rank}>{max_tradeoff})",
                    rejected=rejected,
                    selected_service=primary_cand.get("service"),
                    selected_model=primary_cand.get("model"),
                )
        return HostPlacement(
            target_host=hcfg["name"],
            target_server_id=hcfg.get("server_id"),
            is_remote=hcfg["name"] != chost,
            host_tier="non-interactive",
            host_reason=f"tier1_non_interactive(r{t1_rank},cap={-neg_cap})",
            host_candidates_rejected=rejected,
            selected_service=cand.get("service"),
            selected_model=cand.get("model"),
        )

    if best_t2 is not None:
        t2_ord, t2_rank, neg_cap, cand, hcfg = best_t2
        if t2_ord > 0 and kind in RANK_BOUNDED_KINDS and (t2_rank - primary_rank) > max_tradeoff:
            return _local_fallback_placement(
                chost=chost,
                local_srv=local_srv,
                local_hcfg=local_hcfg,
                caller_os=c_os,
                eff_os=eff_os,
                required_caps=required_caps,
                reason=f"rank_tradeoff_exceeded_tier2_fallback_local(t2_r{t2_rank}-p_r{primary_rank}>{max_tradeoff})",
                rejected=rejected,
                selected_service=primary_cand.get("service"),
                selected_model=primary_cand.get("model"),
            )
        return HostPlacement(
            target_host=hcfg["name"],
            target_server_id=hcfg.get("server_id"),
            is_remote=hcfg["name"] != chost,
            host_tier="interactive",
            host_reason=f"tier2_interactive_spillover(r{t2_rank},cap={-neg_cap})",
            host_candidates_rejected=rejected,
            selected_service=cand.get("service"),
            selected_model=cand.get("model"),
        )

    return _local_fallback_placement(
        chost=chost,
        local_srv=local_srv,
        local_hcfg=local_hcfg,
        caller_os=c_os,
        eff_os=eff_os,
        required_caps=required_caps,
        reason="no_matching_provider_on_eligible_hosts_fallback_local",
        rejected=rejected,
    )


def inject_target_host_flag(dispatch: str | None, target_host: str) -> str | None:
    """Insert `--target-host <target_host>` into an `ade-worker-run ... -- ...` dispatch string."""
    if not dispatch or not target_host or "--target-host" in dispatch:
        return dispatch
    quoted = shlex.quote(target_host)
    marker = " -- "
    if marker in dispatch:
        head, tail = dispatch.split(marker, 1)
        return f"{head} --target-host {quoted}{marker}{tail}"
    return f"{dispatch} --target-host {quoted}"
