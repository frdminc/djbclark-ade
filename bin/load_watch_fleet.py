"""Fleet profile resolution, cgroup/power probes, and health beacon publishing for bin/load-watch.

Implements Phase 1A Slice 3 of docs/fleet-load-distribution.md:
- Dynamic interactive vs headless profile resolution (including LW_BOOST_PER_CORE cap and wake-gap clamp).
- Linux cgroup v2 non-reclaimable memory (memory.current - inactive_file) + PSI full avg10 reader.
- macOS AC power / battery gate (pmset -g batt).
- 300 s cached Paseo provider/model catalog summary.
- Atomic beacon.json write (mode 0600) and persistent coord.sock IPC publish (zero sudo-secretspec spawns).
"""
from __future__ import annotations

import json
import math
import os
import platform
import re
import socket
import stat
import subprocess
import tempfile
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    tomllib = None  # type: ignore[assignment]


BEACON_SCHEMA_VERSION = 1
CATALOG_REFRESH_S = 300.0
WAKE_GAP_S = 120.0
WAKE_CLAMP_S = 60.0
WAKE_CLAMP_MAX_S = 300.0
COORD_SOCK_TIMEOUT_S = 1.5
COORD_WARN_THROTTLE_S = 300.0
MAX_BEACON_BYTES = 32 * 1024
MAX_ADE_UPDATE_BYTES = 2048

DEFAULT_INTERACTIVE_PROFILE: dict[str, Any] = {
    "admit_per_core": 2.5,
    "boost_per_core": 2.5,
    "load_per_core": 3.5,
    "max_compressor_s": 15000.0,
    "max_swapins_s": 100.0,
    "gui_hog": True,
    "bg_cpus": 2,
    "bg_test_slots": 1,
    "bg_gradle_slots": 1,
    "bg_max_load_per_core": 2.5,
}

DEFAULT_HEADLESS_PROFILE: dict[str, Any] = {
    "admit_per_core": 2.0,
    "boost_per_core": 2.0,
    "load_per_core": 3.0,
    "max_compressor_s": 30000.0,
    "max_swapins_s": 300.0,
    "gui_hog": False,
    "bg_cpus": 4,
    "bg_test_slots": 2,
    "bg_gradle_slots": 1,
    "bg_max_load_per_core": 2.0,
}

DEFAULT_FLEET_SETTINGS: dict[str, Any] = {
    "headless_mac_min_battery_pct": 40,
    "headless_mac_require_ac_for_builds": True,
    "beacon_stale_seconds": 90,
    "beacon_future_skew_seconds": 10,
}


def _utc_iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if ts is None else ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local_host_name() -> str:
    env_host = os.environ.get("LW_HOST_NAME", "").strip()
    if env_host:
        return env_host
    return socket.gethostname().split(".")[0]


def _default_overlay_path() -> Path:
    env_p = os.environ.get("ADE_FLEET_OVERLAY", "").strip()
    if env_p:
        return Path(env_p).expanduser()
    return Path.home() / ".config" / "djbclark-ade" / "fleet.toml"


def _default_fleet_state_dir() -> Path:
    env_d = os.environ.get("ADE_FLEET_STATE_DIR", "").strip()
    if env_d:
        return Path(env_d).expanduser()
    return Path.home() / ".local" / "state" / "djbclark-ade" / "fleet"


def _read_safe_file(path: Path, *, max_bytes: int = 256 * 1024) -> bytes | None:
    """Open a local config/state file with O_NOFOLLOW, checking same-uid and non-group/world-writable."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_uid != os.getuid():
            return None
        if st.st_mode & 0o022:
            return None
        if st.st_size > max_bytes:
            return None
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _load_toml_safe(path: Path) -> dict[str, Any] | None:
    if tomllib is None:
        return None
    raw = _read_safe_file(path)
    if raw is None:
        return None
    try:
        data = tomllib.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (UnicodeDecodeError, ValueError):
        return None


def _load_json_safe(path: Path) -> dict[str, Any] | None:
    raw = _read_safe_file(path)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (UnicodeDecodeError, ValueError):
        return None


def atomic_write_json(path: Path, data: Any, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    payload = json.dumps(data, sort_keys=True) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def state_order_key(rec: dict[str, Any] | None) -> tuple[int, int, str]:
    """Total-order HLC-first tuple (hlc_ms, nats_seq, writer_host) for interactive-host state.

    Ordering by hlc_ms first ensures an offline manual switch (nats_seq=0, advanced hlc_ms)
    supersedes an older online record; when re-anchored online with the same hlc_ms, nats_seq > 0
    strictly dominates the uncommitted nats_seq == 0 copy.
    """
    if not isinstance(rec, dict):
        return (-1, -1, "")
    try:
        hlc_ms = int(rec.get("hlc_ms", 0))
        nats_seq = int(rec.get("nats_seq", 0))
    except (TypeError, ValueError):
        return (-1, -1, "")
    writer = str(rec.get("writer_host") or "")
    return (hlc_ms, nats_seq, writer)


def _unwrap_interactive_record(raw: Any) -> dict[str, Any] | None:
    """Normalize either a flat interactive-host record or a CoordDaemon {key, seq, record} cache envelope."""
    if not isinstance(raw, dict):
        return None
    if isinstance(raw.get("record"), dict):
        rec = dict(raw["record"])
        if "seq" in raw and isinstance(raw["seq"], int) and not isinstance(raw["seq"], bool):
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


def _valid_interactive_record(rec: Any) -> bool:
    if not isinstance(rec, dict):
        return False
    host = rec.get("interactive_host")
    if not isinstance(host, str) or not host:
        return False
    return state_order_key(rec)[0] >= 0 and state_order_key(rec)[1] >= 0


def read_interactive_state(
    fleet_state_dir: Path | None = None,
    coord_state_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Read local interactive-host.json and optional NATS cache, picking the newer total-order tuple."""
    sdir = _default_fleet_state_dir() if fleet_state_dir is None else fleet_state_dir
    candidates: list[dict[str, Any]] = []
    local_rec = _unwrap_interactive_record(_load_json_safe(sdir / "interactive-host.json"))
    if _valid_interactive_record(local_rec):
        assert local_rec is not None
        candidates.append(local_rec)
    cdir = coord_state_dir if coord_state_dir is not None else _discover_coord_state_dir()
    if cdir is not None:
        cache_rec = _unwrap_interactive_record(_load_json_safe(cdir / "fleet_interactive_cache.json"))
        if _valid_interactive_record(cache_rec):
            assert cache_rec is not None
            candidates.append(cache_rec)
    if not candidates:
        return None
    return max(candidates, key=state_order_key)


def interactive_state_fresh_since(
    since_ts: float,
    *,
    fleet_state_dir: Path | None = None,
    coord_state_dir: Path | None = None,
) -> bool:
    """True if local mirror or NATS interactive cache was updated after `since_ts` (online OR offline switch)."""
    sdir = _default_fleet_state_dir() if fleet_state_dir is None else fleet_state_dir
    cdir = coord_state_dir if coord_state_dir is not None else _discover_coord_state_dir()
    paths = [sdir / "interactive-host.json"]
    if cdir is not None:
        paths.append(cdir / "fleet_interactive_cache.json")
    since_ms = int(since_ts * 1000)
    for p in paths:
        try:
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode) and st.st_mtime > since_ts:
                return True
        except OSError:
            pass
        rec = _unwrap_interactive_record(_load_json_safe(p))
        if _valid_interactive_record(rec) and int(rec["hlc_ms"]) > since_ms:  # type: ignore[index]
            return True
    return False


def _load_fleet_overlay_and_host(
    host_name: str,
    overlay_path: Path | None = None,
    tracked_path: Path | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, bool]:
    """Return (settings_and_profiles, host_entry_or_None, overlay_present)."""
    ade_root = Path(__file__).resolve().parent.parent
    t_path = ade_root / "config" / "fleet.toml" if tracked_path is None else tracked_path
    o_path = _default_overlay_path() if overlay_path is None else overlay_path

    merged_fleet: dict[str, Any] = dict(DEFAULT_FLEET_SETTINGS)
    profiles: dict[str, dict[str, Any]] = {
        "interactive": dict(DEFAULT_INTERACTIVE_PROFILE),
        "headless": dict(DEFAULT_HEADLESS_PROFILE),
    }

    tracked = _load_toml_safe(t_path)
    if isinstance(tracked, dict):
        tf = tracked.get("fleet")
        if isinstance(tf, dict):
            for k, v in tf.items():
                if k != "profiles" and k != "host":
                    merged_fleet[k] = v
            tp = tf.get("profiles")
            if isinstance(tp, dict):
                for pname in ("interactive", "headless"):
                    if isinstance(tp.get(pname), dict):
                        profiles[pname].update(tp[pname])

    overlay = _load_toml_safe(o_path)
    overlay_present = overlay is not None
    host_entry: dict[str, Any] | None = None
    if isinstance(overlay, dict):
        of = overlay.get("fleet")
        if isinstance(of, dict):
            for k, v in of.items():
                if k not in ("profiles", "host"):
                    merged_fleet[k] = v
            op = of.get("profiles")
            if isinstance(op, dict):
                for pname in ("interactive", "headless"):
                    if isinstance(op.get(pname), dict):
                        profiles[pname].update(op[pname])
            hosts = of.get("host")
            if isinstance(hosts, list):
                for row in hosts:
                    if isinstance(row, dict) and row.get("name") == host_name:
                        host_entry = dict(row)
                        break

    merged_fleet["profiles"] = profiles
    return merged_fleet, host_entry, overlay_present


def _env_float_opt(name: str, lo: float = 0.0) -> float | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        val = float(raw)
    except ValueError:
        return None
    return val if math.isfinite(val) and val >= lo else None


def _env_int_opt(name: str, lo: int = 0) -> int | None:
    val = _env_float_opt(name, float(lo))
    return int(val) if val is not None else None


def _default_min_free_mb(host_entry: dict[str, Any] | None, profile_name: str, ram_mb: float | None) -> float:
    if host_entry:
        key = "min_free_mb_interactive" if profile_name == "interactive" else "min_free_mb_headless"
        if isinstance(host_entry.get(key), (int, float)):
            return float(host_entry[key])
    cap_gb = host_entry.get("memory_cap_gb") if host_entry else None
    gb = float(cap_gb) if isinstance(cap_gb, (int, float)) else ((ram_mb / 1024.0) if ram_mb else 32.0)
    if profile_name == "interactive":
        return 2048.0 if gb >= 32.0 else 1024.0
    if host_entry and host_entry.get("os") == "linux":
        return 2048.0
    return min(1000.0, max(300.0, 35.0 * (gb - 4.0)))


def resolve_profile(
    *,
    host_name: str | None = None,
    overlay_path: Path | None = None,
    tracked_path: Path | None = None,
    fleet_state_dir: Path | None = None,
    coord_state_dir: Path | None = None,
    now_ts: float | None = None,
    wake_clamp_until: float = 0.0,
    ram_mb: float | None = None,
    fallback_defaults: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve effective load-watch thresholds for this host right now.

    When neither fleet overlay nor interactive-host.json is present, returns `active=False`
    with `fallback_defaults` so unconfigured hosts and legacy unit tests keep exact defaults.
    Explicit LW_* environment variables always override resolved profile values.
    """
    hname = local_host_name() if host_name is None else host_name
    t = time.time() if now_ts is None else now_ts
    if os.environ.get("ADE_FLEET_DISABLE", "").strip() == "1":
        base = dict(fallback_defaults or {})
        base.setdefault("active", False)
        base.setdefault("host", hname)
        base.setdefault("profile", "default")
        base.setdefault("interactive", False)
        base.setdefault("interactive_host", None)
        base.setdefault("interactive_state", None)
        base.setdefault("wake_clamped", False)
        base.setdefault("host_entry", None)
        base.setdefault("settings", dict(DEFAULT_FLEET_SETTINGS))
        return base

    settings, host_entry, overlay_present = _load_fleet_overlay_and_host(
        hname, overlay_path=overlay_path, tracked_path=tracked_path
    )
    istate = read_interactive_state(fleet_state_dir=fleet_state_dir, coord_state_dir=coord_state_dir)

    if not overlay_present and istate is None:
        base = dict(fallback_defaults or {})
        base.setdefault("active", False)
        base.setdefault("host", hname)
        base.setdefault("profile", "default")
        base.setdefault("interactive", False)
        base.setdefault("interactive_host", None)
        base.setdefault("interactive_state", None)
        base.setdefault("wake_clamped", False)
        base.setdefault("host_entry", None)
        base.setdefault("settings", settings)
        return base

    is_candidate = bool(host_entry.get("interactive_candidate")) if host_entry else (platform.system().lower() == "darwin")
    wake_clamped = bool(is_candidate and wake_clamp_until > t)

    if wake_clamped:
        profile_name = "interactive"
        interactive_host = istate.get("interactive_host") if istate else hname
    elif istate is not None:
        interactive_host = str(istate["interactive_host"])
        profile_name = "interactive" if (is_candidate and interactive_host == hname) else "headless"
    else:
        # Fail safe toward protecting UI responsiveness on an interactive Mac candidate when state is absent/unreadable.
        interactive_host = hname if is_candidate else str(settings.get("default_interactive") or "")
        profile_name = "interactive" if is_candidate else "headless"

    p_defaults = dict(settings["profiles"][profile_name])
    admit_per_core = float(p_defaults["admit_per_core"])
    boost_per_core = float(p_defaults["boost_per_core"])
    load_per_core = float(p_defaults["load_per_core"])
    max_compressor_s = float(p_defaults["max_compressor_s"])
    max_swapins_s = float(p_defaults["max_swapins_s"])
    gui_hog = bool(p_defaults["gui_hog"])
    if host_entry and host_entry.get("os") == "linux":
        gui_hog = False

    if profile_name == "headless" and host_entry:
        if isinstance(host_entry.get("admit_per_core_headless"), (int, float)):
            admit_per_core = float(host_entry["admit_per_core_headless"])
        elif isinstance(host_entry.get("memory_cap_gb"), (int, float)) and host_entry["memory_cap_gb"] >= 64 and host_entry.get("os") == "macos":
            admit_per_core = 6.0
        # A headless host that admits work at a higher load should steer at or above that threshold.
        load_per_core = max(load_per_core, admit_per_core)
        if isinstance(host_entry.get("boost_per_core_headless"), (int, float)):
            boost_per_core = float(host_entry["boost_per_core_headless"])
        else:
            boost_per_core = max(boost_per_core, admit_per_core)

    if host_entry:
        cap_key = "max_agents_interactive" if profile_name == "interactive" else "max_agents_headless"
        raw_cap = host_entry.get(cap_key)
        if isinstance(raw_cap, int) and not isinstance(raw_cap, bool) and raw_cap >= 0:
            max_agents = raw_cap
        else:
            max_agents = 6 if profile_name == "interactive" else 20
    else:
        max_agents = 6 if profile_name == "interactive" else 20

    min_free_mb = _default_min_free_mb(host_entry, profile_name, ram_mb)

    # Explicit LW_* env overrides always win (preserves test hooks and manual overrides).
    env_admit = _env_float_opt("LW_ADMIT_PER_CORE", 0.01)
    if env_admit is not None:
        admit_per_core = env_admit
    env_boost = _env_float_opt("LW_BOOST_PER_CORE", 0.0)
    if env_boost is not None:
        boost_per_core = env_boost
    env_load = _env_float_opt("LW_LOAD_PER_CORE", 0.01)
    if env_load is not None:
        load_per_core = env_load
    env_churn = _env_float_opt("LW_MAX_COMPRESSOR_S", 1.0)
    if env_churn is not None:
        max_compressor_s = env_churn
    env_swap = _env_float_opt("LW_MAX_SWAPINS_S", 1.0)
    if env_swap is not None:
        max_swapins_s = env_swap
    max_pageins_s = _env_float_opt("LW_MAX_PAGEINS_S", 1.0)
    if max_pageins_s is None:
        max_pageins_s = 4000.0
    env_free = _env_float_opt("LW_MIN_FREE_MB", 0.0)
    if env_free is not None:
        min_free_mb = env_free
    env_agents = _env_int_opt("LW_MAX_AGENTS", 0)
    if env_agents is not None:
        max_agents = env_agents
    env_gui = os.environ.get("LW_GUI_HOG", "").strip()
    if env_gui == "0":
        gui_hog = False
    elif env_gui == "1":
        gui_hog = True

    return {
        "active": True,
        "host": hname,
        "profile": profile_name,
        "interactive": profile_name == "interactive",
        "interactive_host": interactive_host,
        "interactive_state": istate,
        "wake_clamped": wake_clamped,
        "host_entry": host_entry,
        "settings": settings,
        "admit_per_core": admit_per_core,
        "boost_per_core": boost_per_core,
        "load_per_core": load_per_core,
        "max_compressor_s": max_compressor_s,
        "max_pageins_s": max_pageins_s,
        "max_swapins_s": max_swapins_s,
        "min_free_mb": min_free_mb,
        "max_agents": max_agents,
        "gui_hog": gui_hog,
    }


def read_linux_cgroup_memory(
    slice_name: str = "agents.slice",
    *,
    cgroup_root: Path | None = None,
) -> dict[str, float | None] | None:
    """Read Linux cgroup v2 non-reclaimable memory (memory.current - inactive_file) and PSI full avg10.

    Returns None when cgroup v2 files for `slice_name` do not exist (e.g. macOS).
    """
    root = Path("/sys/fs/cgroup") if cgroup_root is None else cgroup_root
    candidates = [root / slice_name, root / "system.slice" / slice_name]
    cdir = next((p for p in candidates if (p / "memory.current").exists() and (p / "memory.max").exists()), None)
    if cdir is None:
        return None
    try:
        raw_max = (cdir / "memory.max").read_text(encoding="utf-8").strip()
        raw_cur = (cdir / "memory.current").read_text(encoding="utf-8").strip()
        if raw_max == "max":
            return None
        mem_max = int(raw_max)
        mem_cur = int(raw_cur)
    except (OSError, ValueError):
        return None
    if mem_max <= 0:
        return None

    inactive_file = 0
    try:
        stat_txt = (cdir / "memory.stat").read_text(encoding="utf-8")
        m = re.search(r"^inactive_file\s+(\d+)\s*$", stat_txt, re.M)
        if m:
            inactive_file = int(m.group(1))
    except (OSError, ValueError):
        inactive_file = 0

    non_reclaimable = max(0, mem_cur - inactive_file)
    avail_bytes = max(0, mem_max - non_reclaimable)

    psi_full_avg10: float | None = None
    try:
        psi_txt = (cdir / "memory.pressure").read_text(encoding="utf-8")
        m = re.search(r"^full\s+.*?\bavg10=([0-9.]+)", psi_txt, re.M)
        if m:
            psi_full_avg10 = float(m.group(1))
    except (OSError, ValueError):
        psi_full_avg10 = None

    return {
        "slice_avail_mb": round(avail_bytes / 1048576.0, 1),
        "slice_non_reclaimable_mb": round(non_reclaimable / 1048576.0, 1),
        "slice_mem_max_mb": round(mem_max / 1048576.0, 1),
        "slice_psi_full_avg10": psi_full_avg10,
    }


def read_macos_power(*, pmset_output: str | None = None) -> dict[str, Any]:
    """Read macOS AC power and battery percentage from `pmset -g batt`. Returns unknown on Linux/error."""
    if pmset_output is None:
        if platform.system().lower() != "darwin":
            return {"on_ac_power": None, "battery_pct": None}
        try:
            r = subprocess.run(["pmset", "-g", "batt"], capture_output=True, text=True, timeout=3, check=False)
            if r.returncode != 0:
                return {"on_ac_power": None, "battery_pct": None}
            pmset_output = r.stdout
        except (OSError, subprocess.SubprocessError):
            return {"on_ac_power": None, "battery_pct": None}
    on_ac: bool | None = None
    if "AC Power" in pmset_output:
        on_ac = True
    elif "Battery Power" in pmset_output:
        on_ac = False
    pct: int | None = None
    m = re.search(r"\b(\d{1,3})%", pmset_output)
    if m:
        pct = min(100, max(0, int(m.group(1))))
    return {"on_ac_power": on_ac, "battery_pct": pct}


def evaluate_power_gate(
    profile: dict[str, Any],
    power: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Return (worker_refusals, build_refusals) for macOS battery/AC policies on headless Macs."""
    if profile.get("interactive"):
        return [], []
    host_entry = profile.get("host_entry") or {}
    is_mac = host_entry.get("os") == "macos" if host_entry else (platform.system().lower() == "darwin")
    if not is_mac:
        return [], []
    settings = profile.get("settings") or DEFAULT_FLEET_SETTINGS
    min_batt = int(settings.get("headless_mac_min_battery_pct", 40))
    req_ac_builds = bool(settings.get("headless_mac_require_ac_for_builds", True))
    on_ac = power.get("on_ac_power")
    batt = power.get("battery_pct")

    w_ref: list[str] = []
    b_ref: list[str] = []
    if on_ac is False and batt is not None and batt < min_batt:
        w_ref.append("low_battery")
        b_ref.append("low_battery")
    elif on_ac is False and req_ac_builds:
        b_ref.append("on_battery")
    return w_ref, b_ref


def _paseo_json(cli: str, args: list[str], *, env: dict[str, str] | None = None, timeout: float = 8.0) -> Any:
    try:
        r = subprocess.run([cli, *args], capture_output=True, text=True, timeout=timeout, env=env, check=False)
        if r.returncode != 0:
            return None
        return json.loads(r.stdout or "null")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def _trigger_async_catalog_refresh(state_dir: Path, paseo_cli: str, paseo_env: dict[str, str] | None) -> None:
    """Spawn at most one detached background refresh of provider-catalog-cache.json so 20 s sampling never blocks."""
    lock_path = state_dir / "provider-catalog-refresh.lock"
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        if lock_path.exists() and (time.time() - lock_path.stat().st_mtime) < 60.0:
            return
        lock_path.write_text(str(os.getpid()), encoding="utf-8")
    except OSError:
        return
    mod_path = str(Path(__file__).resolve())
    code = (
        "import importlib.util, pathlib, sys; "
        "spec=importlib.util.spec_from_file_location('lwf', sys.argv[1]); "
        "m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
        "m.read_provider_catalog_cached(pathlib.Path(sys.argv[2]), paseo_cli=sys.argv[3], non_blocking=False, refresh_s=0.0)"
    )
    import sys as _sys  # noqa: PLC0415
    try:
        subprocess.Popen(
            [_sys.executable, "-c", code, mod_path, str(state_dir), paseo_cli],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=paseo_env,
            start_new_session=True,
        )
    except OSError:
        pass


def _extract_string_items(raw: Any) -> list[str]:
    """Normalize Paseo catalog string lists or comma-separated strings into clean string items."""
    out: list[str] = []
    seen: set[str] = set()
    if isinstance(raw, str):
        for part in raw.split(","):
            item = part.strip()
            if item and item not in seen:
                seen.add(item)
                out.append(item)
        return out
    if isinstance(raw, (list, tuple)):
        for elem in raw:
            item = ""
            if isinstance(elem, str):
                item = elem.strip()
            elif isinstance(elem, dict) and isinstance(elem.get("id"), str):
                item = elem["id"].strip()
            if item and item not in seen:
                seen.add(item)
                out.append(item)
    return out


def read_provider_catalog_cached(
    state_dir: Path,
    *,
    paseo_cli: str = "paseo",
    paseo_env: dict[str, str] | None = None,
    now_ts: float | None = None,
    refresh_s: float = CATALOG_REFRESH_S,
    non_blocking: bool = False,
) -> dict[str, Any]:
    """Return cached {providers_available, provider_catalogs, server_id, daemon_version}, refreshing every 300 s.
    With `non_blocking=True`, returns the cached dict immediately and triggers an async refresh when stale."""
    t = time.time() if now_ts is None else now_ts
    cache_path = state_dir / "provider-catalog-cache.json"
    cached = _load_json_safe(cache_path)
    if isinstance(cached, dict) and isinstance(cached.get("fetched_at"), (int, float)):
        if 0 <= (t - float(cached["fetched_at"])) < refresh_s:
            return cached
    if non_blocking:
        _trigger_async_catalog_refresh(state_dir, paseo_cli, paseo_env)
        return cached if isinstance(cached, dict) else {
            "fetched_at": 0,
            "server_id": None,
            "daemon_version": None,
            "providers_available": [],
            "mcp_profiles": [],
            "provider_catalogs": {},
        }

    status = _paseo_json(paseo_cli, ["status", "--json"], env=paseo_env, timeout=4.0)
    server_id = status.get("serverId") if isinstance(status, dict) else None
    daemon_version = status.get("daemonVersion") if isinstance(status, dict) else None

    providers = _paseo_json(paseo_cli, ["provider", "ls", "--json"], env=paseo_env, timeout=6.0)
    if not isinstance(providers, list):
        return cached if isinstance(cached, dict) else {
            "fetched_at": t,
            "server_id": server_id,
            "daemon_version": daemon_version,
            "providers_available": [],
            "provider_catalogs": {},
        }

    avail: list[str] = []
    catalogs: dict[str, dict[str, Any]] = {}
    mcp_profiles: list[str] = []
    for row in providers:
        if not isinstance(row, dict):
            continue
        pid = row.get("id") or row.get("provider")
        st = row.get("status")
        if not isinstance(pid, str) or not pid:
            continue
        if st == "available" or row.get("available") is True:
            avail.append(pid)
            if "-mcp-" in pid:
                mcp_profiles.append(pid)
            if pid in ("claude", "codex", "antigravity", "pi", "cursor"):
                models_raw = _paseo_json(paseo_cli, ["provider", "models", pid, "--json"], env=paseo_env, timeout=6.0)
                model_ids: list[str] = []
                thinking: set[str] = set()
                if isinstance(models_raw, list):
                    for m in models_raw:
                        if isinstance(m, str) and m:
                            model_ids.append(m)
                        elif isinstance(m, dict) and isinstance(m.get("id"), str):
                            model_ids.append(m["id"])
                            thinking.update(
                                _extract_string_items(
                                    m.get("thinkingOptionIds") or m.get("thinkingOptions")
                                )
                            )
                modes = _extract_string_items(row.get("modes") or row.get("availableModes"))
                catalogs[pid] = {
                    "models": model_ids[:40],
                    "thinking_options": sorted(thinking),
                    "modes": modes,
                }

    result = {
        "fetched_at": t,
        "server_id": server_id,
        "daemon_version": daemon_version,
        "providers_available": sorted(set(avail)),
        "mcp_profiles": sorted(set(mcp_profiles)),
        "provider_catalogs": catalogs,
    }
    try:
        atomic_write_json(cache_path, result, mode=0o600)
    except OSError:
        pass
    return result


def _discover_coord_config() -> dict[str, Any] | None:
    cfg_path_env = os.environ.get("ADE_COORD_CONFIG", "").strip()
    cfg_path: Path | None = Path(cfg_path_env).expanduser() if cfg_path_env else None
    if cfg_path is None:
        marker_env = os.environ.get("ADE_COORD_ENROLLMENT_MARKER", "").strip()
        marker = Path(marker_env).expanduser() if marker_env else (Path.home() / ".local" / "state" / "ade-coord" / "enrollment.json")
        mdata = _load_json_safe(marker)
        if isinstance(mdata, dict) and isinstance(mdata.get("config"), str) and mdata["config"]:
            cfg_path = Path(mdata["config"]).expanduser()
    if cfg_path is None:
        return None
    cdata = _load_json_safe(cfg_path)
    return cdata if isinstance(cdata, dict) else None


def _discover_coord_state_dir() -> Path | None:
    env_sock = os.environ.get("LW_COORD_SOCK", "").strip()
    if env_sock:
        return Path(env_sock).expanduser().parent
    cdata = _discover_coord_config()
    if isinstance(cdata, dict) and isinstance(cdata.get("state_dir"), str) and cdata["state_dir"]:
        return Path(cdata["state_dir"]).expanduser()
    return None


def _discover_coord_generation() -> str | int | None:
    cdata = _discover_coord_config()
    if isinstance(cdata, dict):
        gen = cdata.get("generation")
        if isinstance(gen, str) and gen.strip():
            return gen.strip()
        if isinstance(gen, int) and not isinstance(gen, bool):
            return gen
    return None


def discover_coord_sock() -> Path | None:
    env_sock = os.environ.get("LW_COORD_SOCK", "").strip()
    if env_sock:
        p = Path(env_sock).expanduser()
        return p if p.exists() else None
    sdir = _discover_coord_state_dir()
    if sdir is None:
        return None
    sock_path = sdir / "coord.sock"
    try:
        st = os.lstat(sock_path)
        if stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid():
            return sock_path
    except OSError:
        pass
    return None


def publish_beacon_via_coord_sock(
    host: str,
    beacon: dict[str, Any],
    *,
    sock_path: Path | None = None,
    generation: str | int | None = None,
    timeout_s: float = COORD_SOCK_TIMEOUT_S,
) -> tuple[bool, str]:
    """Publish health beacon strictly via persistent CoordDaemon Unix socket (never spawns sudo-secretspec)."""
    target = discover_coord_sock() if sock_path is None else sock_path
    if target is None:
        return False, "coord_sock_absent"
    gen = _discover_coord_generation() if generation is None else generation
    req_input: dict[str, Any] = {"host": host, "beacon": beacon}
    if gen is not None:
        req_input["generation"] = gen
    envelope = json.dumps({"command": "fleet health publish", "input": req_input}) + "\n"
    raw = envelope.encode("utf-8")
    if len(raw) > MAX_BEACON_BYTES:
        return False, "beacon_too_large"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout_s)
        sock.connect(str(target))
        sock.sendall(raw)
        buf = bytearray()
        while len(buf) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in chunk:
                break
        line = bytes(buf).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
        if not line:
            return False, "empty_reply"
        reply = json.loads(line)
        if isinstance(reply, dict) and reply.get("ok") is True:
            return True, "ok"
        code = (reply.get("error") or {}).get("code") if isinstance(reply, dict) else "unknown"
        return False, f"daemon_error:{code}"
    except (OSError, ValueError, TypeError) as exc:
        return False, f"sock_error:{exc.__class__.__name__}"
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _count_bg_slots(home: Path | None = None) -> tuple[int, int]:
    """Best-effort read of active local bgrun test and gradle slot lockfiles."""
    base = (Path.home() if home is None else home) / ".local" / "state" / "bg"
    test_used = 0
    gradle_used = 0
    try:
        for entry in base.iterdir():
            name = entry.name
            if not (name.startswith("test-slot-") or name.startswith("gradle-slot-")):
                continue
            try:
                pid_txt = entry.read_text(encoding="utf-8").strip()
                if pid_txt.isdigit():
                    os.kill(int(pid_txt), 0)
                    if name.startswith("test-slot-"):
                        test_used += 1
                    else:
                        gradle_used += 1
            except OSError:
                continue
    except OSError:
        pass
    return test_used, gradle_used


def scan_warm_repos(
    repo_roots: list[str] | tuple[str, ...],
    *,
    home: Path | None = None,
    limit: int = 256,
) -> list[str]:
    """Return sorted git repo basenames under configured repo_roots (excludes *-wt; mtime-prioritized if > limit)."""
    if not repo_roots or limit <= 0:
        return []
    base_home = Path.home() if home is None else Path(home)
    found: dict[str, float] = {}
    for raw_root in repo_roots:
        if not isinstance(raw_root, str) or not raw_root.strip():
            continue
        s = raw_root.strip()
        if s == "~":
            root = base_home
        elif s.startswith("~/"):
            root = base_home / s[2:]
        else:
            root = Path(s)
        try:
            if not root.is_dir():
                continue
            with os.scandir(root) as it:
                for entry in it:
                    name = entry.name
                    if not name or name.startswith(".") or name.endswith("-wt"):
                        continue
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        git_marker = Path(entry.path) / ".git"
                        if git_marker.exists():
                            mtime = entry.stat(follow_symlinks=False).st_mtime
                            prev = found.get(name)
                            if prev is None or mtime > prev:
                                found[name] = mtime
                    except OSError:
                        continue
        except OSError:
            continue
    if len(found) <= limit:
        return sorted(found)
    top = sorted(found.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return sorted(k for k, _ in top)


_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}\Z")
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\Z")
_SECRET_VALUE_RE = re.compile(
    r"(?:"
    r"sk-[A-Za-z0-9_-]{8,}"
    r"|gh[pousr]_[A-Za-z0-9]{12,}"
    r"|github_pat_[A-Za-z0-9_]{12,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{10,}"
    r"|npm_[A-Za-z0-9]{16,}"
    r"|pypi-[A-Za-z0-9_-]{16,}"
    r"|-----BEGIN\s"
    r"|eyJ[A-Za-z0-9_-]{8,}\.eyJ"
    r"|(?i:\bbearer\s+\S+)"
    r"|(?i:\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|credential)\s*[:=]\s*\S+)"
    r")"
)
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=]{44,}\Z")
_PRIORITY_TOOLS: tuple[str, ...] = (
    "claude", "codex", "pi", "agy", "graft", "cswap", "just", "aiuse", "hermes",
)


def _valid_hex_sha(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    return s.lower() if _HEX_SHA_RE.fullmatch(s) else None


def _looks_like_secret(text: str) -> bool:
    if _SECRET_VALUE_RE.search(text):
        return True
    for tok in text.split():
        cleaned = tok.strip(",.;:()[]{}\"'")
        if _OPAQUE_TOKEN_RE.fullmatch(cleaned):
            has_alpha = any(c.isalpha() for c in cleaned)
            has_digit = any(c.isdigit() for c in cleaned)
            if has_alpha and has_digit:
                return True
    return False


def _sanitize_update_str(raw: Any, *, max_len: int, redact_token: str | None = None) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = " ".join(ch for ch in raw.splitlines()[0:1] if ch).strip() if "\n" in raw else raw.strip()
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", cleaned)
    # Drop format/line-separator/private/surrogate characters (zero-width, bidi
    # overrides, U+2028/2029) outright: they have no place in a version string, and
    # this runs on the receiving side of a beacon too (ade-fleet status versions).
    cleaned = "".join(ch for ch in cleaned if unicodedata.category(ch) not in _DROP_CATEGORIES)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        return None
    if _looks_like_secret(cleaned):
        return redact_token
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned or None


def _resolve_update_state_path(
    home: Path | None = None,
    state_path: Path | None = None,
) -> Path:
    if state_path is not None:
        return Path(state_path)
    env_dir = os.environ.get("ADE_UPDATE_AUTO_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser() / "update-auto.json"
    base_home = Path.home() if home is None else Path(home)
    return base_home / ".local" / "state" / "djbclark-ade" / "update-auto.json"


def _ade_update_json_size(block: dict[str, Any]) -> int:
    return len(json.dumps(block, sort_keys=True).encode("utf-8"))


def build_ade_update_block(run_record: dict[str, Any] | None) -> dict[str, Any] | None:
    """Build a strictly allowlisted, secret-free, < 2 KiB ``ade_update`` beacon block.

    Accepts either a full ``update-auto.json`` run record or a pre-shaped ``ade_update`` dict.
    Never runs external probes and never copies arbitrary/unrecognized fields.
    """
    if not isinstance(run_record, dict):
        return None

    # Support full run records (with nested `ade_update` / `before` / `after`) and direct dicts.
    nested = run_record.get("ade_update")
    after = run_record.get("after")
    before = run_record.get("before")
    src = nested if isinstance(nested, dict) else (
        after if isinstance(after, dict) else (
            before if isinstance(before, dict) else run_record
        )
    )

    ade_head = _valid_hex_sha(src.get("ade_head"))
    if ade_head is None and isinstance(src.get("ade_checkout"), dict):
        ade_head = _valid_hex_sha(src["ade_checkout"].get("head"))

    ops_heads: dict[str, str] = {}
    raw_ops = src.get("ops_heads")
    if isinstance(raw_ops, dict):
        for k in sorted(raw_ops):
            if isinstance(k, str) and _SAFE_KEY_RE.fullmatch(k) and len(ops_heads) < 16:
                sha = _valid_hex_sha(raw_ops[k])
                if sha is not None:
                    ops_heads[k] = sha
    elif isinstance(src.get("ops_checkouts"), dict):
        for k in sorted(src["ops_checkouts"]):
            row = src["ops_checkouts"][k]
            if isinstance(k, str) and _SAFE_KEY_RE.fullmatch(k) and isinstance(row, dict) and len(ops_heads) < 16:
                sha = _valid_hex_sha(row.get("head"))
                if sha is not None:
                    ops_heads[k] = sha

    raw_paseo = src.get("paseo") if isinstance(src.get("paseo"), dict) else {}
    raw_store_match = raw_paseo.get("running_store_path_matches")
    store_match = raw_store_match if isinstance(raw_store_match, bool) else None
    paseo = {
        "version": _sanitize_update_str(raw_paseo.get("version"), max_len=48),
        "fork_build": _sanitize_update_str(raw_paseo.get("fork_build"), max_len=64),
        "running_store_path_matches": store_match,
    }

    tools: dict[str, str] = {}
    raw_tools = src.get("tools")
    if isinstance(raw_tools, dict):
        ordered_keys = [k for k in _PRIORITY_TOOLS if k in raw_tools] + [
            k for k in sorted(raw_tools) if k not in _PRIORITY_TOOLS
        ]
        for k in ordered_keys:
            if not isinstance(k, str) or not _SAFE_KEY_RE.fullmatch(k) or len(k) > 32:
                continue
            val = _sanitize_update_str(raw_tools[k], max_len=40)
            if val is not None:
                tools[k] = val
            if len(tools) >= 24:
                break

    privileged: dict[str, dict[str, Any]] = {}
    raw_priv = src.get("privileged")
    if isinstance(raw_priv, dict):
        for k in sorted(raw_priv):
            if not isinstance(k, str) or not _SAFE_KEY_RE.fullmatch(k) or len(k) > 32:
                continue
            row = raw_priv[k]
            if not isinstance(row, dict):
                continue
            raw_pin = row.get("pin_ok")
            pin_ok = raw_pin if isinstance(raw_pin, bool) else None
            ver = _sanitize_update_str(row.get("version"), max_len=48)
            privileged[k] = {"version": ver, "pin_ok": pin_ok}
            if len(privileged) >= 8:
                break

    raw_last = src.get("last_run")
    if not isinstance(raw_last, dict):
        raw_last = run_record.get("last_run") if isinstance(run_record.get("last_run"), dict) else {}
    raw_ts = raw_last.get("ts") or run_record.get("updated_at")
    ts_val = raw_ts.strip() if isinstance(raw_ts, str) and _ISO_TS_RE.fullmatch(raw_ts.strip()) else None
    outcome_val = _sanitize_update_str(
        raw_last.get("outcome") or run_record.get("status"),
        max_len=32,
    )
    target_val = _valid_hex_sha(raw_last.get("target_commit") or run_record.get("target_commit"))
    last_run = {
        "ts": ts_val,
        "outcome": outcome_val,
        "target_commit": target_val,
    }

    raw_hold = src.get("hold") if "hold" in src else run_record.get("hold")
    hold = _sanitize_update_str(raw_hold, max_len=120, redact_token="[redacted]")

    block: dict[str, Any] = {
        "ade_head": ade_head,
        "ops_heads": ops_heads,
        "paseo": paseo,
        "tools": tools,
        "privileged": privileged,
        "last_run": last_run,
        "hold": hold,
    }

    # Strictly enforce < 2 KiB (< MAX_ADE_UPDATE_BYTES) serialized JSON.
    if _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
        if isinstance(block["hold"], str) and len(block["hold"]) > 60:
            block["hold"] = block["hold"][:60].rstrip()
    if _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
        if isinstance(block["ade_head"], str):
            block["ade_head"] = block["ade_head"][:12]
        if isinstance(block["last_run"].get("target_commit"), str):
            block["last_run"]["target_commit"] = block["last_run"]["target_commit"][:12]
        block["ops_heads"] = {k: v[:12] for k, v in block["ops_heads"].items()}
    if _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
        # Drop non-priority tools first, then trim from the back until strictly under 2 KiB.
        tool_keys = [k for k in _PRIORITY_TOOLS if k in block["tools"]] + [
            k for k in sorted(block["tools"]) if k not in _PRIORITY_TOOLS
        ]
        while tool_keys and _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
            drop_k = tool_keys.pop()
            block["tools"].pop(drop_k, None)
    if _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
        ops_keys = sorted(block["ops_heads"])
        while ops_keys and _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
            block["ops_heads"].pop(ops_keys.pop(), None)
    if _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
        priv_keys = sorted(block["privileged"])
        while priv_keys and _ade_update_json_size(block) >= MAX_ADE_UPDATE_BYTES:
            block["privileged"].pop(priv_keys.pop(), None)

    return block


def read_ade_update_block(
    home: Path | None = None,
    *,
    state_path: Path | None = None,
) -> dict[str, Any] | None:
    """Read local ``update-auto.json`` safely (no probes) and return the < 2 KiB ``ade_update`` block."""
    raw = _load_json_safe(_resolve_update_state_path(home=home, state_path=state_path))
    if raw is None:
        return None
    return build_ade_update_block(raw)


def build_beacon(
    *,
    profile: dict[str, Any],
    load1: float,
    cores: int,
    mem_total_mb: float | None,
    mem_avail_mb: float | None,
    churn_pages_s: float | None,
    pageins_s: float | None,
    swapins_s: float | None,
    running_agents: int | None,
    reserved_agents: int,
    active_frontier_agents: list[dict[str, Any]],
    catalog: dict[str, Any],
    cgroup_mem: dict[str, float | None] | None,
    power: dict[str, Any],
    running_agent_ids: list[str] | None = None,
    agent_census_ts_ms: int | None = None,
    reserved_reservation_ids: list[str] | None = None,
    now_ts: float | None = None,
    home: Path | None = None,
    ade_update: dict[str, Any] | None = None,
    update_state_path: Path | None = None,
) -> dict[str, Any]:
    t = time.time() if now_ts is None else now_ts
    host_entry = profile.get("host_entry") or {}
    per_core = load1 / max(1, cores)
    os_name = host_entry.get("os") or ("macos" if platform.system().lower() == "darwin" else platform.system().lower())
    arch = host_entry.get("arch") or platform.machine().lower()

    effective_avail_mb = mem_avail_mb
    if cgroup_mem is not None and cgroup_mem.get("slice_avail_mb") is not None:
        sa = float(cgroup_mem["slice_avail_mb"])  # type: ignore[arg-type]
        effective_avail_mb = sa if effective_avail_mb is None else min(effective_avail_mb, sa)

    refused_common: list[str] = []
    if per_core > float(profile.get("admit_per_core", DEFAULT_HEADLESS_PROFILE["admit_per_core"])):
        refused_common.append("load")
    if effective_avail_mb is not None and effective_avail_mb < float(profile.get("min_free_mb", 300.0)):
        refused_common.append("free_mem")
    if churn_pages_s is not None and churn_pages_s > float(profile.get("max_compressor_s", 30000.0)):
        refused_common.append("compressor")
    if pageins_s is not None and pageins_s > float(profile.get("max_pageins_s", 4000.0)):
        refused_common.append("pageins")
    if swapins_s is not None and swapins_s > float(profile.get("max_swapins_s", 300.0)):
        refused_common.append("swapins")

    w_pow_ref, b_pow_ref = evaluate_power_gate(profile, power)
    worker_refused = list(refused_common) + list(w_pow_ref)
    max_agents = int(profile.get("max_agents", 20))
    if max_agents > 0:
        if running_agents is None:
            worker_refused.append("agents_unreadable")
        elif (running_agents + reserved_agents) >= max_agents:
            worker_refused.append("agents")

    build_refused = list(refused_common) + list(b_pow_ref)
    all_refused = sorted(set(worker_refused + build_refused))

    test_used, gradle_used = _count_bg_slots(home=home)
    p_cfg = (profile.get("settings") or {}).get("profiles", {}).get(profile.get("profile", "headless"), {})
    test_max = int(host_entry.get("bg_test_slots_headless") or p_cfg.get("bg_test_slots", 2))
    if profile.get("interactive"):
        test_max = int(p_cfg.get("bg_test_slots", 1))

    istate = profile.get("interactive_state")
    istate_compact = None
    if isinstance(istate, dict):
        istate_compact = {
            "nats_seq": int(istate.get("nats_seq", 0)),
            "hlc_ms": int(istate.get("hlc_ms", 0)),
            "writer_host": str(istate.get("writer_host") or ""),
            "interactive_host": str(istate.get("interactive_host") or ""),
        }

    warm_repos = scan_warm_repos(host_entry.get("repo_roots") or [], home=home)
    clean_running_ids = [
        str(x).strip()
        for x in (running_agent_ids or [])
        if isinstance(x, str) and x.strip()
    ][:32]
    clean_reserved_ids = [
        str(x).strip()
        for x in (reserved_reservation_ids or [])
        if isinstance(x, str) and x.strip()
    ][:32]

    update_block = (
        build_ade_update_block(ade_update)
        if ade_update is not None
        else read_ade_update_block(home=home, state_path=update_state_path)
    )

    return {
        "schema_version": BEACON_SCHEMA_VERSION,
        "host": profile["host"],
        "server_id": host_entry.get("server_id") or catalog.get("server_id"),
        "os": os_name,
        "arch": arch,
        "ts": _utc_iso(t),
        "ts_epoch": round(t, 3),
        "agent_census_ts_ms": int(agent_census_ts_ms) if agent_census_ts_ms is not None else None,
        "interactive": bool(profile.get("interactive")),
        "profile": profile.get("profile", "default"),
        "wake_clamped": bool(profile.get("wake_clamped")),
        "interactive_state": istate_compact,
        "cores": cores,
        "load1": round(load1, 2),
        "load1_per_core": round(per_core, 2),
        "mem_total_mb": round(mem_total_mb, 1) if mem_total_mb is not None else None,
        "mem_avail_mb": round(effective_avail_mb, 1) if effective_avail_mb is not None else None,
        "slice_non_reclaimable_mb": cgroup_mem.get("slice_non_reclaimable_mb") if cgroup_mem else None,
        "slice_mem_max_mb": cgroup_mem.get("slice_mem_max_mb") if cgroup_mem else None,
        "slice_psi_full_avg10": cgroup_mem.get("slice_psi_full_avg10") if cgroup_mem else None,
        "compressor_churn_pages_s": round(churn_pages_s, 1) if churn_pages_s is not None else None,
        "pageins_s": round(pageins_s, 1) if pageins_s is not None else None,
        "swapins_s": round(swapins_s, 1) if swapins_s is not None else None,
        "on_ac_power": power.get("on_ac_power"),
        "battery_pct": power.get("battery_pct"),
        "running_agents": running_agents,
        "running_agent_ids": clean_running_ids,
        "reserved_agents": reserved_agents,
        "reserved_reservation_ids": clean_reserved_ids,
        "max_agents": max_agents,
        "test_slots_used": test_used,
        "test_slots_max": test_max,
        "gradle_slots_used": gradle_used,
        "gradle_slots_max": 1,
        "active_frontier_agents": active_frontier_agents[:20],
        "providers_available": list(catalog.get("providers_available") or []),
        "mcp_profiles": list(catalog.get("mcp_profiles") or []),
        "provider_catalogs": dict(catalog.get("provider_catalogs") or {}),
        "warm_repos": warm_repos,
        "ade_update": update_block,
        "admit_workers_ok": len(worker_refused) == 0,
        "admit_builds_ok": len(build_refused) == 0,
        "refused_reasons": all_refused,
    }


def write_and_publish_beacon(
    state_dir: Path,
    beacon: dict[str, Any],
    *,
    dry_run: bool = False,
    sock_path: Path | None = None,
    generation: str | int | None = None,
    log_fn: Any = None,
    state: dict[str, Any] | None = None,
    now_ts: float | None = None,
    enrolled_expected: bool = False,
) -> tuple[bool, str]:
    """Write beacon.json atomically (0600) and publish over coord.sock if available."""
    if dry_run:
        return True, "dry_run"
    atomic_write_json(state_dir / "beacon.json", beacon, mode=0o600)
    ok, reason = publish_beacon_via_coord_sock(str(beacon["host"]), beacon, sock_path=sock_path, generation=generation)
    absent = reason == "coord_sock_absent"
    if not ok and log_fn is not None and (not absent or enrolled_expected):
        t = time.time() if now_ts is None else now_ts
        key = "coord_sock_absent_warn_t" if absent else "coord_beacon_warn_t"
        last_warn = (state or {}).get(key)
        interval = 3600 if absent else COORD_WARN_THROTTLE_S
        if last_warn is None or t - float(last_warn) >= interval:
            log_fn(f"fleet beacon coord.sock publish skipped ({reason}); local beacon.json updated")
            if isinstance(state, dict):
                state[key] = t
    return ok, reason
