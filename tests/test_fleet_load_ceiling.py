"""Headless load ceiling (2026-12-13): an over-ceiling host is skipped, an all-over fleet defers, builds use the same line.

vps-hub (8 cores, Paseo daemon) sat at load 18-37 because the headless profile admitted up to 5.0/core and the
router fell back to the caller's own host when nothing else was eligible.
"""
from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
for _p in (str(BIN), str(ROOT / "tests")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ade_fleet_router as afr  # noqa: E402
import load_watch_fleet as lwf  # noqa: E402
from test_ade_fleet_router import _make_snapshot  # noqa: E402

NOW = 1_700_000_000.0
TRACKED = ROOT / "config" / "fleet.toml"
CODE = [{"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 1}]
ONLINE = {"srv_mac", "srv_vps", "srv_bigmac"}


def _over(host: str, lpc: float = 2.4, **extra: Any) -> dict[str, Any]:
    base = _make_snapshot(now_ts=NOW)["beacons"][host]
    return {**base, "admit_workers_ok": False, "refused_reasons": ["load"], "admit_per_core": 2.0,
            "load1_per_core": lpc, **extra}


def _place(snap: dict[str, Any], **kw: Any) -> afr.HostPlacement:
    args: dict[str, Any] = dict(kind="code", ranked_candidates=CODE, caller_host="bigmac", caller_os="macos",
                                online_server_ids=ONLINE, now_ts=NOW)
    args.update(kw)
    return afr.select_host_for_slice(snapshot=snap, **args)


def test_over_ceiling_host_is_skipped_and_work_goes_to_the_next_eligible_host() -> None:
    snap = _make_snapshot(now_ts=NOW, beacons_override={"vps-hub": _over("vps-hub")})
    hp = _place(snap)
    assert hp.deferred is False
    assert hp.target_host in ("mac", "bigmac")
    assert any(r.startswith("admit_workers_refused:load") for r in hp.host_candidates_rejected["vps-hub"])


def test_every_host_over_ceiling_defers_instead_of_placing_on_the_caller() -> None:
    snap = _make_snapshot(now_ts=NOW, beacons_override={h: _over(h) for h in ("bigmac", "mac", "vps-hub")})
    hp = _place(snap)
    assert hp.deferred is True
    assert hp.host_tier == "deferred"
    assert "all_hosts_over_load_ceiling_defer" in hp.host_reason
    assert set(hp.host_candidates_rejected) >= {"bigmac", "mac", "vps-hub"}


def test_linux_caller_over_ceiling_defers_and_never_silently_stays_on_vps_hub() -> None:
    """Phase 1 has no remote transport from Linux, so every vps-hub slice used to stay local at any load."""
    kw = dict(caller_host="vps-hub", caller_os="linux", online_server_ids={"srv_mac", "srv_bigmac"})
    hot = _make_snapshot(now_ts=NOW, beacons_override={"vps-hub": _over("vps-hub")})
    hp = _place(hot, **kw)
    assert hp.deferred is True
    assert hp.target_host == "vps-hub"  # a name for consumers only; a launcher must not start the worker there

    calm = _make_snapshot(now_ts=NOW)
    hp_ok = _place(calm, **kw)
    assert hp_ok.deferred is False
    assert hp_ok.target_host == "vps-hub"


def test_non_load_refusal_and_explicit_local_pin_do_not_defer() -> None:
    kw = dict(caller_host="vps-hub", caller_os="linux", online_server_ids={"srv_mac", "srv_bigmac"})
    low_mem = _make_snapshot(now_ts=NOW, beacons_override={"vps-hub": _over("vps-hub", refused_reasons=["free_mem"])})
    assert _place(low_mem, **kw).deferred is False
    hot = _make_snapshot(now_ts=NOW, beacons_override={"vps-hub": _over("vps-hub")})
    pinned = _place(hot, requested_host="local", **kw)
    assert pinned.deferred is False
    assert pinned.host_reason == "pinned_local"


def test_capacity_score_default_ceiling_for_headless_linux_is_two_per_core() -> None:
    snap = _make_snapshot(now_ts=NOW)
    hcfg = snap["hosts"]["vps-hub"]
    base = {**snap["beacons"]["vps-hub"], "load1_per_core": 2.0}
    base.pop("admit_per_core", None)
    assert afr._capacity_score({**base, "load1_per_core": 0.0}, hcfg) - afr._capacity_score(base, hcfg) == 1.0
    assert afr.DEFAULT_HEADLESS_ADMIT_PER_CORE == 2.0


def test_route_agent_plan_blocks_a_deferred_slice_with_a_dispatch_warning(monkeypatch) -> None:
    import route_agent as ra  # noqa: PLC0415
    from test_route_agent import IDLE  # noqa: PLC0415

    snap = _make_snapshot(now_ts=NOW, beacons_override={h: _over(h) for h in ("bigmac", "mac", "vps-hub")})
    monkeypatch.setattr(afr, "load_fleet_snapshot", lambda *_a, **_kw: snap)
    monkeypatch.setattr(afr, "read_online_server_ids", lambda *_a, **_kw: {"srv_mac", "srv_vps"})
    monkeypatch.setattr(afr, "local_host_name", lambda: "bigmac")
    monkeypatch.setattr(afr.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(afr.time, "time", lambda: NOW)
    monkeypatch.setattr(ra, "load_snapshot", lambda *_a, **_kw: (IDLE, 60.0))
    monkeypatch.setattr(ra, "operator_disabled", lambda *_a, **_kw: set())
    buf = io.StringIO()
    lead = "11111111-1111-4111-8111-111111111111"
    with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", io.StringIO()):
        rc = ra.main(["plan", "--kinds", "code", "--lead", lead, "--slice", "s1", "--cwd", "/w", "--json"])
    assert rc == 0
    sl = json.loads(buf.getvalue())["slices"][0]
    assert sl["deferred"] is True
    assert any(w.startswith("DEFER, do not launch yet") for w in sl["dispatch_warnings"])
    assert "--target-host" not in sl["dispatch"]


# --- the beacon's own verdict (which also feeds the build offloader's `admit_builds_ok`) ---

OVERLAY = """
schema_version = 1

[fleet]
default_interactive = "bigmac"

[[fleet.host]]
name = "bigmac"
server_id = "srv_bigmac"
os = "macos"
arch = "arm64"
interactive_candidate = true

[[fleet.host]]
name = "vps-hub"
server_id = "srv_vps"
os = "linux"
arch = "x86_64"
interactive_candidate = false
max_agents_headless = 14
memory_cap_gb = 18
{extra}
"""


def _profile(tmp_path: Path, monkeypatch, extra: str = "") -> dict[str, Any]:
    for k in ("LW_ADMIT_PER_CORE", "LW_BOOST_PER_CORE", "LW_LOAD_PER_CORE", "LW_MAX_AGENTS"):
        monkeypatch.delenv(k, raising=False)
    overlay = tmp_path / "fleet.toml"
    overlay.write_text(OVERLAY.format(extra=extra), encoding="utf-8")
    os.chmod(overlay, 0o600)
    fstate = tmp_path / "fleet-state"
    fstate.mkdir()
    (fstate / "interactive-host.json").write_text(json.dumps({
        "schema_version": 1, "interactive_host": "bigmac", "previous_host": "none", "nats_seq": 5, "hlc_ms": 1000,
        "writer_host": "bigmac", "updated_at": "2026-12-13T00:00:00Z", "updated_by": "t", "reason": "test"}), encoding="utf-8")
    return lwf.resolve_profile(host_name="vps-hub", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=TRACKED)


def _beacon(prof: dict[str, Any], load1: float) -> dict[str, Any]:
    return lwf.build_beacon(
        profile=prof, load1=load1, cores=8, mem_total_mb=24576.0, mem_avail_mb=16000.0, churn_pages_s=None,
        pageins_s=None, swapins_s=None, running_agents=5, reserved_agents=0, active_frontier_agents=[], catalog={},
        cgroup_mem=None, power={"on_ac_power": None, "battery_pct": None}, now_ts=NOW)


def test_headless_linux_default_ceiling_refuses_workers_and_builds_at_2_4_per_core(tmp_path: Path, monkeypatch) -> None:
    """The 2026-12-13 vps-hub beacon read load 19.2 on 8 cores and was admitting under the old 5.0/core line."""
    prof = _profile(tmp_path, monkeypatch)
    assert prof["profile"] == "headless"
    assert (prof["admit_per_core"], prof["boost_per_core"], prof["load_per_core"]) == (2.0, 2.0, 3.0)
    hot = _beacon(prof, 19.2)
    assert hot["admit_workers_ok"] is False and hot["admit_builds_ok"] is False
    assert "load" in hot["refused_reasons"]
    calm = _beacon(prof, 15.9)
    assert calm["admit_workers_ok"] is True and calm["admit_builds_ok"] is True


def test_per_host_headless_override_beats_the_default_ceiling(tmp_path: Path, monkeypatch) -> None:
    prof = _profile(tmp_path, monkeypatch, "admit_per_core_headless = 1.5\nboost_per_core_headless = 1.5")
    assert prof["admit_per_core"] == 1.5 and prof["boost_per_core"] == 1.5
    assert prof["load_per_core"] == 3.0
    assert _beacon(prof, 13.0)["admit_workers_ok"] is False  # 1.63/core
    assert _beacon(prof, 11.0)["admit_workers_ok"] is True


def test_higher_headless_admit_override_raises_steer_threshold(tmp_path: Path, monkeypatch) -> None:
    prof = _profile(tmp_path, monkeypatch, "admit_per_core_headless = 4.0")
    assert prof["admit_per_core"] == 4.0
    assert prof["load_per_core"] == 4.0
