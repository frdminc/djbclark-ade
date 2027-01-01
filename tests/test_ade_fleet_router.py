"""Tests for Phase 1B-2 joint (model pool x host) fleet router."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_fleet_router as afr  # noqa: E402


def _make_snapshot(
    *,
    enabled: bool = True,
    interactive_host: str = "bigmac",
    now_ts: float = 1_700_000_000.0,
    beacons_override: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    hosts = {
        "bigmac": {
            "name": "bigmac",
            "server_id": "srv_bigmac",
            "os": "macos",
            "arch": "arm64",
            "ssh_alias": "bigmac",
            "eligible_workers": True,
            "interactive_candidate": True,
            "allow_private_repos": True,
            "memory_cap_gb": 64,
            "max_agents_headless": 20,
            "capabilities": ["macos", "xcode"],
        },
        "mac": {
            "name": "mac",
            "server_id": "srv_mac",
            "os": "macos",
            "arch": "arm64",
            "ssh_alias": "mac",
            "eligible_workers": True,
            "interactive_candidate": True,
            "allow_private_repos": True,
            "memory_cap_gb": 16,
            "max_agents_headless": 10,
            "capabilities": ["macos", "xcode"],
        },
        "vps-hub": {
            "name": "vps-hub",
            "server_id": "srv_vps",
            "os": "linux",
            "arch": "x86_64",
            "ssh_alias": "vps-hub",
            "eligible_workers": True,
            "interactive_candidate": False,
            "allow_private_repos": True,
            "memory_cap_gb": 18,
            "max_agents_headless": 14,
            "capabilities": ["linux", "gradle"],
        },
        "dann": {
            "name": "dann",
            "server_id": "srv_dann",
            "os": "linux",
            "arch": "x86_64",
            "ssh_alias": "dann",
            "eligible_workers": False,
            "interactive_candidate": False,
            "allow_private_repos": False,
            "capabilities": ["linux"],
        },
    }
    beacons: dict[str, dict[str, Any]] = {
        "bigmac": {
            "host": "bigmac",
            "ts_epoch": now_ts - 5,
            "profile": "interactive" if interactive_host == "bigmac" else "headless",
            "interactive": interactive_host == "bigmac",
            "admit_workers_ok": True,
            "running_agents": 2,
            "reserved_agents": 0,
            "max_agents": 6 if interactive_host == "bigmac" else 20,
            "load1_per_core": 1.0,
            "mem_avail_mb": 32000,
            "mem_total_mb": 65536,
            "providers_available": ["claude", "codex", "antigravity", "pi", "cursor"],
            "mcp_profiles": ["claude-mcp-chrome-devtools"],
            "provider_catalogs": {"antigravity": {"models": ["gemini-4-neon", "gemini-4-carbon"]}},
        },
        "mac": {
            "host": "mac",
            "ts_epoch": now_ts - 5,
            "profile": "interactive" if interactive_host == "mac" else "headless",
            "interactive": interactive_host == "mac",
            "admit_workers_ok": True,
            "running_agents": 1,
            "reserved_agents": 0,
            "max_agents": 4 if interactive_host == "mac" else 10,
            "load1_per_core": 0.5,
            "mem_avail_mb": 8000,
            "mem_total_mb": 16384,
            "providers_available": ["claude", "codex", "pi"],
            "mcp_profiles": [],
            "provider_catalogs": {},
        },
        "vps-hub": {
            "host": "vps-hub",
            "ts_epoch": now_ts - 5,
            "profile": "headless",
            "interactive": False,
            "admit_workers_ok": True,
            "running_agents": 1,
            "reserved_agents": 0,
            "max_agents": 14,
            "load1_per_core": 0.4,
            "mem_avail_mb": 12000,
            "mem_total_mb": 18432,
            "providers_available": ["claude", "codex", "antigravity", "pi"],
            "mcp_profiles": [],
            "provider_catalogs": {"antigravity": {"models": ["gemini-4-neon", "gemini-4-carbon"]}},
        },
    }
    if beacons_override:
        beacons.update(beacons_override)
    return {
        "settings": {
            "enabled": enabled,
            "beacon_stale_seconds": 90.0,
            "beacon_future_skew_seconds": 10.0,
            "max_host_rank_tradeoff": 2,
            "default_interactive": "bigmac",
        },
        "hosts": hosts,
        "interactive_host": interactive_host,
        "beacons": beacons,
    }


def test_prefers_non_interactive_tier1_and_excludes_dann() -> None:
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    cands = [
        {"service": "antigravity-neon", "provider": "antigravity", "model": "gemini-4-neon", "rank": 2},
        {"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 3},
    ]
    hp = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps", "srv_dann"},
        now_ts=now_ts,
    )
    assert hp.target_host == "vps-hub"
    assert hp.is_remote is True
    assert hp.host_tier == "non-interactive"
    assert "not_eligible_workers" in hp.host_candidates_rejected["dann"]


def test_frontier_is_100pct_pool_primary_and_spills_to_interactive_rather_than_downgrading() -> None:
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    # Remove antigravity from vps-hub so ONLY interactive bigmac has the winning frontier pool!
    snap["beacons"]["vps-hub"]["providers_available"] = ["claude", "codex"]
    cands = [
        {"service": "antigravity-carbon", "provider": "antigravity", "model": "gemini-4-carbon", "rank": 1},
        {"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 2},
    ]
    hp = afr.select_host_for_slice(
        kind="frontier",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp.target_host == "bigmac"
    assert hp.selected_service == "antigravity-carbon"
    assert hp.host_tier == "interactive"


def test_max_host_rank_tradeoff_prevents_quality_cliff() -> None:
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    # Only interactive bigmac has rank-2 antigravity; headless hosts only have rank-20 composer -> gap 18 > 2 -> spill to bigmac!
    snap["beacons"]["vps-hub"]["providers_available"] = ["cursor"]
    snap["beacons"]["mac"]["providers_available"] = ["cursor"]
    cands = [
        {"service": "antigravity-neon", "provider": "antigravity", "model": "gemini-4-neon", "rank": 2},
        {"service": "cursor-composer", "provider": "cursor", "model": "composer-2.5", "rank": 20},
    ]
    hp = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp.target_host == "bigmac"
    assert hp.selected_service == "antigravity-neon"
    assert "rank_tradeoff_exceeded" in hp.host_reason


def test_ui_automation_defaults_to_macos_and_stale_beacon_rejected() -> None:
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    cands = [{"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 1}]
    # ui-automation -> macos -> skips linux vps-hub, picks headless mac!
    hp = afr.select_host_for_slice(
        kind="ui-automation",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp.target_host == "mac"
    assert any("os_mismatch" in r for r in hp.host_candidates_rejected["vps-hub"])

    # Make mac beacon stale (> 90 s) -> rejected fail-closed, spills to bigmac!
    snap["beacons"]["mac"]["ts_epoch"] = now_ts - 120
    hp2 = afr.select_host_for_slice(
        kind="ui-automation",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp2.target_host == "bigmac"
    assert any("stale_beacon" in r for r in hp2.host_candidates_rejected["mac"])


def test_linux_origin_stays_local_in_phase1_and_dispatch_flag_injection() -> None:
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    cands = [{"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 1}]
    hp = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="vps-hub",
        caller_os="linux",
        online_server_ids={"srv_mac", "srv_bigmac"},
        now_ts=now_ts,
    )
    assert hp.target_host == "vps-hub"
    assert hp.is_remote is False
    assert "no_phase1_transport_from_linux" in hp.host_candidates_rejected["mac"]

    cmd = "ade-worker-run --lead L --slice s -- paseo run --agent codex"
    assert afr.inject_target_host_flag(cmd, "vps-hub") == "ade-worker-run --lead L --slice s --target-host vps-hub -- paseo run --agent codex"


def test_load_fleet_snapshot_unwraps_coord_daemon_caches(tmp_path: Path) -> None:
    overlay = tmp_path / "fleet.toml"
    overlay.write_text(
        '[fleet]\nenabled = true\n[[fleet.host]]\nname = "vps-hub"\nserver_id = "srv_vps"\nos = "linux"\neligible_workers = true\n',
        encoding="utf-8",
    )
    cdir = tmp_path / "coord"
    cdir.mkdir()
    (cdir / "fleet_interactive_cache.json").write_text(
        json.dumps({"key": "interactive", "seq": 4, "record": {"interactive_host": "mac", "nats_seq": 4, "hlc_ms": 5000, "writer_host": "mac"}}),
        encoding="utf-8",
    )
    (cdir / "fleet_beacons.json").write_text(
        json.dumps({"beacons": {"vps-hub": {"seq": 9, "beacon": {"host": "vps-hub", "ts_epoch": 100.0, "admit_workers_ok": True}}}}),
        encoding="utf-8",
    )
    snap = afr.load_fleet_snapshot(
        overlay_path=overlay,
        fleet_state_dir=tmp_path / "fstate",
        coord_state_dir=cdir,
        local_beacon_path=tmp_path / "none.json",
    )
    assert snap["interactive_host"] == "mac"
    assert snap["beacons"]["vps-hub"]["admit_workers_ok"] is True


def test_peer_status_unknown_fails_closed_and_route_agent_plan_integration(tmp_path: Path, monkeypatch) -> None:
    """When online_server_ids is None, remote peers are rejected fail-closed; plan CLI emits --target-host."""
    import io
    from unittest import mock

    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    cands = [{"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 1}]
    hp = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids=None,
        now_ts=now_ts,
    )
    assert hp.target_host == "bigmac"
    assert "peer_status_unknown" in hp.host_candidates_rejected["vps-hub"]
    assert "peer_status_unknown" in hp.host_candidates_rejected["mac"]

    # End-to-end route_agent.py plan --json integration with mocked fleet snapshot and online peers.
    import route_agent as ra  # noqa: PLC0415
    sys.path.insert(0, str(ROOT / "tests"))
    from test_route_agent import IDLE  # noqa: PLC0415

    lead = "11111111-1111-4111-8111-111111111111"
    monkeypatch.setattr(afr, "load_fleet_snapshot", lambda *_a, **_kw: _make_snapshot(interactive_host="bigmac", now_ts=now_ts))
    monkeypatch.setattr(afr, "read_online_server_ids", lambda *_a, **_kw: {"srv_mac", "srv_vps"})
    monkeypatch.setattr(afr, "local_host_name", lambda: "bigmac")
    monkeypatch.setattr(afr.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(afr.time, "time", lambda: now_ts)
    monkeypatch.setattr(ra, "load_snapshot", lambda *_a, **_kw: (IDLE, 60.0))
    monkeypatch.setattr(ra, "operator_disabled", lambda *_a, **_kw: set())
    # Also test with --local-only vs auto placement!
    buf = io.StringIO()
    with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", io.StringIO()):
        rc = ra.main(["plan", "--kinds", "code", "--lead", lead, "--slice", "s1", "--cwd", "/w", "--json"])
    assert rc == 0
    doc = json.loads(buf.getvalue())
    sl = doc["slices"][0]
    assert sl["target_host"] in ("vps-hub", "mac")
    assert f"--target-host {sl['target_host']}" in sl["dispatch"]

    # Verify the emitted dispatch command parses cleanly through real bin/ade-worker-run's CLI parser!
    import importlib.machinery  # noqa: PLC0415
    import importlib.util  # noqa: PLC0415
    import shlex  # noqa: PLC0415

    awr_path = BIN / "ade-worker-run"
    loader = importlib.machinery.SourceFileLoader("ade_worker_run_chk", str(awr_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None and spec.loader is not None
    awr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(awr)
    captured_awr: list[tuple[Any, list[str]]] = []
    monkeypatch.setattr(awr, "launch", lambda opts, rest: captured_awr.append((opts, rest)) or 0)
    dispatched_argv = shlex.split(sl["dispatch"])[1:] + ["Check repo"]
    assert awr.main(dispatched_argv) == 0
    assert len(captured_awr) == 1
    assert captured_awr[0][0].target_host == sl["target_host"]

    buf_local = io.StringIO()
    with mock.patch("sys.stdout", buf_local), mock.patch("sys.stderr", io.StringIO()):
        rc2 = ra.main(["plan", "--kinds", "code", "--lead", lead, "--slice", "s1", "--cwd", "/w", "--local-only", "--json"])
    assert rc2 == 0
    sl2 = json.loads(buf_local.getvalue())["slices"][0]
    assert sl2["target_host"] == "bigmac"
    assert "--target-host" not in sl2["dispatch"]


def test_primary_plan_service_not_overridden_on_same_tier_and_malformed_beacon_safe() -> None:
    """plan()'s primary service (plan_order=0) must win on Tier 1 over a lower static-rank alternative,
    and malformed beacons / missing server_id must fail closed cleanly without raising."""
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    # Suppose plan() chose claude (static rank 3) over codex (static rank 1) because codex was quota-pressured.
    cands = [
        {"service": "claude", "provider": "claude", "model": "claude-sonnet-5-5", "rank": 3},
        {"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 1},
    ]
    hp = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp.host_tier == "non-interactive"
    assert hp.selected_service == "claude"  # MUST NOT override plan()'s primary service!

    # Malformed beacon fields + missing server_id on remote host fail closed without crashing.
    snap_bad = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    snap_bad["beacons"]["vps-hub"]["running_agents"] = "not-a-number"
    snap_bad["hosts"]["mac"]["server_id"] = ""
    hp_bad = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap_bad,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert "malformed_beacon" in hp_bad.host_candidates_rejected["vps-hub"]
    assert "missing_server_id" in hp_bad.host_candidates_rejected["mac"]
    assert hp_bad.target_host == "bigmac"


def test_multi_slice_wave_spreads_across_hosts_respecting_max_agents(monkeypatch) -> None:
    """A multi-slice plan wave must account for per-wave host reservations and spill when a Tier-1 host fills."""
    import io  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415
    import route_agent as ra  # noqa: PLC0415
    sys.path.insert(0, str(ROOT / "tests"))
    from test_route_agent import IDLE  # noqa: PLC0415

    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    # Give vps-hub exactly 1 free slot (running=13, max=14) and mac 1 free slot (running=9, max=10),
    # and make all providers available on both Tier-1 hosts so all 3 code slices compete for Tier-1 slots.
    snap["beacons"]["vps-hub"]["running_agents"] = 13
    snap["beacons"]["vps-hub"]["reserved_agents"] = 0
    snap["beacons"]["vps-hub"]["max_agents"] = 14
    snap["beacons"]["vps-hub"]["providers_available"] = ["claude", "codex", "antigravity", "pi", "cursor"]
    snap["beacons"]["mac"]["running_agents"] = 9
    snap["beacons"]["mac"]["reserved_agents"] = 0
    snap["beacons"]["mac"]["max_agents"] = 10
    snap["beacons"]["mac"]["providers_available"] = ["claude", "codex", "antigravity", "pi", "cursor"]

    lead = "11111111-1111-4111-8111-111111111111"
    monkeypatch.setattr(afr, "load_fleet_snapshot", lambda *_a, **_kw: snap)
    monkeypatch.setattr(afr, "read_online_server_ids", lambda *_a, **_kw: {"srv_mac", "srv_vps"})
    monkeypatch.setattr(afr, "local_host_name", lambda: "bigmac")
    monkeypatch.setattr(afr.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(afr.time, "time", lambda: now_ts)
    monkeypatch.setattr(ra, "load_snapshot", lambda *_a, **_kw: (IDLE, 60.0))
    monkeypatch.setattr(ra, "operator_disabled", lambda *_a, **_kw: set())

    buf = io.StringIO()
    with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", io.StringIO()):
        rc = ra.main([
            "plan", "--kinds", "code,code,code",
            "--lead", lead, "--slice", "s1", "--slice", "s2", "--slice", "s3",
            "--cwd", "/w", "--json",
        ])
    assert rc == 0
    targets = [s["target_host"] for s in json.loads(buf.getvalue())["slices"]]
    # Slice 1 + 2 take the single free slots on vps-hub and mac; slice 3 spills to bigmac!
    assert set(targets[:2]) == {"vps-hub", "mac"}
    assert targets[2] == "bigmac"


def test_host_catalog_gate_matches_versioned_claude_families():
    beacon = {"provider_catalogs": {"pi": {"models": [
        "anthropic/claude-opus-5-6", "anthropic/claude-sonnet-5-6[1m]", "other/claude-haiku-5-5",
    ]}}}
    assert afr.host_supports_provider(beacon, "pi", model_family="anthropic/claude-opus-* --effort high")[0]
    assert not afr.host_supports_provider(beacon, "pi", model_family="anthropic/claude-sonnet-*")[0]
    assert not afr.host_supports_provider(beacon, "pi", model_family="anthropic/claude-haiku-*")[0]


def test_concrete_model_catalog_gate_and_tradeoff_without_tier2() -> None:
    """Concrete model IDs are checked against provider_catalogs, and max_host_rank_tradeoff still
    protects primary quality even when no Tier-2 host is eligible."""
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    # vps-hub catalog lacks gemini-5-neon; bigmac has it.
    snap["beacons"]["vps-hub"]["provider_catalogs"] = {"antigravity": {"models": ["gemini-4-carbon"]}}
    snap["beacons"]["bigmac"]["provider_catalogs"] = {"antigravity": {"models": ["gemini-5-neon"]}}
    snap["beacons"]["mac"]["providers_available"] = ["codex"]

    cands_concrete = [
        {"service": "antigravity-neon", "provider": "antigravity", "model": "gemini-5-neon", "rank": 1},
    ]
    hp_c = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands_concrete,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp_c.target_host == "bigmac"

    # Now make bigmac (Tier 2) ineligible too, and offer a low-ranked rank-5 Tier-1 alternative (> tradeoff=2):
    # router MUST fall back to primary on local host rather than silently downgrading by 4 ranks!
    snap["beacons"]["bigmac"]["admit_workers_ok"] = False
    cands_drop = [
        {"service": "antigravity-neon", "provider": "antigravity", "model": "gemini-5-neon", "rank": 1},
        {"service": "codex", "provider": "codex", "model": "gpt-6.2-luna", "rank": 5},
    ]
    hp_drop = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands_drop,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp_drop.target_host == "bigmac"
    assert hp_drop.selected_service == "antigravity-neon"
    assert "rank_tradeoff_exceeded_fallback_local" in hp_drop.host_reason


@pytest.mark.parametrize("requested", ["dann", "bigmac"])
def test_cli_hard_constraint_unsatisfied_and_explicit_host_warnings(monkeypatch, requested) -> None:
    """Unsatisfied --os/--require-cap on local fallback and ineligible --host warn loudly on stderr."""
    import io  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415
    import route_agent as ra  # noqa: PLC0415
    sys.path.insert(0, str(ROOT / "tests"))
    from test_route_agent import IDLE  # noqa: PLC0415

    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    lead = "11111111-1111-4111-8111-111111111111"
    monkeypatch.setattr(afr, "load_fleet_snapshot", lambda *_a, **_kw: snap)
    monkeypatch.setattr(afr, "read_online_server_ids", lambda *_a, **_kw: {"srv_mac", "srv_vps"})
    monkeypatch.setattr(afr, "local_host_name", lambda: "bigmac")
    monkeypatch.setattr(afr.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(afr.time, "time", lambda: now_ts)
    monkeypatch.setattr(ra, "load_snapshot", lambda *_a, **_kw: (IDLE, 60.0))
    monkeypatch.setattr(ra, "operator_disabled", lambda *_a, **_kw: set())

    out_buf, err_buf = io.StringIO(), io.StringIO()
    with mock.patch("sys.stdout", out_buf), mock.patch("sys.stderr", err_buf):
        rc = ra.main([
            "plan", "--kinds", "code", "--lead", lead, "--slice", "s1", "--cwd", "/w",
            "--os", "linux", "--require-cap", "gpu", "--host", requested, "--json",
        ])
    assert rc == 0
    sl = json.loads(out_buf.getvalue())["slices"][0]
    assert "constraint_unsatisfied:" in sl["host_reason"]
    assert "os_mismatch:macos!=linux" in sl["host_reason"]
    assert "missing_caps:gpu" in sl["host_reason"]
    err = err_buf.getvalue()
    assert f"requested --host {requested} ineligible" in err
    assert any(f"requested --host {requested} ineligible" in warning for warning in sl["dispatch_warnings"])
    assert not sl["dispatch"]
    assert "does not satisfy constraints" in err

    # Tier-2-only alternative exceeding max_host_rank_tradeoff must also fall back to primary-local.
    snap_t2 = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    snap_t2["beacons"]["vps-hub"]["admit_workers_ok"] = False
    snap_t2["beacons"]["mac"]["admit_workers_ok"] = False
    snap_t2["beacons"]["bigmac"]["providers_available"] = ["codex"]
    hp_t2 = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=[
            {"service": "antigravity-neon", "provider": "antigravity", "model": "gemini-4-neon", "rank": 1},
            {"service": "codex", "provider": "codex", "model": "gpt-6.2-luna", "rank": 6},
        ],
        snapshot=snap_t2,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp_t2.selected_service == "antigravity-neon"
    assert "rank_tradeoff_exceeded_tier2_fallback_local" in hp_t2.host_reason

    # Mixed Tier-1 + Tier-2 where BOTH only have the low-ranked alternative must also compare against primary_rank.
    snap_mix = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    snap_mix["beacons"]["vps-hub"]["providers_available"] = ["codex"]
    snap_mix["beacons"]["mac"]["providers_available"] = ["codex"]
    snap_mix["beacons"]["bigmac"]["providers_available"] = ["codex"]
    hp_mix = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=[
            {"service": "antigravity-neon", "provider": "antigravity", "model": "gemini-4-neon", "rank": 1},
            {"service": "codex", "provider": "codex", "model": "gpt-6.2-luna", "rank": 6},
        ],
        snapshot=snap_mix,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp_mix.target_host == "bigmac"
    assert hp_mix.selected_service == "antigravity-neon"
    assert "rank_tradeoff_exceeded_fallback_local" in hp_mix.host_reason


def test_auto_frontier_pins_local_without_nats_ledger_and_routes_remote_with_nats(monkeypatch) -> None:
    """Auto-placed frontier slices stay local when shared NATS ledger is off, and route remote when active."""
    import io  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415
    import route_agent as ra  # noqa: PLC0415
    sys.path.insert(0, str(ROOT / "tests"))
    from test_route_agent import IDLE  # noqa: PLC0415

    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    lead = "11111111-1111-4111-8111-111111111111"
    monkeypatch.setattr(afr, "load_fleet_snapshot", lambda *_a, **_kw: snap)
    monkeypatch.setattr(afr, "read_online_server_ids", lambda *_a, **_kw: {"srv_mac", "srv_vps"})
    monkeypatch.setattr(afr, "local_host_name", lambda: "bigmac")
    monkeypatch.setattr(afr.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(afr.time, "time", lambda: now_ts)
    monkeypatch.setattr(ra, "load_snapshot", lambda *_a, **_kw: (IDLE, 60.0))
    monkeypatch.setattr(ra, "operator_disabled", lambda *_a, **_kw: set())

    # 1. NATS ledger disabled -> auto frontier stays local!
    monkeypatch.setattr(ra._ledger, "_resolve_nats_backend", lambda *_a, **_kw: None)
    buf1 = io.StringIO()
    with mock.patch("sys.stdout", buf1), mock.patch("sys.stderr", io.StringIO()):
        rc1 = ra.main(["plan", "--kinds", "frontier", "--lead", lead, "--slice", "f1", "--cwd", "/w", "--json"])
    assert rc1 == 0
    sl1 = json.loads(buf1.getvalue())["slices"][0]
    assert sl1["target_host"] == "bigmac"
    assert sl1["host_reason"] == "pinned_local"
    assert "--target-host" not in (sl1["dispatch"] or "")

    # 2. NATS ledger enabled -> auto frontier places on Tier-1 remote host!
    import types  # noqa: PLC0415
    monkeypatch.setattr(ra._ledger, "_resolve_nats_backend", lambda *_a, **_kw: types.SimpleNamespace(get=lambda: (0, None)))
    buf2 = io.StringIO()
    with mock.patch("sys.stdout", buf2), mock.patch("sys.stderr", io.StringIO()):
        rc2 = ra.main(["plan", "--kinds", "frontier", "--lead", lead, "--slice", "f1", "--cwd", "/w", "--json"])
    assert rc2 == 0
    sl2 = json.loads(buf2.getvalue())["slices"][0]
    assert sl2["target_host"] in ("vps-hub", "mac")
    assert f"--target-host {sl2['target_host']}" in (sl2["dispatch"] or "")


def test_capacity_score_effective_ram_cgroup_and_pressure_penalties() -> None:
    # Same ~19% RAM ratio, but bigmac (12 GiB free) must strongly outscore mac (3 GiB free).
    bigmac_cfg = {"name": "bigmac", "os": "macos", "memory_cap_gb": 64, "max_agents_headless": 16}
    mac_cfg = {"name": "mac", "os": "macos", "memory_cap_gb": 16, "max_agents_headless": 16}
    bigmac_b = {"max_agents": 16, "running_agents": 0, "load1_per_core": 0.5, "mem_avail_mb": 12288, "mem_total_mb": 65536}
    mac_b = {"max_agents": 16, "running_agents": 0, "load1_per_core": 0.5, "mem_avail_mb": 3072, "mem_total_mb": 16384}
    assert afr._capacity_score(bigmac_b, bigmac_cfg) > afr._capacity_score(mac_b, mac_cfg) + 0.25

    # Linux cgroup v2 slice cap constrains effective available RAM even if host mem_avail_mb is high.
    vps_cfg = {"name": "vps-hub", "os": "linux", "memory_cap_gb": 24, "max_agents_headless": 12}
    vps_open = {"max_agents": 12, "running_agents": 0, "load1_per_core": 0.5, "mem_avail_mb": 16000, "mem_total_mb": 24576}
    vps_tight = {
        **vps_open,
        "slice_mem_max_mb": 18432,
        "slice_non_reclaimable_mb": 17408,  # only 1 GiB left inside agents.slice!
        "slice_psi_full_avg10": 25.0,
    }
    assert afr._capacity_score(vps_open, vps_cfg) > afr._capacity_score(vps_tight, vps_cfg) + 0.5

    # macOS compressor churn / pageins / swapins penalize host score.
    mac_thrashing = {
        **bigmac_b,
        "compressor_churn_pages_s": 25000.0,
        "pageins_s": 3500.0,
        "swapins_s": 200.0,
    }
    assert afr._capacity_score(bigmac_b, bigmac_cfg) > afr._capacity_score(mac_thrashing, bigmac_cfg) + 0.5


def test_warm_repo_locality_and_hybrid_affinity_selection() -> None:
    now_ts = 1_700_000_000.0
    # 1. Equal capacity between mac and vps-hub: warm_repo on mac wins for that repo!
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    snap["beacons"]["mac"].update({"running_agents": 1, "max_agents": 14, "load1_per_core": 0.4, "mem_avail_mb": 12000, "mem_total_mb": 18432, "warm_repos": ["tendcf"]})
    snap["beacons"]["vps-hub"].update({"running_agents": 1, "max_agents": 14, "load1_per_core": 0.4, "mem_avail_mb": 12000, "mem_total_mb": 18432, "warm_repos": []})
    cands = [{"service": "codex", "provider": "codex", "model": "gpt-6.2-sol", "rank": 1}]
    hp_warm = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        repo_name="tendcf",
        now_ts=now_ts,
    )
    assert hp_warm.target_host == "mac"

    # 2. Without warm_repo, hybrid affinity prefers headless Linux vps-hub over mac on equal capacity.
    hp_bg = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        repo_name="other-repo",
        now_ts=now_ts,
    )
    assert hp_bg.target_host == "vps-hub"

    # 3. With interactive_host="none", heavy xcode cap prefers 64 GiB headless bigmac over 16 GiB mac!
    snap2 = _make_snapshot(interactive_host="none", now_ts=now_ts)
    snap2["beacons"]["bigmac"].update({"running_agents": 1, "max_agents": 16, "load1_per_core": 0.5, "mem_avail_mb": 12000, "mem_total_mb": 65536})
    snap2["beacons"]["mac"].update({"running_agents": 1, "max_agents": 16, "load1_per_core": 0.5, "mem_avail_mb": 12000, "mem_total_mb": 16384})
    hp_heavy = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap2,
        caller_host="mac",
        caller_os="macos",
        required_caps=["xcode"],
        online_server_ids={"srv_bigmac", "srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp_heavy.target_host == "bigmac"


def test_route_agent_plan_resolves_canonical_repo_from_worktree_for_warm_repo_locality(
    tmp_path: Path, monkeypatch
) -> None:
    """Planning from a linked worktree (`tendcf-feature-wt`) or without `--cwd` resolves canonical repo slug."""
    import io
    import subprocess
    from unittest import mock
    import route_agent as ra

    main_repo = tmp_path / "tendcf"
    wt_repo = tmp_path / "tendcf-feature-wt"
    subprocess.run(["git", "init", str(main_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(main_repo), "config", "user.email", "t@e.com"], check=True)
    subprocess.run(["git", "-C", str(main_repo), "config", "user.name", "T"], check=True)
    (main_repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(main_repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(main_repo), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(main_repo), "worktree", "add", "-b", "feat", str(wt_repo)], check=True, capture_output=True)

    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    # Give mac and vps-hub identical capacity, with warm_repos=["tendcf"] ONLY on mac!
    snap["beacons"]["mac"].update({"running_agents": 1, "max_agents": 14, "load1_per_core": 0.4, "mem_avail_mb": 12000, "mem_total_mb": 18432, "warm_repos": ["tendcf"]})
    snap["beacons"]["vps-hub"].update({"running_agents": 1, "max_agents": 14, "load1_per_core": 0.4, "mem_avail_mb": 12000, "mem_total_mb": 18432, "warm_repos": []})

    IDLE = {
        "codex": {"remaining": 90.0, "resets_in_s": 7200, "pace": "under", "source": "test"},
    }
    lead = "11111111-1111-4111-8111-111111111111"
    monkeypatch.setattr(afr, "load_fleet_snapshot", lambda *_a, **_kw: snap)
    monkeypatch.setattr(afr, "read_online_server_ids", lambda *_a, **_kw: {"srv_mac", "srv_vps"})
    monkeypatch.setattr(afr, "local_host_name", lambda: "bigmac")
    monkeypatch.setattr(afr.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(afr.time, "time", lambda: now_ts)
    monkeypatch.setattr(ra, "load_snapshot", lambda *_a, **_kw: (IDLE, 60.0))
    monkeypatch.setattr(ra, "operator_disabled", lambda *_a, **_kw: set())

    buf = io.StringIO()
    with mock.patch("sys.stdout", buf), mock.patch("sys.stderr", io.StringIO()):
        rc = ra.main(["plan", "--kinds", "code", "--lead", lead, "--slice", "s1", "--cwd", str(wt_repo), "--json"])
    assert rc == 0
    sl = json.loads(buf.getvalue())["slices"][0]
    assert sl["target_host"] == "mac"


def test_capacity_score_oom_zero_not_masked_interactive_load_limit_and_no_zero_clamp() -> None:
    # 1. Host mem_avail_mb == 0 (OOM) must NOT be replaced by slice_avail!
    vps_cfg = {"name": "vps-hub", "os": "linux", "memory_cap_gb": 24, "max_agents_headless": 12}
    vps_oom = {
        "max_agents": 12,
        "running_agents": 12,
        "load1_per_core": 5.0,
        "mem_avail_mb": 0.0,
        "mem_total_mb": 24576.0,
        "slice_mem_max_mb": 18432.0,
        "slice_non_reclaimable_mb": 2000.0,
        "slice_psi_full_avg10": 50.0,
    }
    # Zero free ratio, zero load headroom, zero mem headroom (0.0 not masked), -0.50 PSI + 0.15 affinity -> negative!
    s_oom = afr._capacity_score(vps_oom, vps_cfg, kind="lead")
    assert s_oom < 0.0

    # 2. Interactive Mac at 2.4/core (96% of its 2.5 limit) has much less load headroom than headless at 2.4/core (6.0 limit).
    bigmac_cfg = {"name": "bigmac", "os": "macos", "memory_cap_gb": 64, "max_agents_headless": 16}
    b_inter = {"interactive": True, "profile": "interactive", "max_agents": 6, "running_agents": 3, "load1_per_core": 2.4, "mem_avail_mb": 16384, "mem_total_mb": 65536}
    b_head = {"interactive": False, "profile": "headless", "max_agents": 6, "running_agents": 3, "load1_per_core": 2.4, "mem_avail_mb": 16384, "mem_total_mb": 65536}
    assert afr._capacity_score(b_head, bigmac_cfg) > afr._capacity_score(b_inter, bigmac_cfg) + 0.4


def test_phase2c_linux_origin_lifts_transport_gate_only_when_rpc_exec_ready() -> None:
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(interactive_host="bigmac", now_ts=now_ts)
    cands = [{"service": "claude", "provider": "claude", "model": "claude-sonnet-5-5", "rank": 1}]

    # Without rpc_exec_ready on target mac beacon, vps-hub stays blocked with no_phase1_transport_from_linux.
    hp_off = afr.select_host_for_slice(
        kind="ui-automation",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="vps-hub",
        caller_os="linux",
        online_server_ids={"srv_mac", "srv_bigmac"},
        caller_rpc_ready=True,
        now_ts=now_ts,
    )
    assert "no_phase1_transport_from_linux" in hp_off.host_candidates_rejected["mac"]

    # With rpc_exec_ready=True on headless mac beacon AND caller_rpc_ready=True, vps-hub routes macOS UI work to mac!
    snap["beacons"]["mac"]["rpc_exec_ready"] = True
    hp_on = afr.select_host_for_slice(
        kind="ui-automation",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="vps-hub",
        caller_os="linux",
        online_server_ids={"srv_mac", "srv_bigmac"},
        caller_rpc_ready=True,
        now_ts=now_ts,
    )
    assert hp_on.target_host == "mac"
    assert hp_on.is_remote is True

    # If caller coord.sock is down (caller_rpc_ready=False), stays blocked!
    hp_no_sock = afr.select_host_for_slice(
        kind="ui-automation",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="vps-hub",
        caller_os="linux",
        online_server_ids={"srv_mac", "srv_bigmac"},
        caller_rpc_ready=False,
        now_ts=now_ts,
    )
    assert "no_phase1_transport_from_linux" in hp_no_sock.host_candidates_rejected["mac"]


def test_resolve_caller_rpc_ready_checks_live_listening_socket(tmp_path: Path, monkeypatch) -> None:
    import os
    import socket
    import tempfile

    # 1. Nonexistent configured socket -> False (fail closed)
    monkeypatch.setenv("ADE_FLEET_COORD_SOCK", str(tmp_path / "missing.sock"))
    assert afr._resolve_caller_rpc_ready(None) is False

    # 2. Live listening Unix socket -> True; closed/stale socket -> False!
    with tempfile.TemporaryDirectory(prefix="rpcr-", dir="/tmp") as sdir:
        os.chmod(sdir, 0o700)
        sock_path = Path(sdir) / "coord.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(4)
        monkeypatch.setenv("ADE_FLEET_COORD_SOCK", str(sock_path))
        try:
            assert afr._resolve_caller_rpc_ready(None) is True
        finally:
            srv.close()
        # Stale socket file still on disk after daemon stopped -> False!
        assert sock_path.exists()
        assert afr._resolve_caller_rpc_ready(None) is False













@pytest.mark.parametrize(
    ("case", "target", "reason"),
    [
        ("heavy", "bigmac", "memory_heavy_preferred("),
        ("normal", "vps-hub", "tier1_non_interactive("),
        ("stale", "vps-hub", "memory_heavy_fallback:"),
        ("refused", "vps-hub", "memory_heavy_fallback:"),
        ("full", "vps-hub", "memory_heavy_fallback:"),
        ("provider", "vps-hub", "memory_heavy_fallback:"),
        ("offline", "vps-hub", "memory_heavy_fallback:"),
        ("frontier", "vps-hub", "memory_heavy_fallback:"),
        ("slice", "mac", "memory_heavy_fallback:"),
        ("macos_required", "mac", "memory_heavy_fallback:"),
        ("local", "origin", "memory_heavy_fallback:"),
    ],
)
def test_memory_placement(case: str, target: str, reason: str) -> None:
    now = 1_700_000_000.0
    snap = _make_snapshot(now_ts=now)
    snap["hosts"]["bigmac"]["memory_preferred"] = True
    beacons = snap["beacons"]
    bigmac = beacons["bigmac"]
    online = {"srv_mac", "srv_bigmac", "srv_vps"}
    if case == "heavy":
        # Preference wins even when other hosts have more free memory.
        bigmac["mem_avail_mb"] = 4000
    elif case == "stale":
        bigmac["ts_epoch"] = now - 100
    elif case == "refused":
        bigmac.update(admit_workers_ok=False, refused_reasons=["mem_free_mb"])
    elif case == "full":
        bigmac["reserved_agents"] = bigmac["max_agents"] - bigmac["running_agents"]
    elif case in ("provider", "frontier"):
        bigmac["providers_available"] = ["claude"]
    elif case in ("offline", "slice"):
        online.remove("srv_bigmac")
        if case == "slice":
            beacons["vps-hub"].update(slice_mem_max_mb=10000, slice_non_reclaimable_mb=7000)
    elif case == "macos_required":
        online.remove("srv_bigmac")
    elif case == "local":
        online.clear()

    candidates = [{"service": "codex", "provider": "codex", "model": "winner", "rank": 1}]
    if case == "frontier":
        candidates.append({"service": "claude", "provider": "claude", "model": "alternative", "rank": 2})
    placement = afr.select_host_for_slice(
        kind="frontier" if case == "frontier" else "code",
        mem="normal" if case == "normal" else "heavy",
        ranked_candidates=candidates,
        snapshot=snap,
        caller_host="origin",
        caller_os="macos",
        requested_os="macos" if case == "macos_required" else None,
        online_server_ids=online,
        now_ts=now,
    )
    assert placement.target_host == target
    assert placement.host_reason.startswith(reason)
    if case in ("stale", "refused", "full", "provider", "offline", "frontier"):
        assert placement.host_candidates_rejected["bigmac"]
    if case == "heavy":
        assert placement.host_tier == "interactive"
    if case == "macos_required":
        assert "os_mismatch:linux!=macos" in placement.host_candidates_rejected["vps-hub"]
    if case == "frontier":
        assert placement.selected_model == "winner"


def test_load_json_safe_nofollow_bounds_and_strict_parser(tmp_path: Path, monkeypatch) -> None:
    import errno
    import os

    valid = tmp_path / "ok.json"
    valid.write_text('{"emoji": "\\ud83d\\ude00", "n": 42}', encoding="utf-8")
    assert afr._load_json_safe(valid) == {"emoji": "\U0001f600", "n": 42}

    # Symlinked leaf and symlinked parent directory are rejected.
    sym_leaf = tmp_path / "sym.json"
    sym_leaf.symlink_to(valid)
    assert afr._load_json_safe(sym_leaf) is None

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    inner = real_dir / "inner.json"
    inner.write_text('{"ok": true}', encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    assert afr._load_json_safe(link_dir / "inner.json") is None

    # Non-regular files (directory and FIFO) are rejected.
    assert afr._load_json_safe(real_dir) is None
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "pipe.json"
        os.mkfifo(fifo)
        assert afr._load_json_safe(fifo) is None

    # Oversized JSON payload is rejected.
    big = tmp_path / "big.json"
    big.write_bytes(b'"' + b"a" * (afr._MAX_JSON_BYTES + 1) + b'"')
    assert afr._load_json_safe(big) is None

    # Strict parser rejects non-finite constants, overflow floats, dup keys, huge ints, surrogates, and depth.
    bad_payloads = [
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e500}',
        '{"a": 1, "a": 2}',
        '{"a": ' + ("9" * 4500) + "}",
        '{"a": "\\ud800"}',
        '{"\\udc00": 1}',
        ("[" * (afr._MAX_STRUCT_DEPTH + 1)) + ("]" * (afr._MAX_STRUCT_DEPTH + 1)),
    ]
    for idx, payload in enumerate(bad_payloads):
        p = tmp_path / f"bad_{idx}.json"
        p.write_text(payload, encoding="utf-8")
        assert afr._load_json_safe(p) is None, payload

    # Raw invalid UTF-8 / CESU-8 surrogate bytes are rejected.
    cesu = tmp_path / "cesu.json"
    cesu.write_bytes(b'{"a": "\xed\xa0\x80"}')
    assert afr._load_json_safe(cesu) is None

    # Raw lone surrogate in str input to _loads_strict_json is rejected.
    with pytest.raises(ValueError):
        afr._loads_strict_json('{"a": "\ud800"}')

    # Path traversal, NUL, and lone surrogate paths are rejected.
    assert afr._load_json_safe(tmp_path / "real_dir" / ".." / "ok.json") is None
    assert afr._load_json_safe(Path(str(valid) + "\x00")) is None
    assert afr._load_json_safe(Path(str(valid) + "\ud800")) is None

    # Node limit is enforced.
    with monkeypatch.context() as mp:
        mp.setattr(afr, "_MAX_STRUCT_NODES", 3)
        many = tmp_path / "many.json"
        many.write_text('{"a": 1, "b": 2, "c": 3}', encoding="utf-8")
        assert afr._load_json_safe(many) is None

    # RecursionError from json.loads returns None cleanly.
    def _boom(*_a, **_kw):
        raise RecursionError("deep")

    with monkeypatch.context() as mp:
        mp.setattr(afr.json, "loads", _boom)
        assert afr._load_json_safe(valid) is None

    # Guarded close swallows OSError without masking parsed data.
    real_close = os.close

    def _close_then_raise(fd: int) -> None:
        real_close(fd)
        raise OSError(errno.EBADF, "bad fd")

    monkeypatch.setattr(afr.os, "close", _close_then_raise)
    assert afr._load_json_safe(valid) == {"emoji": "\U0001f600", "n": 42}


def test_read_regular_bytes_darwin_root_symlink_exception(monkeypatch) -> None:
    import errno
    import os
    import stat
    import types

    monkeypatch.setattr(afr.sys, "platform", "darwin")
    closed: list[int] = []
    read_done = {"done": False}

    def _run_case(
        *,
        link_uid: int,
        target: str,
        priv_uid: int = 0,
        fstat_err_fd: int | None = None,
        non_dir_fd: int | None = None,
    ) -> bytes | None:
        read_done["done"] = False
        closed.clear()

        def fake_open(name: str, _flags: int, dir_fd: int | None = None) -> int:
            if name == "/" and dir_fd is None:
                return 10
            if name == "var" and dir_fd == 10:
                raise OSError(errno.ELOOP, "symlink")
            if name == "private" and dir_fd == 10:
                return 11
            if name == "var" and dir_fd == 11:
                return 12
            if name == "f.json" and dir_fd == 12:
                return 13
            raise AssertionError((name, dir_fd))

        def fake_lstat(name: str, dir_fd: int | None = None):
            assert (name, dir_fd) == ("var", 10)
            return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=link_uid)

        def fake_readlink(name: str, dir_fd: int | None = None) -> str:
            assert (name, dir_fd) == ("var", 10)
            return target

        real_fstat = os.fstat
        real_close = os.close

        def fake_fstat(fd: int):
            if fstat_err_fd is not None and fd == fstat_err_fd:
                raise OSError(errno.EIO, "fstat failed")
            if fd in (11, 12):
                mode = (stat.S_IFREG | 0o644) if fd == non_dir_fd else (stat.S_IFDIR | 0o755)
                return types.SimpleNamespace(st_mode=mode, st_uid=priv_uid)
            if fd == 13:
                return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=2)
            return real_fstat(fd)

        def fake_close(fd: int) -> None:
            if fd in (10, 11, 12, 13):
                closed.append(fd)
            else:
                real_close(fd)

        def fake_read(fd: int, _n: int) -> bytes:
            assert fd == 13
            if read_done["done"]:
                return b""
            read_done["done"] = True
            return b"{}"

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", fake_open)
            mp.setattr(os, "lstat", fake_lstat)
            mp.setattr(os, "readlink", fake_readlink)
            mp.setattr(os, "fstat", fake_fstat)
            mp.setattr(os, "read", fake_read)
            mp.setattr(os, "close", fake_close)
            return afr._read_regular_bytes_nofollow("/var/f.json", 1024)

    assert _run_case(link_uid=0, target="private/var") == b"{}"
    assert set(closed) == {10, 11, 12, 13}
    assert _run_case(link_uid=0, target="/private/var") == b"{}"
    assert _run_case(link_uid=501, target="private/var") is None
    assert _run_case(link_uid=0, target="other/var") is None
    assert _run_case(link_uid=0, target="private/var", priv_uid=501) is None
    assert _run_case(link_uid=0, target="private/var", fstat_err_fd=12) is None
    assert set(closed) == {10, 11, 12}
    assert _run_case(link_uid=0, target="private/var", non_dir_fd=11) is None
    assert set(closed) == {10, 11}
    assert _run_case(link_uid=0, target="private/var", non_dir_fd=12) is None
    assert set(closed) == {10, 11, 12}


def test_load_toml_safe_nofollow_bounds_and_strict_validation(tmp_path: Path, monkeypatch) -> None:
    if afr.tomllib is None:
        pytest.skip("tomllib unavailable")

    valid = tmp_path / "ok.toml"
    valid.write_text('[fleet]\nenabled = true\n', encoding="utf-8")
    assert afr._load_toml_safe(valid) == {"fleet": {"enabled": True}}

    sym_leaf = tmp_path / "sym.toml"
    sym_leaf.symlink_to(valid)
    assert afr._load_toml_safe(sym_leaf) is None

    big = tmp_path / "big.toml"
    big.write_bytes(b'x = "' + b"a" * (afr._MAX_TOML_BYTES + 1) + b'"\n')
    assert afr._load_toml_safe(big) is None

    bad_tomls = [
        "x = nan\n",
        "x = inf\n",
        "x = -inf\n",
        "x = 1e500\n",
        "x = 1\nx = 2\n",
        "x = " + ("9" * 4500) + "\n",
        "x = " + ("[" * (afr._MAX_STRUCT_DEPTH + 1)) + ("]" * (afr._MAX_STRUCT_DEPTH + 1)) + "\n",
        "not = [valid\n",
    ]
    for idx, payload in enumerate(bad_tomls):
        p = tmp_path / f"bad_{idx}.toml"
        p.write_text(payload, encoding="utf-8")
        assert afr._load_toml_safe(p) is None, payload

    bad_utf8 = tmp_path / "bad_utf8.toml"
    bad_utf8.write_bytes(b"x = '\xff'\n")
    assert afr._load_toml_safe(bad_utf8) is None

    def _boom(_text: str):
        raise RecursionError("toml deep")

    with monkeypatch.context() as mp:
        mp.setattr(afr.tomllib, "loads", _boom)
        assert afr._load_toml_safe(valid) is None

    monkeypatch.setattr(afr, "tomllib", None)
    assert afr._load_toml_safe(valid) is None


def test_home_and_user_path_validation_fail_closed(tmp_path: Path, monkeypatch) -> None:
    fake_home = tmp_path / "home"
    coord_state = fake_home / "coord_state"
    coord_state.mkdir(parents=True)
    cfg = fake_home / "coord.json"
    cfg.write_text(json.dumps({"state_dir": str(coord_state)}), encoding="utf-8")
    marker_dir = fake_home / ".local" / "state" / "ade-coord"
    marker_dir.mkdir(parents=True)
    marker = marker_dir / "enrollment.json"
    marker.write_text(json.dumps({"config": "~/coord.json"}), encoding="utf-8")

    # Valid HOME and ~/ expansion succeed.
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.delenv("ADE_COORD_ENROLLMENT_MARKER", raising=False)
    assert afr._discover_coord_state_dir() == coord_state

    # Unset HOME falls back to validated Path.home().
    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.setattr(afr.Path, "home", classmethod(lambda cls: fake_home))
    assert afr._discover_coord_state_dir() == coord_state

    # Present-invalid HOME values fail closed without falling back to Path.home().
    bad_homes = [
        "",
        "   ",
        f" {fake_home} ",
        "relative/dir",
        str(fake_home / "a" / ".." / "b"),
        "~/sub",
        f"{fake_home}\x00",
        f"{fake_home}\u202e",
        f"{fake_home}\ud800",
        f"{fake_home}\u2028",
        f"{fake_home}\u2029",
    ]
    for bad_home in bad_homes:
        with monkeypatch.context() as mp:
            mp.setattr(afr.os, "environ", {"HOME": bad_home})
            assert afr._validated_home_dir() is None, repr(bad_home)
            assert afr._discover_coord_state_dir() is None, repr(bad_home)

    # Restore valid HOME and verify strict user path rejection across env vars and config payloads.
    monkeypatch.setenv("HOME", str(fake_home))
    bad_paths = [
        "~other/coord.json",
        "~//coord.json",
        "~/\\coord.json",
        "~/",
        "../coord.json",
        str(fake_home / "a" / ".." / "coord.json"),
        f" {cfg}",
        f"{cfg} ",
        f"{cfg}\n",
        f"{cfg}\x00",
        f"{cfg}\x1b",
        f"{cfg}\u202e",
        f"{cfg}\ud800",
        f"{cfg}\u2028",
        f"{cfg}\u2029",
    ]
    for bad_path in bad_paths:
        assert afr._validate_user_path(bad_path) is None, repr(bad_path)
        with monkeypatch.context() as mp:
            mp.setattr(afr.os, "environ", {"HOME": str(fake_home), "ADE_COORD_CONFIG": bad_path})
            assert afr._discover_coord_state_dir() is None, repr(bad_path)

    # Invalid ADE_FLEET_OVERLAY does not fall back to default overlay under HOME.
    overlay_dir = fake_home / ".config" / "djbclark-ade"
    overlay_dir.mkdir(parents=True)
    (overlay_dir / "fleet.toml").write_text(
        '[fleet]\nenabled = false\n[[fleet.host]]\nname = "fallback-host"\n',
        encoding="utf-8",
    )
    monkeypatch.delenv("ADE_COORD_CONFIG", raising=False)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", " " + str(cfg))
    monkeypatch.setenv("ADE_FLEET_STATE_DIR", "../bad")
    snap = afr.load_fleet_snapshot(
        coord_state_dir=coord_state,
        local_beacon_path=tmp_path / "missing.json",
    )
    assert "fallback-host" not in snap["hosts"]


def test_read_online_server_ids_hardened(monkeypatch) -> None:
    import subprocess
    import types

    called: list[tuple[Any, dict[str, Any]]] = []

    def fake_run(cmd, **kwargs):
        called.append((cmd, kwargs))
        return types.SimpleNamespace(
            returncode=0,
            stdout=json.dumps([
                {"status": "online", "serverId": "srv_ok"},
                {"status": "online", "serverId": "srv\x00bad"},
                {"status": "online", "serverId": ""},
                {"status": "offline", "serverId": "srv_off"},
            ]),
        )

    monkeypatch.setattr(afr.subprocess, "run", fake_run)
    bad_clis: list[Any] = ["", "   ", "--evil", "-x", "paseo ", "paseo\x00", "paseo\u202e", "paseo\ud800", 123]
    for bad_cli in bad_clis:
        assert afr.read_online_server_ids(bad_cli) is None
    assert called == []

    for bad_timeout in (0, -1.0, float("nan"), float("inf"), True):
        monkeypatch.setattr(afr, "_PASEO_TIMEOUT_S", bad_timeout)
        assert afr.read_online_server_ids("paseo") is None
    monkeypatch.setattr(afr, "_PASEO_TIMEOUT_S", 3.0)

    res = afr.read_online_server_ids("paseo")
    assert res == {"srv_ok"}
    assert called[0][1]["stdin"] is subprocess.DEVNULL
    assert called[0][1]["encoding"] == "utf-8"
    assert called[0][1]["errors"] == "replace"
    assert called[0][1]["check"] is False
    assert called[0][1]["timeout"] == 3.0

    # Bad returncodes, oversized/invalid JSON, and subprocess exceptions fail closed.
    bad_results = [
        types.SimpleNamespace(returncode=True, stdout="[]"),
        types.SimpleNamespace(returncode=1, stdout="[]"),
        types.SimpleNamespace(returncode=0, stdout=None),
        types.SimpleNamespace(returncode=0, stdout=" " * (afr._MAX_SUBPROCESS_STDOUT_BYTES + 1)),
        types.SimpleNamespace(returncode=0, stdout='{"not": "list"}'),
        types.SimpleNamespace(returncode=0, stdout='[{"status": "online", "serverId": "a", "serverId": "b"}]'),
        types.SimpleNamespace(returncode=0, stdout='[{"status": "online", "serverId": "\\ud800"}]'),
        types.SimpleNamespace(returncode=0, stdout="[" + ("9" * 4500) + "]"),
    ]
    for fake_res in bad_results:
        monkeypatch.setattr(afr.subprocess, "run", lambda *_a, _r=fake_res, **_kw: _r)
        assert afr.read_online_server_ids("paseo") is None

    for exc in (OSError("no binary"), subprocess.TimeoutExpired("paseo", 3.0), ValueError("bad")):
        monkeypatch.setattr(afr.subprocess, "run", lambda *_a, _e=exc, **_kw: (_ for _ in ()).throw(_e))
        assert afr.read_online_server_ids("paseo") is None


def test_numeric_beacon_memory_and_score_guards() -> None:
    import math

    huge = "9" * 4500
    for bad_val in (True, False, None, float("nan"), float("inf"), float("-inf"), "NaN", "Infinity", "1e500", huge, "1" * 101, "1\x00", 10**400):
        assert afr._safe_float(bad_val) is None, repr(bad_val)
        assert afr._safe_int(bad_val) is None, repr(bad_val)

    # _beacon_age_ok rejects invalid bounds, non-dict beacon, and non-finite age.
    b = {"ts_epoch": 100.0}
    bad_beacon: Any = "bad"
    bool_stale: Any = True
    assert afr._beacon_age_ok(bad_beacon, 100.0, 90.0, 10.0)[0] is False
    assert afr._beacon_age_ok(b, float("nan"), 90.0, 10.0)[0] is False
    assert afr._beacon_age_ok(b, 100.0, 0.0, 10.0)[0] is False
    assert afr._beacon_age_ok(b, 100.0, -5.0, 10.0)[0] is False
    assert afr._beacon_age_ok(b, 100.0, bool_stale, 10.0)[0] is False
    assert afr._beacon_age_ok(b, 100.0, 90.0, -1.0)[0] is False
    assert afr._beacon_age_ok({"ts_epoch": -1e308}, 1e308, 90.0, 10.0)[0] is False

    # _effective_memory_mb clamps negative values and rejects non-finite/invalid cap_gb.
    eff_a, eff_t = afr._effective_memory_mb({"mem_avail_mb": -50, "mem_total_mb": -10}, float("nan"))
    assert eff_a == 0.0
    assert eff_t >= 1024.0

    # _capacity_score handles bool/negative/huge-digit fields and bare string required_caps.
    bad_extra: Any = True
    bad_caps: Any = "xcode"
    score = afr._capacity_score(
        {
            "max_agents": True,
            "running_agents": -50,
            "reserved_agents": huge,
            "load1_per_core": -3.0,
            "mem_avail_mb": 4096,
            "compressor_churn_pages_s": -100,
        },
        {"memory_cap_gb": -8, "max_agents_headless": False},
        extra_reserved=bad_extra,
        required_caps=bad_caps,
    )
    assert math.isfinite(score)

    # _unwrap_interactive rejects bool seq and huge-digit nats_seq.
    assert afr._unwrap_interactive({"seq": 5, "record": {"interactive_host": "mac", "nats_seq": True}}) is None
    assert afr._unwrap_interactive({"seq": 5, "record": {"interactive_host": "mac", "nats_seq": huge}}) is None


def test_host_dispatch_filter_select_and_repo_constraint_guards(tmp_path: Path) -> None:
    cmd = "ade-worker-run --lead L --slice s -- paseo run --agent codex"
    bad_hosts: list[Any] = [
        "--evil",
        "-h",
        "bad host",
        "host;id",
        "host$(id)",
        "host|cat",
        "host\x00",
        "host\x1b",
        "host\u202e",
        "host\ud800",
        "host\u2028",
        "host\u2029",
        123,
    ]
    for bad_host in bad_hosts:
        with pytest.raises(ValueError, match="invalid target_host"):
            afr.inject_target_host_flag(cmd, bad_host)
    # Invalid target_host is rejected even when --target-host already appears in dispatch.
    with pytest.raises(ValueError, match="invalid target_host"):
        afr.inject_target_host_flag("ade-worker-run --target-host ok -- paseo", "--evil")
    assert afr.inject_target_host_flag(None, "vps-hub") is None
    assert afr.inject_target_host_flag("", "vps-hub") == ""
    assert afr.inject_target_host_flag(cmd, "") == cmd
    bad_dispatch: Any = 123
    assert afr.inject_target_host_flag(bad_dispatch, "vps-hub") is None
    assert afr.inject_target_host_flag(cmd + "\x00", "vps-hub") is None

    now_ts = 1_700_000_000.0
    snap = _make_snapshot(now_ts=now_ts)
    snap["beacons"]["vps-hub"]["refused_reasons"] = "load"
    snap["beacons"]["vps-hub"]["admit_workers_ok"] = False

    elig, rej = afr.filter_candidate_hosts(snap, caller_host="--bad", now_ts=now_ts)
    assert elig == [] and rej["<invalid>"] == ["invalid_caller_host"]

    elig2, rej2 = afr.filter_candidate_hosts(snap, caller_host="bigmac", requested_host="bad;host", now_ts=now_ts)
    assert elig2 == [] and rej2["bad;host"] == ["invalid_requested_host"]

    elig3, rej3 = afr.filter_candidate_hosts(snap, caller_host="bigmac", now_ts=float("nan"))
    assert elig3 == [] and rej3["<clock>"] == ["invalid_now_ts"]

    bad_caps: Any = "xcode"
    bad_online: Any = "srv_vps"
    bad_extra_map: Any = {"vps-hub": "9" * 4500}
    elig4, rej4 = afr.filter_candidate_hosts(
        snap,
        caller_host="bigmac",
        required_caps=bad_caps,
        online_server_ids=bad_online,
        extra_reserved_by_host=bad_extra_map,
        now_ts=now_ts,
    )
    assert elig4 == []
    assert "admit_workers_refused:load" in rej4["vps-hub"]
    assert "invalid_required_cap" in rej4["vps-hub"]
    assert "peer_status_unknown" in rej4["vps-hub"]

    # select_host_for_slice guards invalid caller_host, requested_host, ranked_candidates, and mem=heavy None bounds.
    hp_bad_caller = afr.select_host_for_slice(
        kind="code", ranked_candidates=[], snapshot=snap, caller_host="bad;caller", now_ts=now_ts
    )
    assert hp_bad_caller.deferred is True and hp_bad_caller.host_reason == "invalid_caller_host"

    hp_bad_req = afr.select_host_for_slice(
        kind="code", ranked_candidates=[], snapshot=snap, caller_host="bigmac", requested_host="--evil", now_ts=now_ts
    )
    assert hp_bad_req.host_reason == "invalid_requested_host"

    snap_heavy = _make_snapshot(now_ts=now_ts)
    snap_heavy["settings"]["max_host_rank_tradeoff"] = True
    bad_cands: Any = [
        None,
        {"service": "codex", "provider": "codex", "model": "gpt", "rank": "bad"},
        {"service": "claude", "provider": "claude", "model": "sonnet", "rank": True},
    ]
    hp_heavy = afr.select_host_for_slice(
        kind="code",
        mem="heavy",
        ranked_candidates=bad_cands,
        snapshot=snap_heavy,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert hp_heavy.target_host in ("vps-hub", "mac", "bigmac")

    # load_repo_constraints preserves raw invalid worker_os/required_capabilities so downstream gates refuse them.
    repo = tmp_path / "repo"
    (repo / ".ade").mkdir(parents=True)
    (repo / ".ade" / "fleet.toml").write_text(
        'memory_class = "heavy"\nworker_os = " linux "\nrequired_capabilities = ["xcode", 123, " bad "]\n',
        encoding="utf-8",
    )
    rc = afr.load_repo_constraints(repo)
    assert rc["memory_class"] == "heavy"
    assert rc["worker_os"] == " linux "
    assert rc["required_capabilities"] == ["xcode", 123, " bad "]
    elig_rc, rej_rc = afr.filter_candidate_hosts(
        _make_snapshot(now_ts=now_ts),
        caller_host="bigmac",
        required_os=rc["worker_os"],
        required_caps=rc["required_capabilities"],
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert elig_rc == []
    assert "invalid_required_os" in rej_rc["vps-hub"]
    assert "invalid_required_cap" in rej_rc["vps-hub"]
    hp_rc = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=[{"service": "codex", "provider": "codex", "model": "gpt", "rank": 1}],
        snapshot=_make_snapshot(now_ts=now_ts),
        caller_host="bigmac",
        caller_os="macos",
        requested_os=rc["worker_os"],
        required_caps=rc["required_capabilities"],
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert "invalid_required_os" in hp_rc.constraint_warnings
    assert "invalid_required_cap" in hp_rc.constraint_warnings

    # Non-string worker_os and non-list required_capabilities are also preserved (never silently dropped).
    (repo / ".ade" / "fleet.toml").write_text(
        'worker_os = 123\nrequired_capabilities = "xcode"\n',
        encoding="utf-8",
    )
    rc2 = afr.load_repo_constraints(repo)
    assert rc2["worker_os"] == 123
    assert rc2["required_capabilities"] == "xcode"
    elig_rc2, rej_rc2 = afr.filter_candidate_hosts(
        _make_snapshot(now_ts=now_ts),
        caller_host="bigmac",
        required_os=rc2["worker_os"],
        required_caps=rc2["required_capabilities"],
        online_server_ids={"srv_mac", "srv_vps"},
        now_ts=now_ts,
    )
    assert elig_rc2 == []
    assert "invalid_required_os" in rej_rc2["vps-hub"]
    assert "invalid_required_cap" in rej_rc2["vps-hub"]
    assert afr.load_repo_constraints(Path("repo\x00bad")) == {}


def test_prescan_json_toml_and_push_time_structured_bounds(tmp_path: Path, monkeypatch) -> None:
    def _fail_loads(*_a, **_kw):
        raise AssertionError("parser must not be called when prescan rejects")

    with monkeypatch.context() as mp:
        mp.setattr(afr.json, "loads", _fail_loads)
        for bad_json in (
            "[]," * 100_005,
            "[" + ("[]," * 100_005) + "[]]",
            "[" + ("1," * 50_001) + "1]",
            ("[" * (afr._MAX_STRUCT_DEPTH + 1)) + ("]" * (afr._MAX_STRUCT_DEPTH + 1)),
            '{"a": ' + ("9" * 4500) + "}",
            "[" + ("a" * 20) + "]",
        ):
            with pytest.raises(ValueError):
                afr._loads_strict_json(bad_json)

    # Valid escaped quotes and exact boundary count still parse.
    parsed = afr._loads_strict_json(r'{"a": "x\\\"y", "b": [{}, {}], "c": true, "d": null, "e": false}')
    assert parsed == {"a": 'x\\"y', "b": [{}, {}], "c": True, "d": None, "e": False}
    with monkeypatch.context() as mp:
        mp.setattr(afr, "_MAX_STRUCT_NODES", 3)
        assert afr._loads_strict_json('{"a": 1, "b": 2}') == {"a": 1, "b": 2}
        with pytest.raises(ValueError, match="node limit"):
            afr._loads_strict_json('{"a": 1, "b": 2, "c": 3}')

    # _validate_structured_data aborts at push time on flat 500k-element arrays.
    with pytest.raises(ValueError, match="node limit"):
        afr._validate_structured_data([0] * 500_000)

    if afr.tomllib is None:
        pytest.skip("tomllib unavailable")

    # Real config/fleet.toml and multiline TOML strings parse cleanly through prescanner.
    real_cfg = afr._load_toml_safe(ROOT / "config" / "fleet.toml")
    assert isinstance(real_cfg, dict) and "fleet" in real_cfg
    multi = tmp_path / "multi.toml"
    multi.write_text(
        'a = """hello\nworld\\"ok""""\nb = \'\'\'raw\\slash\'\'\'\nc = "x#y[z]"\n'
        "[t.sub]\nd = [1, 2, { e = 3.5 }]\n",
        encoding="utf-8",
    )
    loaded_multi = afr._load_toml_safe(multi)
    assert loaded_multi is not None
    assert loaded_multi["t"]["sub"]["d"] == [1, 2, {"e": 3.5}]

    # Oversized/deep TOML inputs are rejected pre-parse without invoking tomllib.loads.
    bad_tomls = [
        "".join(f"k{i}=1\n" for i in range(50_005)),
        "x = [" + ",".join("1" for _ in range(50_005)) + "]\n",
        "x = " + ("[" * (afr._MAX_STRUCT_DEPTH + 1)) + ("]" * (afr._MAX_STRUCT_DEPTH + 1)) + "\n",
        "[" + ".".join(f"s{i}" for i in range(afr._MAX_STRUCT_DEPTH + 1)) + "]\nk = 1\n",
        ".".join(f"s{i}" for i in range(afr._MAX_STRUCT_DEPTH + 2)) + " = 1\n",
        "x = " + ("9" * 4500) + "\n",
    ]
    with monkeypatch.context() as mp:
        mp.setattr(afr.tomllib, "loads", _fail_loads)
        for idx, payload in enumerate(bad_tomls):
            p = tmp_path / f"prescan_bad_{idx}.toml"
            p.write_text(payload, encoding="utf-8")
            assert afr._load_toml_safe(p) is None, f"case {idx}"


def test_host_name_exact_numeric_and_reason_sanitization_guards() -> None:
    # _is_valid_host_name rejects double dots, trailing dots, and newlines while allowing valid FQDNs.
    for bad_host in ("a..b", "host.", ".host", "host\n", "\nhost", "a.\nb", "", "-host"):
        assert afr._is_valid_host_name(bad_host) is False, repr(bad_host)
    for good_host in ("a", "vps-hub", "node1.example.com", "host_1"):
        assert afr._is_valid_host_name(good_host) is True, repr(good_host)

    # _safe_float and _safe_int require exact int/float/str types and reject underscores/Unicode digits in _safe_int.
    class SubInt(int):
        pass

    class SubFloat(float):
        pass

    class SubStr(str):
        pass

    assert afr._safe_int(SubInt(7)) is None
    assert afr._safe_float(SubInt(7)) is None
    assert afr._safe_int(SubFloat(7.0)) is None
    assert afr._safe_float(SubFloat(7.0)) is None
    assert afr._safe_int(SubStr("7")) is None
    assert afr._safe_float(SubStr("7.5")) is None
    for bad_int_str in ("1_000", "1_2", "\u0661\u0662\u0663", "\u00b2", "1.0", "1e2", ""):
        assert afr._safe_int(bad_int_str) is None, repr(bad_int_str)
    assert afr._safe_int("42") == 42
    assert afr._safe_int("-42") == -42
    assert afr._safe_int("+42") == 42
    assert afr._safe_int(" 42 ") == 42
    assert afr._safe_int(42) == 42
    assert afr._safe_int(42.5) == 42

    # _strip_ansi handles edge-case sequences cleanly in linear time.
    assert afr._strip_ansi("\x1b7") == ""
    assert afr._strip_ansi("\x1b/def") == "ef"
    assert afr._strip_ansi("\x1b !b") == ""
    assert afr._strip_ansi("\x1b[123") == ""
    assert afr._strip_ansi("\x9b123") == ""
    assert afr._strip_ansi("\x1b[31 \x1b]0;title\x07ok") == "ok"
    assert afr._strip_ansi("\x1bPfoo\nreal") == "real"
    assert afr._strip_ansi("\x1b\x1b[31mhi") == "hi"

    # filter_candidate_hosts scrubs ANSI/control/bidi/surrogate chars and caps refused_reasons and server_id.
    now_ts = 1_700_000_000.0
    snap = _make_snapshot(now_ts=now_ts)
    snap["beacons"]["vps-hub"]["admit_workers_ok"] = False
    snap["beacons"]["vps-hub"]["refused_reasons"] = [
        "\x1b[31mload\x1b[0m\u202e\x00\ud800\n",
        "x" * 300,
        "\x1b[32m\x00\u2028",
        *[f"r{i}" for i in range(20)],
    ]
    snap["hosts"]["mac"]["server_id"] = "srv_mac\x1b[31m\u202e"
    elig, rej = afr.filter_candidate_hosts(
        snap,
        caller_host="bigmac",
        online_server_ids={"srv_vps", "srv_mac\x1b[31m\u202e"},
        now_ts=now_ts,
    )
    assert [h["name"] for h, _b, _t in elig] == ["bigmac"]
    assert "invalid_server_id" in rej["mac"]
    snap["hosts"]["mac"]["server_id"] = "s" * 129
    _, rej_long_srv = afr.filter_candidate_hosts(
        snap,
        caller_host="bigmac",
        online_server_ids={"srv_vps", "s" * 129},
        now_ts=now_ts,
    )
    assert "invalid_server_id" in rej_long_srv["mac"]
    refused_line = next(r for r in rej["vps-hub"] if r.startswith("admit_workers_refused:"))
    assert "\x1b" not in refused_line
    assert "\x00" not in refused_line
    assert "\u202e" not in refused_line
    assert "\ud800" not in refused_line
    assert "\n" not in refused_line
    assert "load" in refused_line
    assert ("x" * 128) in refused_line
    assert ("x" * 129) not in refused_line
    assert "+7_more" in refused_line
    assert afr._over_load_ceiling(rej["vps-hub"]) is True

    # All-control refused_reasons falls back to admit_refused.
    snap["beacons"]["vps-hub"]["refused_reasons"] = ["\x1b[31m\x00\u202e"]
    _, rej_empty = afr.filter_candidate_hosts(
        snap,
        caller_host="bigmac",
        online_server_ids={"srv_vps"},
        now_ts=now_ts,
    )
    assert "admit_workers_refused:admit_refused" in rej_empty["vps-hub"]
