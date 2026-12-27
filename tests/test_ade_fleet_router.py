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
