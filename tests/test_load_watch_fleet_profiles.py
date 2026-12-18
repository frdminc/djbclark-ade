"""Tests for fleet interactive/headless load-watch profiles, cgroup v2 memory, macOS power gate, and beacons."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import load_watch_fleet as lwf  # noqa: E402


def _load_lw():
    loader = importlib.machinery.SourceFileLoader("load_watch_mod", str(BIN / "load-watch"))
    spec = importlib.util.spec_from_loader("load_watch_mod", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _write_overlay(path: Path) -> Path:
    path.write_text(
        """
schema_version = 1

[fleet]
default_interactive = "bigmac"

[[fleet.host]]
name = "bigmac"
server_id = "srv_bigmac"
os = "macos"
arch = "arm64"
interactive_candidate = true
max_agents_interactive = 6
max_agents_headless = 20
memory_cap_gb = 64

[[fleet.host]]
name = "mac"
server_id = "srv_mac"
os = "macos"
arch = "arm64"
interactive_candidate = true
max_agents_interactive = 4
max_agents_headless = 10
memory_cap_gb = 16

[[fleet.host]]
name = "vps-hub"
server_id = "srv_vps"
os = "linux"
arch = "x86_64"
interactive_candidate = false
max_agents_headless = 14
memory_cap_gb = 18
cgroup_slice = "agents.slice"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    os.chmod(path, 0o600)
    return path


def _write_interactive_state(state_dir: Path, host: str, nats_seq: int = 5, hlc_ms: int = 1000, writer: str = "bigmac") -> Path:
    state_dir.mkdir(parents=True, exist_ok=True)
    p = state_dir / "interactive-host.json"
    p.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "interactive_host": host,
                "previous_host": "none",
                "nats_seq": nats_seq,
                "hlc_ms": hlc_ms,
                "writer_host": writer,
                "updated_at": "2026-12-06T14:00:00Z",
                "updated_by": "djbclark@bigmac",
                "reason": "test",
            }
        ),
        encoding="utf-8",
    )
    os.chmod(p, 0o600)
    return p


def test_resolve_profile_interactive_vs_headless_and_boost_cap(tmp_path: Path, monkeypatch) -> None:
    overlay = _write_overlay(tmp_path / "fleet.toml")
    fstate = tmp_path / "fleet-state"
    for k in (
        "LW_ADMIT_PER_CORE",
        "LW_BOOST_PER_CORE",
        "LW_LOAD_PER_CORE",
        "LW_MAX_AGENTS",
        "LW_MIN_FREE_MB",
        "LW_MAX_COMPRESSOR_S",
        "LW_MAX_SWAPINS_S",
        "LW_GUI_HOG",
    ):
        monkeypatch.delenv(k, raising=False)

    # bigmac is interactive -> tight 2.5/core admit AND 2.5/core boost cap, gui_hog=True, max_agents=6
    _write_interactive_state(fstate, "bigmac")
    p_big = lwf.resolve_profile(host_name="bigmac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")
    assert p_big["active"] is True
    assert p_big["profile"] == "interactive"
    assert p_big["interactive"] is True
    assert p_big["admit_per_core"] == 2.5
    assert p_big["boost_per_core"] == 2.5
    assert p_big["load_per_core"] == 3.5
    assert p_big["max_agents"] == 6
    assert p_big["min_free_mb"] == 2048.0
    assert p_big["max_compressor_s"] == 15000.0
    assert p_big["max_swapins_s"] == 100.0
    assert p_big["gui_hog"] is True

    # mac is headless while bigmac is interactive -> 2.0/core, gui_hog=False, max_agents=10
    p_mac = lwf.resolve_profile(host_name="mac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")
    assert p_mac["profile"] == "headless"
    assert p_mac["interactive"] is False
    assert p_mac["admit_per_core"] == 2.0
    assert p_mac["boost_per_core"] == 2.0
    assert p_mac["max_agents"] == 10
    assert p_mac["gui_hog"] is False

    # Switch interactive to mac -> mac gets interactive (4 agents, 1024 MB, gui_hog=True), bigmac opens up (6.0/core, 20 agents, gui_hog=False)
    _write_interactive_state(fstate, "mac", nats_seq=6, hlc_ms=2000)
    p_mac2 = lwf.resolve_profile(host_name="mac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")
    p_big2 = lwf.resolve_profile(host_name="bigmac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")
    assert p_mac2["profile"] == "interactive"
    assert p_mac2["max_agents"] == 4
    assert p_mac2["min_free_mb"] == 1024.0
    assert p_mac2["boost_per_core"] == 2.5
    assert p_mac2["gui_hog"] is True

    assert p_big2["profile"] == "headless"
    assert p_big2["admit_per_core"] == 6.0
    assert p_big2["boost_per_core"] == 6.0
    assert p_big2["load_per_core"] == 6.0
    assert p_big2["max_agents"] == 20
    assert p_big2["gui_hog"] is False

    monkeypatch.setenv("LW_ADMIT_PER_CORE", "5.0")
    monkeypatch.setenv("LW_LOAD_PER_CORE", "4.0")
    p_override = lwf.resolve_profile(host_name="bigmac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")
    assert p_override["admit_per_core"] == 5.0
    assert p_override["load_per_core"] == 4.0


def test_wake_gap_clamp_and_missing_state_fails_safe_interactive(tmp_path: Path, monkeypatch) -> None:
    overlay = _write_overlay(tmp_path / "fleet.toml")
    fstate = tmp_path / "fleet-state"
    monkeypatch.delenv("LW_ADMIT_PER_CORE", raising=False)
    monkeypatch.delenv("LW_BOOST_PER_CORE", raising=False)

    # Missing interactive-host.json on interactive candidate -> fail safe to interactive
    p_missing = lwf.resolve_profile(host_name="mac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")
    assert p_missing["profile"] == "interactive"

    # Headless mac clamped to interactive for 60 s after wake gap
    _write_interactive_state(fstate, "bigmac")
    p_clamped = lwf.resolve_profile(
        host_name="mac",
        overlay_path=overlay,
        fleet_state_dir=fstate,
        tracked_path=tmp_path / "none.toml",
        now_ts=1000.0,
        wake_clamp_until=1050.0,
    )
    assert p_clamped["profile"] == "interactive"
    assert p_clamped["wake_clamped"] is True

    # vps-hub is never an interactive_candidate so wake clamp never puts it in interactive mode
    p_vps = lwf.resolve_profile(
        host_name="vps-hub",
        overlay_path=overlay,
        fleet_state_dir=fstate,
        tracked_path=tmp_path / "none.toml",
        now_ts=1000.0,
        wake_clamp_until=1050.0,
    )
    assert p_vps["profile"] == "headless"
    assert p_vps["gui_hog"] is False


def test_linux_cgroup_v2_subtracts_reclaimable_inactive_file_cache(tmp_path: Path) -> None:
    cg = tmp_path / "agents.slice"
    cg.mkdir()
    gib = 1024 * 1024 * 1024
    # 18 GiB max, 17 GiB current, but 14 GiB is reclaimable inactive_file -> only 3 GiB non-reclaimable -> 15 GiB available!
    (cg / "memory.max").write_text(str(18 * gib), encoding="utf-8")
    (cg / "memory.current").write_text(str(17 * gib), encoding="utf-8")
    (cg / "memory.stat").write_text(f"anon {3 * gib}\ninactive_file {14 * gib}\nactive_file 0\n", encoding="utf-8")
    (cg / "memory.pressure").write_text("some avg10=0.10 avg60=0.05 avg300=0.01 total=12\nfull avg10=0.02 avg60=0.01 avg300=0.00 total=3\n", encoding="utf-8")

    res = lwf.read_linux_cgroup_memory("agents.slice", cgroup_root=tmp_path)
    assert res is not None
    assert res["slice_mem_max_mb"] == 18432.0
    assert res["slice_non_reclaimable_mb"] == 3072.0
    assert res["slice_avail_mb"] == 15360.0
    assert res["slice_psi_full_avg10"] == 0.02


def test_macos_power_gate_headless_battery_rules(tmp_path: Path) -> None:
    overlay = _write_overlay(tmp_path / "fleet.toml")
    fstate = tmp_path / "fleet-state"
    _write_interactive_state(fstate, "bigmac")
    p_mac = lwf.resolve_profile(host_name="mac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")

    pwr_ac = lwf.read_macos_power(pmset_output="Now drawing from 'AC Power'\n -InternalBattery-0\t95%; charged;\n")
    assert pwr_ac == {"on_ac_power": True, "battery_pct": 95}
    assert lwf.evaluate_power_gate(p_mac, pwr_ac) == ([], [])

    pwr_batt_ok = lwf.read_macos_power(pmset_output="Now drawing from 'Battery Power'\n -InternalBattery-0\t75%; discharging;\n")
    assert lwf.evaluate_power_gate(p_mac, pwr_batt_ok) == ([], ["on_battery"])

    pwr_batt_low = lwf.read_macos_power(pmset_output="Now drawing from 'Battery Power'\n -InternalBattery-0\t25%; discharging;\n")
    assert lwf.evaluate_power_gate(p_mac, pwr_batt_low) == (["low_battery"], ["low_battery"])


def test_beacon_write_and_coord_sock_ipc_publish(tmp_path: Path) -> None:
    overlay = _write_overlay(tmp_path / "fleet.toml")
    fstate = tmp_path / "fleet-state"
    _write_interactive_state(fstate, "bigmac", nats_seq=9, hlc_ms=9999)
    prof = lwf.resolve_profile(host_name="mac", overlay_path=overlay, fleet_state_dir=fstate, tracked_path=tmp_path / "none.toml")

    beacon = lwf.build_beacon(
        profile=prof,
        load1=4.0,
        cores=8,
        mem_total_mb=16384.0,
        mem_avail_mb=6000.0,
        churn_pages_s=100.0,
        pageins_s=20.0,
        swapins_s=0.0,
        running_agents=2,
        reserved_agents=1,
        active_frontier_agents=[{"agent_id": "a1", "provider": "codex", "launch_claim": "tok1"}],
        catalog={"server_id": "srv_mac", "providers_available": ["claude", "codex", "pi"], "mcp_profiles": [], "provider_catalogs": {}},
        cgroup_mem=None,
        power={"on_ac_power": True, "battery_pct": 100},
        now_ts=1796565600.0,
        home=tmp_path,
    )
    assert beacon["admit_workers_ok"] is True
    assert beacon["admit_builds_ok"] is True
    assert beacon["interactive_state"]["nats_seq"] == 9

    import tempfile
    with tempfile.TemporaryDirectory(prefix="lw-", dir="/tmp") as sdir:
        sock_path = Path(sdir) / "c.sock"
        received: list[dict] = []
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(1)

        def _serve() -> None:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(65536).decode("utf-8")
                received.append(json.loads(data.strip()))
                conn.sendall((json.dumps({"ok": True, "result": {"seq": 42}}) + "\n").encode("utf-8"))
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()

        state_dir = tmp_path / "lw-state"
        ok, reason = lwf.write_and_publish_beacon(state_dir, beacon, sock_path=sock_path)
        t.join(timeout=3)
        assert ok is True
        assert reason == "ok"
        assert (state_dir / "beacon.json").exists()
        assert received and received[0]["command"] == "fleet health publish"
        assert received[0]["input"]["host"] == "mac"
        assert received[0]["input"]["beacon"]["server_id"] == "srv_mac"


def test_load_watch_admit_cli_respects_interactive_boost_cap(tmp_path: Path) -> None:
    overlay = _write_overlay(tmp_path / "fleet.toml")
    fstate = tmp_path / "fleet-state"
    lw_state = tmp_path / "lw-state"
    _write_interactive_state(fstate, "bigmac")
    # Seed calm.json > 600 s ago with real calm_note() keys so calm boost would have raised limit to 5.0 before HIGH-3 fix!
    lw_state.mkdir(parents=True, exist_ok=True)
    now_t = time.time()
    (lw_state / "calm.json").write_text(
        json.dumps({"calm_since": now_t - 900.0, "last_t": now_t - 5.0}), encoding="utf-8"
    )

    env = {
        **os.environ,
        "LW_STATE_DIR": str(lw_state),
        "LW_HOST_NAME": "bigmac",
        "ADE_FLEET_OVERLAY": str(overlay),
        "ADE_FLEET_STATE_DIR": str(fstate),
        "LW_FAKE_LOAD1": str(3.0 * (os.cpu_count() or 1)),  # 3.0/core > 2.5 interactive limit AND > 2.5 boost cap!
        "LW_FAKE_CHURN": "0",
        "LW_FAKE_FREE_MB": "16000",
        "LW_FAKE_PAGEINS": "0",
        "LW_FAKE_SWAPINS": "0",
    }
    for k in ("LW_ADMIT_PER_CORE", "LW_BOOST_PER_CORE", "LW_LOAD_PER_CORE", "LW_MIN_FREE_MB", "LW_MAX_AGENTS"):
        env.pop(k, None)

    r = subprocess.run(
        [sys.executable, str(BIN / "load-watch"), "admit", "--wait", "0", "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert r.returncode == 75, f"expected 75 (interactive 2.5/core cap held), got {r.returncode}: {r.stdout} {r.stderr}"
    rec = json.loads(r.stdout)
    assert rec["max_per_core"] == 2.5
    assert rec["profile"] == "interactive"
    assert "load" in rec["refused"]


def test_load_watch_watcher_server_id_resolution(tmp_path: Path) -> None:
    lw = _load_lw()
    fake_paseo = tmp_path / "fake-paseo"
    fake_paseo.write_text(
        """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:2] == ["status", "--json"]:
    print(json.dumps({"serverId": "srv_local"}))
elif args[:3] == ["host", "ls", "--json"]:
    print(json.dumps([{"serverId": "srv_remote", "targetDescription": "wss://remote.example:7263"}]))
else:
    print(json.dumps({"status": "sent"}))
""",
        encoding="utf-8",
    )
    os.chmod(fake_paseo, 0o755)
    assert lw._resolve_paseo_host_for_server_id(str(fake_paseo), "srv_local") == ""
    assert lw._resolve_paseo_host_for_server_id(str(fake_paseo), "srv_remote") == "wss://remote.example:7263"
    assert lw._resolve_paseo_host_for_server_id(str(fake_paseo), "srv_unknown") == "__MISSING__"

    # Transient probe failure must return __TRANSIENT__ (never skip paseo_send retries).
    flaky_paseo = tmp_path / "flaky-paseo"
    flaky_paseo.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n", encoding="utf-8")
    os.chmod(flaky_paseo, 0o755)
    assert lw._resolve_paseo_host_for_server_id(str(flaky_paseo), "srv_local") == "__TRANSIENT__"


def test_hlc_first_offline_override_and_daemon_cache_envelope(tmp_path: Path) -> None:
    fstate = tmp_path / "fleet-state"
    cdir = tmp_path / "coord-state"
    cdir.mkdir(parents=True, exist_ok=True)
    # Online daemon cache envelope {key, seq, record} at older hlc_ms=1000
    (cdir / "fleet_interactive_cache.json").write_text(
        json.dumps({
            "key": "interactive",
            "seq": 12,
            "record": {"interactive_host": "bigmac", "nats_seq": 12, "hlc_ms": 1000, "writer_host": "bigmac"},
        }),
        encoding="utf-8",
    )
    # Newer offline manual switch (nats_seq=0, hlc_ms=2000) MUST supersede older online record!
    _write_interactive_state(fstate, "mac", nats_seq=0, hlc_ms=2000, writer="mac")
    got = lwf.read_interactive_state(fleet_state_dir=fstate, coord_state_dir=cdir)
    assert got is not None and got["interactive_host"] == "mac"

    # Re-anchored online record with same hlc_ms=2000 and nats_seq=13 beats uncommitted nats_seq=0
    (cdir / "fleet_interactive_cache.json").write_text(
        json.dumps({
            "key": "interactive",
            "seq": 13,
            "record": {"interactive_host": "bigmac", "nats_seq": 13, "hlc_ms": 2000, "writer_host": "bigmac"},
        }),
        encoding="utf-8",
    )
    got2 = lwf.read_interactive_state(fleet_state_dir=fstate, coord_state_dir=cdir)
    assert got2 is not None and got2["interactive_host"] == "bigmac" and got2["nats_seq"] == 13


def test_beacon_includes_generation_and_refuses_pageins_and_swapins(tmp_path: Path, monkeypatch) -> None:
    overlay = _write_overlay(tmp_path / "fleet.toml")
    fstate = tmp_path / "fleet-state"
    _write_interactive_state(fstate, "bigmac", nats_seq=5, hlc_ms=5000)
    prof = lwf.resolve_profile(host_name="mac", overlay_path=overlay, fleet_state_dir=fstate, ram_mb=16384.0)

    beacon = lwf.build_beacon(
        profile=prof,
        load1=4.0,
        cores=8,
        mem_total_mb=16384.0,
        mem_avail_mb=6000.0,
        churn_pages_s=0.0,
        pageins_s=5500.0,
        swapins_s=450.0,
        running_agents=1,
        reserved_agents=0,
        active_frontier_agents=[],
        catalog={},
        cgroup_mem=None,
        power={"on_ac_power": True, "battery_pct": 100},
        now_ts=1796565600.0,
        home=tmp_path,
    )
    assert beacon["admit_workers_ok"] is False
    assert beacon["admit_builds_ok"] is False
    assert "pageins" in beacon["refused_reasons"]
    assert "swapins" in beacon["refused_reasons"]

    # Verify generation from ADE_COORD_CONFIG is sent over coord.sock
    coord_cfg = tmp_path / "coord-config.json"
    coord_cfg.write_text(json.dumps({"generation": 7, "state_dir": str(tmp_path)}), encoding="utf-8")
    monkeypatch.setenv("ADE_COORD_CONFIG", str(coord_cfg))

    import tempfile
    with tempfile.TemporaryDirectory(prefix="lw-", dir="/tmp") as sdir:
        sock_path = Path(sdir) / "c.sock"
        received: list[dict] = []
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(1)

        def _serve() -> None:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(65536).decode("utf-8")
                received.append(json.loads(data.strip()))
                conn.sendall((json.dumps({"ok": True, "result": {"seq": 43}}) + "\n").encode("utf-8"))
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        ok, reason = lwf.publish_beacon_via_coord_sock("mac", beacon, sock_path=sock_path)
        t.join(timeout=3)
        assert ok is True and reason == "ok"
        assert received and received[0]["input"]["generation"] == 7


def test_admit_refreshes_profile_during_wait_and_enforces_build_power(tmp_path: Path, monkeypatch) -> None:
    overlay = _write_overlay(tmp_path / "fleet.toml")
    fstate = tmp_path / "fleet-state"
    lw_state = tmp_path / "lw-state"
    lw_state.mkdir(parents=True, exist_ok=True)
    # Start with mac headless (interactive_host = bigmac)
    _write_interactive_state(fstate, "bigmac", nats_seq=6, hlc_ms=2000)

    lw = _load_lw()
    prof_hl = lwf.resolve_profile(host_name="mac", overlay_path=overlay, fleet_state_dir=fstate, ram_mb=16384.0)
    assert prof_hl["interactive"] is False

    # 1. Hermetic fleet_beacon_tick test: zero real paseo/pmset/cgroup/STATE_DIR side effects!
    monkeypatch.setattr(lw, "STATE_DIR", lw_state)
    monkeypatch.setattr(lw, "HOME", tmp_path)
    monkeypatch.setattr(lw, "_list_live_agents_for_fleet", lambda: (1, []))
    monkeypatch.setattr(lwf, "read_macos_power", lambda: {"on_ac_power": True, "battery_pct": 100})
    monkeypatch.setattr(lwf, "read_linux_cgroup_memory", lambda _s="agents.slice": None)
    monkeypatch.setattr(lwf, "read_provider_catalog_cached", lambda *_a, **_kw: {"providers_available": ["codex"], "provider_catalogs": {}})
    st: dict = {}
    snaps = iter([
        {"free_mb": 8000.0, "compress": 0, "pageins": 1000, "swapins": 10},
        {"free_mb": 8000.0, "compress": 0, "pageins": 110000, "swapins": 10010},
    ])
    captured: list[dict] = []
    monkeypatch.setattr(lw, "vm_snapshot", lambda: next(snaps))
    monkeypatch.setattr(lwf, "write_and_publish_beacon", lambda _sd, b, **kw: captured.append(b) or (True, "ok"))
    lw.fleet_beacon_tick(st, 1000.0, 2.0, 8, 0.0, prof_hl, True)
    lw.fleet_beacon_tick(st, 1020.0, 2.0, 8, 0.0, prof_hl, True)
    assert len(captured) == 2
    assert captured[0]["pageins_s"] is None
    assert captured[1]["pageins_s"] == 5450.0
    assert captured[1]["swapins_s"] == 500.0
    assert "pageins" in captured[1]["refused_reasons"]
    assert "swapins" in captured[1]["refused_reasons"]
    assert captured[1]["admit_workers_ok"] is False

    # 2. Real admit test: headless Mac on battery refuses build admit (no --max-agents) with `on_battery`!
    import argparse
    monkeypatch.setenv("LW_STATE_DIR", str(lw_state))
    monkeypatch.setenv("LW_HOST_NAME", "mac")
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    monkeypatch.setenv("ADE_FLEET_STATE_DIR", str(fstate))
    monkeypatch.setattr(lw, "admit_power", lambda ncpu, *_a, **_kw: lw.power_healthy_default(ncpu))
    monkeypatch.setattr(lw, "admit_reading", lambda _f, _p, **_kw: (1.0, 8, 0.125))
    monkeypatch.setattr(lw, "admit_memory", lambda *_a, **_kw: {
        "churn": 0.0, "free_mb": 8000.0, "pageins_s": 0.0, "swapins_s": 0.0, "agents": None, "reserved": 0, "failed": [],
    })
    monkeypatch.setattr(lwf, "read_macos_power", lambda: {"on_ac_power": False, "battery_pct": 80})
    admit_args = argparse.Namespace(
        wait=0.0, max_per_core=None, max_mem_churn=None, min_free_mb=None,
        max_pageins=4000.0, max_swapins=None, max_agents=0, boost_per_core=None,
        boost_max_churn=None, no_reserve=True, supervise=False, refused_since=None, json=True,
    )
    rc_batt = lw._cmd_admit(admit_args)
    assert rc_batt == 75

    # 3. Real admit --wait test: starts headless (refused at 6.0/core), flips to interactive mid-wait ->
    # next poll at 3.0/core is STILL refused because interactive limit is 2.5/core!
    monkeypatch.setattr(lwf, "read_macos_power", lambda: {"on_ac_power": True, "battery_pct": 100})
    loads = [(48.0, 8, 6.0), (24.0, 8, 3.0), (24.0, 8, 3.0)]
    poll_seen = {"n": 0}

    def fake_reading(_f, polls, **_kw):
        poll_seen["n"] = polls
        if polls >= 1:
            _write_interactive_state(fstate, "mac", nats_seq=7, hlc_ms=3000)
        return loads[min(polls, len(loads) - 1)]

    clock = {"t": 0.0}
    monkeypatch.setattr(lw, "admit_reading", fake_reading)
    monkeypatch.setattr(lw, "mono", lambda: clock["t"])
    monkeypatch.setattr(lw, "nap", lambda s: clock.__setitem__("t", clock["t"] + max(s, 1.0)))
    monkeypatch.setenv("LW_ADMIT_POLL_S", "1")
    monkeypatch.setenv("LW_ADMIT_STAGGER_S", "0,0")
    admit_wait_args = argparse.Namespace(
        wait=2.0, max_per_core=None, max_mem_churn=None, min_free_mb=None,
        max_pageins=4000.0, max_swapins=None, max_agents=0, boost_per_core=None,
        boost_max_churn=None, no_reserve=True, supervise=False, refused_since=None, json=True,
    )
    rc_wait = lw._cmd_admit(admit_wait_args)
    assert rc_wait == 75 and poll_seen["n"] >= 1


def test_wake_clamp_hard_caps_at_wake_clamp_max_s(tmp_path: Path, monkeypatch) -> None:
    """Disconnected NATS coord.sock must not extend wake_clamp_until past WAKE_CLAMP_MAX_S (300 s)."""
    import argparse

    lw = _load_lw()
    lw_state = tmp_path / "lw-state"
    lw_state.mkdir(parents=True, exist_ok=True)
    fstate = tmp_path / "fleet-state"
    overlay = _write_overlay(tmp_path / "fleet.toml")
    _write_interactive_state(fstate, "bigmac", nats_seq=2, hlc_ms=1000)

    monkeypatch.setattr(lw, "STATE_DIR", lw_state)
    monkeypatch.setattr(lw, "HOME", tmp_path)
    monkeypatch.setenv("LW_STATE_DIR", str(lw_state))
    monkeypatch.setenv("LW_HOST_NAME", "mac")
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(overlay))
    monkeypatch.setenv("ADE_FLEET_STATE_DIR", str(fstate))
    monkeypatch.setattr(lwf, "discover_coord_sock", lambda *_a, **_kw: tmp_path / "fake.sock")
    monkeypatch.setattr(lwf, "interactive_state_fresh_since", lambda *_a, **_kw: False)
    monkeypatch.setattr(lw, "ps_table", lambda: {})
    monkeypatch.setattr(lw, "churn_read", lambda *_a, **_kw: None)
    monkeypatch.setattr(lw, "fleet_beacon_tick", lambda *_a, **_kw: None)
    monkeypatch.setattr(lw, "gui_hog_thaw_due", lambda *_a, **_kw: None)

    now_box = {"t": 10000.0}
    monkeypatch.setattr(lw, "now", lambda: now_box["t"])
    # Seed pre-sleep sample 200 s earlier -> triggers wake_gap!
    (lw_state / "state.json").write_text(json.dumps({"t": 9800.0}), encoding="utf-8")

    ns = argparse.Namespace(dry_run=True, verbose=False)
    lw.cmd_sample(ns)
    st = json.loads((lw_state / "state.json").read_text(encoding="utf-8"))
    assert st["wake_needs_fresh"] is True
    assert st["wake_clamp_until"] == 10060.0

    # Step in < WAKE_GAP_S increments (normal live sampler, no second sleep):
    # At +100 s (still < 300 s cap), extends by 60 s.
    now_box["t"] = 10100.0
    lw.cmd_sample(ns)
    st = json.loads((lw_state / "state.json").read_text(encoding="utf-8"))
    assert st["wake_needs_fresh"] is True
    assert st["wake_clamp_until"] == 10160.0

    # At +200 s (still < 300 s cap), extends by 60 s to 10260.0.
    now_box["t"] = 10200.0
    lw.cmd_sample(ns)
    st = json.loads((lw_state / "state.json").read_text(encoding="utf-8"))
    assert st["wake_needs_fresh"] is True
    assert st["wake_clamp_until"] == 10260.0

    # At +280 s (20 s left under 300 s cap), extends only up to wake_at + WAKE_CLAMP_MAX_S = 10300.0.
    now_box["t"] = 10280.0
    lw.cmd_sample(ns)
    st = json.loads((lw_state / "state.json").read_text(encoding="utf-8"))
    assert st["wake_needs_fresh"] is True
    assert st["wake_clamp_until"] == 10300.0

    # At +305 s (>= 300 s cap), releases wake_needs_fresh even with coord.sock present!
    now_box["t"] = 10305.0
    lw.cmd_sample(ns)
    st = json.loads((lw_state / "state.json").read_text(encoding="utf-8"))
    assert st["wake_needs_fresh"] is False
    assert st["wake_clamp_until"] == 10300.0


def test_read_provider_catalog_cached_splits_comma_separated_modes_and_thinking_options(
    tmp_path: Path, monkeypatch
) -> None:
    """Paseo emits `modes` and `thinkingOptions` as comma-separated strings; do not iterate chars."""
    def fake_paseo_json(_cli: str, args: list[str], **_kw):
        if args[:1] == ["status"]:
            return {"serverId": "srv_test", "daemonVersion": "0.19.3"}
        if args[:2] == ["provider", "ls"]:
            return [
                {
                    "id": "antigravity",
                    "status": "available",
                    "modes": "Default, Accept edits, Auto, Plan, Full access",
                },
                {
                    "id": "codex",
                    "status": "available",
                    "availableModes": [{"id": "default"}, {"id": "full-access"}],
                },
                {
                    "id": "pi",
                    "status": "available",
                    "modes": "",
                },
            ]
        if args[:3] == ["provider", "models", "antigravity"]:
            return [
                {
                    "id": "gemini-4-neon",
                    "thinkingOptionIds": ["low", "medium", "high"],
                    "thinkingOptions": "low, medium, high",
                },
                {
                    "id": "gemini-4-carbon",
                    "thinkingOptionIds": [],
                    "thinkingOptions": "low, high, xhigh",
                },
            ]
        if args[:3] == ["provider", "models", "codex"]:
            return [{"id": "gpt-6.2-sol", "thinkingOptions": [{"id": "medium"}, {"id": "high"}]}]
        if args[:3] == ["provider", "models", "pi"]:
            return []
        return None

    monkeypatch.setattr(lwf, "_paseo_json", fake_paseo_json)
    cat = lwf.read_provider_catalog_cached(tmp_path, now_ts=1000.0)

    assert cat["provider_catalogs"]["antigravity"]["modes"] == [
        "Default",
        "Accept edits",
        "Auto",
        "Plan",
        "Full access",
    ]
    assert cat["provider_catalogs"]["antigravity"]["thinking_options"] == [
        "high",
        "low",
        "medium",
        "xhigh",
    ]
    assert cat["provider_catalogs"]["codex"]["modes"] == ["default", "full-access"]
    assert cat["provider_catalogs"]["codex"]["thinking_options"] == ["high", "medium"]
    assert cat["provider_catalogs"]["pi"]["modes"] == []


def test_scan_warm_repos_and_beacon_inclusion(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "djbclark-ade" / ".git").mkdir(parents=True)
    (src / "tendcf" / ".git").mkdir(parents=True)
    (src / "tendcf-slice-wt" / ".git").mkdir(parents=True)  # excluded *-wt worktree
    (src / "plain-dir").mkdir()  # no .git -> excluded
    (src / ".hidden" / ".git").mkdir(parents=True)  # hidden -> excluded

    repos = lwf.scan_warm_repos(["~/src"], home=tmp_path)
    assert repos == ["djbclark-ade", "tendcf"]

    beacon = lwf.build_beacon(
        profile={"host": "bigmac", "profile": "headless", "interactive": False, "max_agents": 16, "host_entry": {"repo_roots": ["~/src"]}},
        load1=1.0,
        cores=10,
        mem_total_mb=65536.0,
        mem_avail_mb=32000.0,
        churn_pages_s=0.0,
        pageins_s=0.0,
        swapins_s=0.0,
        running_agents=1,
        reserved_agents=0,
        active_frontier_agents=[],
        catalog={},
        cgroup_mem=None,
        power={"on_ac_power": True, "battery_pct": 100},
        now_ts=1_700_000_000.0,
        home=tmp_path,
    )
    assert beacon["warm_repos"] == ["djbclark-ade", "tendcf"]



