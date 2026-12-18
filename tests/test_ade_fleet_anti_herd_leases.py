"""Tests for Phase 2C disjoint two-phase anti-herd leases & beacon census deduplication."""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_fleet_config as afc  # noqa: E402
import ade_fleet_router as afr  # noqa: E402
import ade_fleet_state as afs  # noqa: E402
import load_watch_fleet as lwf  # noqa: E402


def _make_cfg() -> afc.FleetConfig:
    hosts = (
        afc.HostConfig(
            name="bigmac",
            server_id="srv_BIGMAC",
            os="macos",
            arch="arm64",
            eligible_workers=True,
            eligible_builds=True,
            interactive_candidate=True,
            allow_private_repos=True,
            max_agents_interactive=4,
            max_agents_headless=16,
            memory_cap_gb=64,
        ),
        afc.HostConfig(
            name="vps-hub",
            server_id="srv_VPS",
            os="linux",
            arch="x86_64",
            ssh_alias="vps-hub",
            eligible_workers=True,
            eligible_builds=True,
            interactive_candidate=False,
            allow_private_repos=True,
            max_agents_headless=2,
            memory_cap_gb=18,
        ),
        afc.HostConfig(
            name="mac",
            server_id="srv_MAC",
            os="macos",
            arch="arm64",
            ssh_alias="mac",
            eligible_workers=True,
            eligible_builds=True,
            interactive_candidate=True,
            allow_private_repos=True,
            max_agents_interactive=4,
            max_agents_headless=4,
            memory_cap_gb=16,
        ),
    )
    base = afc.load_fleet_config(overlay_path=REPO / "nonexistent-overlay-sentinel.toml")
    return replace(
        base,
        enabled=True,
        default_interactive="bigmac",
        hosts=hosts,
    )


def _beacon(
    host: str,
    server_id: str,
    *,
    interactive: bool = False,
    running: int = 0,
    max_agents: int = 2,
    running_agent_ids: list[str] | None = None,
    agent_census_ts_ms: int | None = None,
    now_ts: float = 1_700_000_000.0,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "host": host,
        "server_id": server_id,
        "os": "linux" if host == "vps-hub" else "macos",
        "arch": "x86_64" if host == "vps-hub" else "arm64",
        "ts": "2023-11-14T22:13:20Z",
        "ts_epoch": now_ts,
        "agent_census_ts_ms": agent_census_ts_ms,
        "interactive": interactive,
        "profile": "interactive" if interactive else "headless",
        "cores": 8,
        "load1": 0.4,
        "load1_per_core": 0.05,
        "mem_total_mb": 16384.0,
        "mem_avail_mb": 12000.0,
        "running_agents": running,
        "running_agent_ids": list(running_agent_ids or []),
        "reserved_agents": 0,
        "max_agents": max_agents,
        "providers_available": ["claude", "codex"],
        "admit_workers_ok": True,
        "admit_builds_ok": True,
    }


def test_two_phase_lease_deduplication_eliminates_under_and_double_count() -> None:
    """Phase 2C Gate 4 (§XII.C.2): launching -> spawned -> beacon census deduplicates with zero gap or double-count."""
    t0 = 1_700_000_000_000
    aid = "11111111-1111-4111-8111-111111111111"

    # 1. Launching lease counts (+1) while unexpired.
    launching = afs.build_lease_record(
        lease_id="ls-1",
        host="vps-hub",
        caller_host="bigmac",
        slice_name="s1",
        phase="launching",
        now_ms=t0,
    )
    stale_beacon = _beacon("vps-hub", "srv_VPS", running=1, max_agents=2, agent_census_ts_ms=t0 - 5_000)
    assert afs.lease_counts_against_host(launching, stale_beacon, t0 + 10_000) is True
    assert afs.count_active_pending_leases([launching], {"vps-hub": stale_beacon}, now_ms=t0 + 10_000) == {"vps-hub": 1}

    # Expired launching lease no longer counts.
    assert afs.lease_counts_against_host(launching, stale_beacon, t0 + afs.LEASE_TTL_MS + 1) is False

    # Launching lease bound to a target `admit_reservation_id` already in beacon.reserved_reservation_ids deduplicates to 0 (no double-count)!
    bound_launching = afs.build_lease_record(
        lease_id="ls-1",
        host="vps-hub",
        caller_host="bigmac",
        slice_name="s1",
        phase="launching",
        admit_reservation_id="res-999",
        now_ms=t0,
    )
    beacon_with_res = dict(stale_beacon, reserved_agents=1, reserved_reservation_ids=["res-999"])
    assert afs.lease_counts_against_host(bound_launching, beacon_with_res, t0 + 5_000) is False
    # If beacon has not yet observed res-999, lease still counts (+1)!
    assert afs.lease_counts_against_host(bound_launching, stale_beacon, t0 + 5_000) is True

    # 2. Released (definite pre-spawn failure) immediately counts 0.
    released = afs.build_lease_record(
        lease_id="ls-1",
        host="vps-hub",
        caller_host="bigmac",
        slice_name="s1",
        phase="released",
        now_ms=t0 + 1_000,
    )
    assert afs.lease_counts_against_host(released, stale_beacon, t0 + 1_000) is False

    # 3. Spawned lease STILL counts (+1) before the next beacon tick observes it (eliminates 18 s under-count!).
    spawned = afs.build_lease_record(
        lease_id="ls-1",
        host="vps-hub",
        caller_host="bigmac",
        slice_name="s1",
        phase="spawned",
        now_ms=t0 + 5_000,
        created_at_ms=t0,
        spawned_at_ms=t0 + 5_000,
        agent_id=aid,
    )
    assert afs.lease_counts_against_host(spawned, stale_beacon, t0 + 10_000) is True

    # Beacon captured within 2 s of spawn WITHOUT agent_id still counts (protects against clock skew / race).
    near_beacon = _beacon("vps-hub", "srv_VPS", running=1, max_agents=2, agent_census_ts_ms=t0 + 6_500)
    assert afs.lease_counts_against_host(spawned, near_beacon, t0 + 10_000) is True

    # 4. Next beacon tick includes `agent_id` in `running_agent_ids` -> deduplicates immediately to 0!
    seen_by_id = _beacon(
        "vps-hub",
        "srv_VPS",
        running=2,
        max_agents=2,
        running_agent_ids=[aid],
        agent_census_ts_ms=t0 + 5_500,
    )
    assert afs.lease_counts_against_host(spawned, seen_by_id, t0 + 10_000) is False

    # 5. Or beacon census captured >= spawned_at_ms + 2000 (e.g., short worker already exited) -> deduplicates to 0!
    post_census = _beacon("vps-hub", "srv_VPS", running=1, max_agents=2, agent_census_ts_ms=t0 + 7_000)
    assert afs.lease_counts_against_host(spawned, post_census, t0 + 10_000) is False
    assert afs.count_active_pending_leases([spawned], {"vps-hub": post_census}, now_ms=t0 + 10_000) == {}


def test_router_avoids_dogpiling_full_host_with_active_lease_and_reopens_after_census() -> None:
    """Two concurrent planners avoid dogpiling vps-hub (max=2, running=1) while a lease is in flight."""
    cfg = _make_cfg()
    now_ts = 1_700_000_000.0
    t_ms = int(now_ts * 1000)
    b_big = _beacon("bigmac", "srv_BIGMAC", interactive=True, running=0, max_agents=4, now_ts=now_ts)
    b_vps = _beacon("vps-hub", "srv_VPS", running=1, max_agents=2, agent_census_ts_ms=t_ms - 5_000, now_ts=now_ts)
    b_mac = _beacon("mac", "srv_MAC", running=2, max_agents=4, agent_census_ts_ms=t_ms - 5_000, now_ts=now_ts)
    snap: dict[str, Any] = {
        "settings": {
            "enabled": True,
            "beacon_stale_seconds": 90.0,
            "beacon_future_skew_seconds": 10.0,
            "max_host_rank_tradeoff": 2,
            "default_interactive": "bigmac",
        },
        "hosts": {h.name: h.to_dict() for h in cfg.hosts},
        "interactive_host": "bigmac",
        "beacons": {"bigmac": b_big, "vps-hub": b_vps, "mac": b_mac},
    }
    cands = [{"service": "claude", "provider": "claude", "model": "claude-sonnet-5-5", "rank": 1}]

    # With active launching lease on vps-hub (running=1 + lease=1 == max 2), planner routes 2nd slice to mac!
    lease = afs.build_lease_record(
        lease_id="ls-busy",
        host="vps-hub",
        caller_host="bigmac",
        slice_name="s1",
        phase="launching",
        now_ms=t_ms,
    )
    extra = afs.count_active_pending_leases([lease], snap["beacons"], now_ms=t_ms)
    assert extra == {"vps-hub": 1}
    hp = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_MAC", "srv_VPS"},
        extra_reserved_by_host=extra,
        now_ts=now_ts,
    )
    assert hp.target_host == "mac"
    assert "vps-hub" in hp.host_candidates_rejected

    # Once vps-hub's post-spawn beacon arrives showing the worker finished (running=1, census >= spawned+2000), slot reopens!
    spawned = afs.build_lease_record(
        lease_id="ls-busy",
        host="vps-hub",
        caller_host="bigmac",
        slice_name="s1",
        phase="spawned",
        now_ms=t_ms,
        spawned_at_ms=t_ms,
        agent_id="22222222-2222-4222-8222-222222222222",
    )
    snap["beacons"]["vps-hub"] = _beacon(
        "vps-hub", "srv_VPS", running=1, max_agents=2, agent_census_ts_ms=t_ms + 3_000, now_ts=now_ts
    )
    extra2 = afs.count_active_pending_leases([spawned], snap["beacons"], now_ms=t_ms + 4_000)
    assert extra2 == {}
    hp2 = afr.select_host_for_slice(
        kind="code",
        ranked_candidates=cands,
        snapshot=snap,
        caller_host="bigmac",
        caller_os="macos",
        online_server_ids={"srv_MAC", "srv_VPS"},
        extra_reserved_by_host=extra2,
        now_ts=now_ts,
    )
    assert hp2.target_host == "vps-hub"


def test_active_launch_lease_lifecycle_renew_release_uncertain_and_coord_sock(tmp_path: Path) -> None:
    """Verify ActiveLaunchLease over a real Unix coord.sock: renew while launching, release pre-spawn, retain on uncertain."""
    published: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="al-", dir="/tmp") as sdir:
        os.chmod(sdir, 0o700)
        sock_path = Path(sdir) / "coord.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(16)
        stop = threading.Event()

        def _serve() -> None:
            srv.settimeout(0.1)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    raw = conn.recv(65536).decode("utf-8").strip()
                    if not raw:
                        continue
                    req = json.loads(raw)
                    cmd = req.get("command")
                    inp = req.get("input") or {}
                    if cmd == "fleet lease publish":
                        published.append(inp)
                        resp = {"ok": True, "result": {"ok": True, "seq": len(published)}}
                    elif cmd == "fleet lease list":
                        latest: dict[str, dict[str, Any]] = {}
                        for p in published:
                            latest[p["lease_id"]] = p["lease"]
                        resp = {
                            "ok": True,
                            "result": {
                                "provisioned": True,
                                "leases": [{"lease": v} for v in latest.values()],
                            },
                        }
                    else:
                        resp = {"ok": False, "error": {"code": "UNKNOWN"}}
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            srv.close()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()
        try:
            client = afs.CoordFleetClient(sock_path=sock_path, timeout_s=2.0)

            # 1. Slow launch renews `launching`, then transitions to `spawned`.
            l1 = afs.ActiveLaunchLease(
                host="vps-hub",
                caller_host="bigmac",
                slice_name="slow-slice",
                lease_id="ls-slow",
                coord_client=client,
                renew_interval_s=0.05,
            )
            assert l1.start() is True
            time.sleep(0.14)
            assert l1.mark_spawned("33333333-3333-4333-8333-333333333333", spawned_at_ms=1_700_000_005_000) is True
            l1_phases = [p["lease"]["phase"] for p in published if p["lease_id"] == "ls-slow"]
            assert l1_phases.count("launching") >= 2
            assert l1_phases[-1] == "spawned"

            # 2. Definite pre-spawn failure publishes `released`.
            l2 = afs.ActiveLaunchLease(
                host="vps-hub",
                caller_host="bigmac",
                slice_name="pre-fail",
                lease_id="ls-prefail",
                coord_client=client,
                renew_interval_s=10.0,
            )
            assert l2.start() is True
            assert l2.release_pre_spawn() is True
            l2_phases = [p["lease"]["phase"] for p in published if p["lease_id"] == "ls-prefail"]
            assert l2_phases == ["launching", "released"]

            # 3. Uncertain outcome stops renewal WITHOUT publishing `released` (lease retained!).
            l3 = afs.ActiveLaunchLease(
                host="mac",
                caller_host="bigmac",
                slice_name="uncertain",
                lease_id="ls-uncertain",
                coord_client=client,
                renew_interval_s=10.0,
            )
            assert l3.start() is True
            l3.stop_uncertain()
            l3_phases = [p["lease"]["phase"] for p in published if p["lease_id"] == "ls-uncertain"]
            assert l3_phases == ["launching"]

            # 4. load_active_pending_leases reads over coord.sock and counts l1 (spawned, not in beacon) + l3 (launching), skipping l2 (released)!
            counts = afs.load_active_pending_leases(
                {"vps-hub": _beacon("vps-hub", "srv_VPS", agent_census_ts_ms=1_700_000_000_000)},
                coord_client=client,
            )
            assert counts == {"vps-hub": 1, "mac": 1}
        finally:
            stop.set()
            t.join(timeout=2)


def test_build_beacon_includes_census_ts_and_caps_running_agent_ids() -> None:
    prof = {
        "host": "vps-hub",
        "profile": "headless",
        "interactive": False,
        "max_agents": 14,
        "host_entry": {"server_id": "srv_VPS", "os": "linux", "arch": "x86_64"},
    }
    ids = [f"00000000-0000-4000-8000-{i:012d}" for i in range(40)]
    beacon = lwf.build_beacon(
        profile=prof,
        load1=0.5,
        cores=8,
        mem_total_mb=18432.0,
        mem_avail_mb=12000.0,
        churn_pages_s=None,
        pageins_s=None,
        swapins_s=None,
        running_agents=40,
        running_agent_ids=ids,
        agent_census_ts_ms=1_700_000_000_123,
        reserved_agents=0,
        active_frontier_agents=[],
        catalog={"providers_available": ["claude"]},
        cgroup_mem=None,
        power={},
        now_ts=1_700_000_000.5,
    )
    assert beacon["agent_census_ts_ms"] == 1_700_000_000_123
    assert len(beacon["running_agent_ids"]) == 32
    assert beacon["running_agent_ids"][0] == ids[0]
