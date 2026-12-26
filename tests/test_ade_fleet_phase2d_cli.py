"""Phase 2D CLI wiring tests for `bin/ade_lead_of.py` (`ensure`) and `bin/ade_self_session.py` (`handoff`/`accept`/`rollback-fleet`)."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_fleet_leads as afl  # noqa: E402
import ade_lead_of as lead_of  # noqa: E402
import ade_self_session as ss  # noqa: E402
from test_ade_lead_succession import A, B  # noqa: E402


class _MockLeadStore:
    """In-memory atomic NATS CAS store for Phase 2D CLI wiring tests."""

    def __init__(self) -> None:
        self.seq = 0
        self.records: dict[str, tuple[int, dict[str, Any]]] = {}

    def get_lead(self, repo: str) -> tuple[int, dict[str, Any] | None, str | None]:
        cur = self.records.get(repo)
        if cur is None:
            return 0, None, None
        return cur[0], copy.deepcopy(cur[1]), None

    def cas_lead(self, repo: str, expected_seq: int, record: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        cur = self.records.get(repo)
        cur_seq = cur[0] if cur is not None else 0
        if expected_seq != cur_seq:
            raise afl.FleetLeadConflictError(f"CAS mismatch: expected {expected_seq}, got {cur_seq}")
        self.seq += 1
        self.records[repo] = (self.seq, copy.deepcopy(record))
        return self.seq, copy.deepcopy(record)

    def list_leads(self) -> tuple[list[dict[str, Any]], str | None]:
        return [copy.deepcopy(v[1]) for v in self.records.values()], None


def _init_clean_git_repo(tmp_path: Path, name: str = "demo") -> Path:
    remote = tmp_path / f"{name}-origin.git"
    subprocess.run(["git", "init", "--bare", "-q", str(remote)], check=True)
    repo = tmp_path / name
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q", "-b", "main"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(remote)], check=True)
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    subprocess.run(["git", "-C", str(repo), "push", "-q", "-u", "origin", "main"], check=True)
    return repo


# --- Part 1: `ade-lead-of ensure` fleet CAS wiring -------------------------------------------------------------------


def test_launch_top_level_lead_stamps_headless_remote_host_and_creating_attempt():
    seen: dict[str, Any] = {}
    new_id = str(uuid.uuid4())

    def _runner(argv, **kw):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, json.dumps({"agentId": new_id}), "")

    got = lead_of.launch_top_level_lead(
        "demo",
        cwd="/repo/demo",
        flags=["--provider", "codex/gpt-5", "--no-wait"],
        brief="STANDBY",
        predecessor=A,
        remote_host="srv_VPS",
        creating_attempt="ens-123",
        runner=_runner,
    )
    assert got == new_id
    argv = seen["argv"]
    assert argv[:4] == ["paseo", "--host", "srv_VPS", "run"]
    assert "ade.lead_mode=headless" in argv
    assert "ade.creating_attempt=ens-123" in argv
    assert f"ade.predecessor={A}" in argv

    with pytest.raises(lead_of.EnsureError, match="invalid remote_host"):
        lead_of.launch_top_level_lead(
            "demo", cwd="/repo/demo", flags=[], brief="B", predecessor=None, remote_host="--evil", runner=_runner
        )


def test_ensure_repo_lead_fleet_cas_standby_commit_activate_and_pins(tmp_path: Path):
    store = _MockLeadStore()
    repo_dir = tmp_path / "demo"
    repo_dir.mkdir()
    home = tmp_path / "paseo-home"
    home.mkdir()
    state = tmp_path / "state"
    rdir = state / "repo-leads"
    env = {"HOME": str(tmp_path), "PASEO_HOME": str(home), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac"}

    now_box = [1_700_000_000_000]
    events: list[str] = []
    launched_id = str(uuid.uuid4())
    activated: list[tuple[str, str, str | None]] = []
    archived: list[tuple[str, str | None]] = []

    def _plan(repo, *, cwd, lead_hint, env=None):
        events.append("plan")
        return ["--provider", "claude/opus", "--no-wait"]

    def _launch(repo, *, cwd, flags, brief, predecessor, paseo="paseo", env=None):
        events.append("launch_standby")
        assert "STANDBY" in brief
        # During standby launch, store MUST still be in `creating` state!
        _, cur, _ = store.get_lead(repo)
        assert cur is not None and cur["state"] == "creating"
        return launched_id

    def _activate(agent_id, brief, *, paseo="paseo", remote_host=None, env=None):
        events.append("activate")
        # Activation MUST happen ONLY AFTER CAS commits `active`!
        _, cur, _ = store.get_lead("demo")
        assert cur is not None and cur["state"] == "active" and cur["owner"]["agent_id"] == agent_id
        activated.append((agent_id, brief, remote_host))

    def _archive(agent_id, *, paseo="paseo", remote_host=None, env=None):
        archived.append((agent_id, remote_host))
        return True

    # 1. Dry-run is strictly read-only and reports selected remote host.
    dr = lead_of.ensure_repo_lead(
        "demo",
        inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
        list_agents=lambda: [],
        plan=_plan,
        launch=_launch,
        cwd=str(repo_dir),
        dry_run=True,
        state_dir=state,
        repo_leads_dir=rdir,
        home=home,
        env=env,
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_inspect_owner=lambda _o: "absent",
        fleet_now_ms=lambda: now_box[0],
    )
    assert dr["status"] == "dry-run" and dr["target_host"] == "vps-hub" and dr["target_server_id"] == "srv_VPS"
    assert store.get_lead("demo") == (0, None, None)

    # 2. Live ensure executes standby-before-CAS -> commit -> activate in strict order!
    events.clear()
    opened = lead_of.ensure_repo_lead(
        "demo",
        inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
        list_agents=lambda: [],
        plan=_plan,
        launch=_launch,
        cwd=str(repo_dir),
        state_dir=state,
        repo_leads_dir=rdir,
        home=home,
        env=env,
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_inspect_owner=lambda _o: "absent",
        fleet_activate=_activate,
        fleet_archive=_archive,
        fleet_now_ms=lambda: now_box[0],
    )
    assert opened["status"] == "opened" and opened["lead"] == launched_id and opened["host"] == "vps-hub"
    assert events == ["plan", "launch_standby", "activate"]
    assert len(activated) == 1 and activated[0][2] == "srv_VPS" and "STANDBY" not in activated[0][1]
    assert archived == []

    # 3. Second ensure observes active remote lead without running plan or launch!
    events.clear()
    live = lead_of.ensure_repo_lead(
        "demo",
        inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
        list_agents=lambda: [],
        plan=_plan,
        launch=_launch,
        cwd=str(repo_dir),
        state_dir=state,
        repo_leads_dir=rdir,
        home=home,
        env=env,
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_inspect_owner=lambda o: "live" if o["agent_id"] == launched_id else "absent",
        fleet_now_ms=lambda: now_box[0] + 5_000,
    )
    assert live["status"] == "live" and live["lead"] == launched_id and live["source"] == "fleet-leads"
    assert events == []

    # 4. Unreachable active owner fails closed (`EnsureError`).
    with pytest.raises(lead_of.EnsureError, match="owner_unreachable"):
        lead_of.ensure_repo_lead(
            "demo",
            inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
            list_agents=lambda: [],
            plan=_plan,
            launch=_launch,
            cwd=str(repo_dir),
            state_dir=state,
            repo_leads_dir=rdir,
            home=home,
            env=env,
            fleet_lead_client=store,
            fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
            fleet_inspect_owner=lambda _o: "unreachable",
            fleet_now_ms=lambda: now_box[0] + 6_000,
        )


def test_ensure_repo_lead_aborts_and_archives_orphan_standby_on_commit_conflict(tmp_path: Path):
    store = _MockLeadStore()
    repo_dir = tmp_path / "demo"
    repo_dir.mkdir()
    home = tmp_path / "paseo-home"
    home.mkdir()
    state = tmp_path / "state"
    rdir = state / "repo-leads"
    env = {"HOME": str(tmp_path), "PASEO_HOME": str(home), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac"}
    now_box = [1_700_000_000_000]
    orphan_id = str(uuid.uuid4())
    activated: list[str] = []
    archived: list[tuple[str, str | None]] = []

    def _slow_launch(repo, *, cwd, flags, brief, predecessor, paseo="paseo", env=None):
        # Advance clock past the 90 s creation fence before commit_lead_create runs!
        now_box[0] += 95_000
        return orphan_id

    with pytest.raises(lead_of.EnsureError, match="aborted_orphan"):
        lead_of.ensure_repo_lead(
            "demo",
            inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
            list_agents=lambda: [],
            plan=lambda *a, **k: ["--provider", "claude/opus", "--no-wait"],
            launch=_slow_launch,
            cwd=str(repo_dir),
            state_dir=state,
            repo_leads_dir=rdir,
            home=home,
            env=env,
            fleet_lead_client=store,
            fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
            fleet_inspect_owner=lambda _o: "absent",
            fleet_activate=lambda aid, *a, **k: activated.append(aid),
            fleet_archive=lambda aid, *, remote_host=None, **k: (archived.append((aid, remote_host)) or True),
            fleet_now_ms=lambda: now_box[0],
        )
    assert activated == []
    assert archived == [(orphan_id, "srv_VPS")]


def test_ensure_repo_lead_respects_local_pin_and_in_progress(tmp_path: Path):
    store = _MockLeadStore()
    repo_dir = tmp_path / "pinned"
    repo_dir.mkdir()
    (repo_dir / ".ade").mkdir()
    (repo_dir / ".ade" / "fleet.toml").write_text('schema = 1\nlead_host = "local"\n', encoding="utf-8")
    home = tmp_path / "paseo-home"
    home.mkdir()
    state = tmp_path / "state"
    rdir = state / "repo-leads"
    env = {"HOME": str(tmp_path), "PASEO_HOME": str(home), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac"}

    dr = lead_of.ensure_repo_lead(
        "pinned",
        inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
        list_agents=lambda: [],
        plan=lambda *a, **k: ["--provider", "claude/opus", "--no-wait"],
        launch=lambda *a, **k: B,
        cwd=str(repo_dir),
        dry_run=True,
        state_dir=state,
        repo_leads_dir=rdir,
        home=home,
        env=env,
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_inspect_owner=lambda _o: "absent",
    )
    assert dr["status"] == "dry-run" and dr["target_host"] == "bigmac" and dr["target_server_id"] == "srv_BIGMAC"

    # Seed an active in-progress creation -> returns `in_progress` without launching!
    t0 = 1_700_000_000_000
    store.cas_lead("pinned", 0, {
        "repo": "pinned", "epoch": 1, "state": "creating", "owner": None,
        "candidate": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": None, "attempt_id": "att-1", "fence_deadline_ms": t0 + 90_000},
        "predecessor": None,
    })
    res = lead_of.ensure_repo_lead(
        "pinned",
        inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
        list_agents=lambda: [],
        plan=lambda *a, **k: pytest.fail("plan should not run while in_progress"),
        launch=lambda *a, **k: pytest.fail("launch should not run while in_progress"),
        cwd=str(repo_dir),
        state_dir=state,
        repo_leads_dir=rdir,
        home=home,
        env=env,
        fleet_lead_client=store,
        fleet_now_ms=lambda: t0 + 10_000,
    )
    assert res["status"] == "in_progress" and res["state"] == "creating"


def test_ensure_repo_lead_fails_closed_on_configured_authority_outage_and_uses_real_router(tmp_path: Path, monkeypatch):
    """Codex P1 #1 & #2: configured coord.sock outage never bypasses CAS; real ade_fleet_router signature selects remote host."""
    repo_dir = tmp_path / "demo"
    repo_dir.mkdir()
    home = tmp_path / "paseo-home"
    home.mkdir()
    state = tmp_path / "state"
    rdir = state / "repo-leads"
    # 1. Explicit ADE_FLEET_COORD_SOCK pointing to a missing socket MUST fail closed (never open legacy local lead).
    env_down = {
        "HOME": str(tmp_path), "PASEO_HOME": str(home),
        "ADE_FLEET_COORD_SOCK": str(tmp_path / "missing.sock"),
        "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac",
    }
    with pytest.raises(lead_of.EnsureError, match="fleet lead authority unavailable"):
        lead_of.ensure_repo_lead(
            "demo",
            inspect=lambda _i: (_ for _ in ()).throw(LookupError()),
            list_agents=lambda: [],
            plan=lambda *a, **k: pytest.fail("must not plan on authority outage"),
            launch=lambda *a, **k: pytest.fail("must not launch on authority outage"),
            cwd=str(repo_dir),
            state_dir=state,
            repo_leads_dir=rdir,
            home=home,
            env=env_down,
        )

    # 2. Real `_select_fleet_lead_host` without `fleet_host_selector` calls `ade_fleet_router.select_host_for_slice()` cleanly.
    import time as _time  # noqa: PLC0415
    import ade_fleet_router as frouter  # noqa: PLC0415

    now_epoch = _time.time()
    fake_snap = {
        "settings": {
            "enabled": True,
            "beacon_stale_seconds": 90,
            "beacon_future_skew_seconds": 10,
            "max_host_rank_tradeoff": 2,
            "default_interactive": "bigmac",
        },
        "interactive_host": "bigmac",
        "hosts": {
            "bigmac": {
                "name": "bigmac", "server_id": "srv_BIGMAC", "os": "macos", "eligible_workers": True,
                "interactive_candidate": True, "allow_private_repos": True, "memory_cap_gb": 64, "capabilities": ["macos"],
            },
            "vps-hub": {
                "name": "vps-hub", "server_id": "srv_VPS", "os": "linux", "eligible_workers": True,
                "interactive_candidate": False, "allow_private_repos": True, "ssh_target": "vps-hub",
                "memory_cap_gb": 16, "capabilities": ["linux"],
            },
        },
        "beacons": {
            "bigmac": {
                "host": "bigmac", "server_id": "srv_BIGMAC", "ts_epoch": now_epoch, "profile": "interactive",
                "admit_workers_ok": True, "running_agents": 4, "max_agents": 6, "reserved_agents": 0, "load_per_core": 1.2,
                "admit_per_core": 2.5, "mem_avail_mb": 20000, "mem_total_mb": 65536,
                "providers_available": ["claude", "codex"],
                "warm_repos": ["demo"], "rpc_exec_ready": True,
            },
            "vps-hub": {
                "host": "vps-hub", "server_id": "srv_VPS", "ts_epoch": now_epoch, "profile": "headless",
                "admit_workers_ok": True, "running_agents": 0, "max_agents": 12, "reserved_agents": 0, "load_per_core": 0.1,
                "admit_per_core": 5.0, "mem_avail_mb": 14000, "mem_total_mb": 16384,
                "providers_available": ["claude", "codex"],
                "provider_catalogs": {"claude": {"models": ["claude-sonnet-5-5"]}, "codex": {"models": ["gpt-5"]}},
                "warm_repos": ["demo"], "rpc_exec_ready": True,
            },
        },
    }
    monkeypatch.setattr(frouter, "load_fleet_snapshot", lambda **_k: fake_snap)
    monkeypatch.setattr(frouter, "read_online_server_ids", lambda **_k: {"srv_BIGMAC", "srv_VPS"})
    monkeypatch.setattr(frouter, "_resolve_caller_rpc_ready", lambda _explicit=None: True)
    thost, tsrv, is_rem = lead_of._select_fleet_lead_host(
        "demo", str(repo_dir), env={"HOME": str(tmp_path), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac"},
        home=home, provider_hint="codex", model_hint="gpt-5",
    )
    assert (thost, tsrv, is_rem) == ("vps-hub", "srv_VPS", True)
    # Also verify no-hint call (as used by `ensure_repo_lead`) passes populated provider_catalogs cleanly.
    thost2, tsrv2, is_rem2 = lead_of._select_fleet_lead_host(
        "demo", str(repo_dir), env={"HOME": str(tmp_path), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac"},
        home=home,
    )
    assert (thost2, tsrv2, is_rem2) == ("vps-hub", "srv_VPS", True)


    # Hermes leads open only on the `[lead_launch].hosts` host (vps-hub since 2026-12-19): the real router is restricted to it.
    # A disallowed host advertising hermes never attracts the lead; the allowed local host keeps it.
    fake_snap["beacons"]["bigmac"]["providers_available"].append("hermes")
    local, _, _ = _fleet_hermes_ensure(tmp_path, local=("vps-hub", "srv_VPS"), target=None, dry_run=True)
    assert local.get("status") == "dry-run" and local["target_host"] == "vps-hub", local

    fake_snap["beacons"]["vps-hub"]["providers_available"].append("hermes")
    remote, _, _ = _fleet_hermes_ensure(tmp_path / "mac", local=("mac", "srv_MAC"), target=None, dry_run=True)
    assert remote.get("status") == "dry-run" and remote["target_host"] == "vps-hub", remote
    # From the disallowed interactive host the lead goes to the allowed remote host, never stays on bigmac.
    from_old, _, _ = _fleet_hermes_ensure(tmp_path / "old", local=("bigmac", "srv_BIGMAC"), target=None, dry_run=True)
    assert from_old.get("status") == "dry-run" and from_old["target_host"] == "vps-hub", from_old


# --- Part 2: `ade-self-session` cross-host handoff, accept CAS, rollback, Tier-1 SESSION_LOG.md ---------------------


class _TwoHostStager:
    """Simulates staging handoff artifacts onto a separate destination filesystem (`dest_home`)."""

    def __init__(self, dest_home: Path, dest_repo: Path, *, fail: bool = False) -> None:
        self.dest_home = dest_home
        self.dest_repo = dest_repo
        self.fail = fail
        self.staged_bundles: list[dict] = []
        self.staged_records: list[tuple[str, dict]] = []

    def stage_bundle(self, target_host: str, *, repo_name: str, token: str, checkpoint_path: str,
                     checkpoint_sha256: str, tier1_meta: dict | None, head_sha: str | None, record_filename: str) -> dict:
        if self.fail:
            raise ss.SessionError("simulated_ssh_unreachable")
        dest_state = self.dest_home / ".local" / "state" / "djbclark-ade" / "self-session"
        dest_state.mkdir(parents=True, exist_ok=True)
        dest_paseo = self.dest_home / ".paseo"
        dest_paseo.mkdir(parents=True, exist_ok=True)
        dest_chk = dest_state / f"{token}.checkpoint.md"
        dest_chk.write_bytes(Path(checkpoint_path).read_bytes())
        dest_t1 = None
        if isinstance(tier1_meta, dict):
            hroot = self.dest_home / ".local" / "state" / "handoffs"
            t1_path = hroot / tier1_meta["rel_canonical"]
            t1_path.parent.mkdir(parents=True, exist_ok=True)
            t1_path.write_bytes(Path(tier1_meta["canonical_path"]).read_bytes())
            dest_t1 = str(t1_path)
        res = {
            "ok": True,
            "cwd": str(self.dest_repo),
            "state_dir": str(dest_state),
            "paseo_home": str(dest_paseo),
            "checkpoint": str(dest_chk),
            "record": str(dest_state / record_filename),
            "ack_file": str(dest_state / f"{token}.ack.json"),
            "tool": str(self.dest_home / "src" / "djbclark-ade" / "bin" / "ade-self-session"),
            "tier1_path": dest_t1,
        }
        self.staged_bundles.append(res)
        return res

    def stage_record(self, target_host: str, *, record_path: str, record_doc: dict) -> None:
        p = Path(record_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(record_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self.staged_records.append((record_path, copy.deepcopy(record_doc)))


def _make_self_session_runner(
    pred_id: str,
    succ_id: str,
    cwd: str,
    pred_labels: dict[str, str],
    seen_runs: list[list[str]],
    *,
    archived_set: set[str] | None = None,
    unreachable_hosts: set[str] | None = None,
    succ_cwd: str | None = None,
):
    archived_ids = archived_set if archived_set is not None else set()
    down_hosts = unreachable_hosts if unreachable_hosts is not None else set()
    eff_succ_cwd = succ_cwd or cwd

    def _runner(cmd, **kw):
        if cmd and cmd[0] == "git":
            return subprocess.run(cmd, **kw)
        seen_runs.append(list(cmd))
        # Strip leading `paseo (--home H | --host S) --json`
        host_sel = None
        rest = list(cmd[1:])
        while rest and rest[0] in ("--home", "--host", "--json"):
            if rest[0] == "--host":
                host_sel = rest[1]
                rest = rest[2:]
            elif rest[0] == "--home":
                rest = rest[2:]
            else:
                rest = rest[1:]
        if host_sel and host_sel in down_hosts:
            return subprocess.CompletedProcess(cmd, 1, "", f"dial {host_sel}: connection refused")
        if rest[:2] == ["agent", "inspect"]:
            aid = rest[2]
            if aid == pred_id:
                row = {
                    "Id": pred_id, "Provider": "codex", "Model": "gpt-5", "Mode": "full-access",
                    "AvailableModes": [{"id": "full-access"}],
                    "Status": "idle", "Archived": pred_id in archived_ids, "Cwd": cwd,
                    "WorkspaceId": "wks_0123456789abcdef",
                    "Name": "Lead demo", "ParentAgentId": None, "PendingPermissions": [], "Labels": pred_labels,
                }
            else:
                row = {
                    "Id": succ_id, "Provider": "codex", "Model": "gpt-5", "Mode": "full-access",
                    "AvailableModes": [{"id": "full-access"}],
                    "Status": "idle", "Archived": succ_id in archived_ids, "Cwd": eff_succ_cwd,
                    "WorkspaceId": "wks_fedcba9876543210",
                    "Name": "Lead demo", "ParentAgentId": None, "PendingPermissions": [],
                    "Labels": {"ade.lead_mode": "headless", "ade.predecessor": pred_id},
                }
            return subprocess.CompletedProcess(cmd, 0, json.dumps(row), "")
        if rest[:2] == ["agent", "archive"]:
            aid = rest[2]
            archived_ids.add(aid)
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"agentId": aid, "archived": True}), "")
        if rest[:2] == ["agent", "ls"]:
            if "--label" in rest:
                lbl = rest[rest.index("--label") + 1]
                if lbl.startswith("ade.handoff="):
                    return subprocess.CompletedProcess(
                        cmd, 0, json.dumps([{"id": succ_id, "status": "idle", "workspaceId": "wks_fedcba9876543210"}]), ""
                    )
                return subprocess.CompletedProcess(cmd, 0, json.dumps([]), "")
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps([
                    {"id": pred_id, "status": "idle", "workspaceId": "wks_0123456789abcdef", "labels": pred_labels},
                    {"id": succ_id, "status": "idle", "workspaceId": "wks_fedcba9876543210"},
                ]),
                "",
            )
        if rest[:2] == ["workspace", "ls"]:
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps([{"id": "wks_0123456789abcdef", "name": "LEAD demo"}]), ""
            )
        if rest[:2] == ["provider", "ls"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps([{"provider": "codex", "status": "available", "enabled": True, "modes": [{"id": "full-access"}]}]),
                "",
            )
        if rest[:2] == ["agent", "run"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"agentId": succ_id, "status": "created"}), "")
        if rest[:2] == ["agent", "update"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"ok": True}), "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({}), "")

    return _runner


def test_self_session_cross_host_handoff_accept_cas_tier1_and_fenced_rollback(tmp_path: Path):
    repo = _init_clean_git_repo(tmp_path, "demo")
    checkpoint = tmp_path / "checkpoint.md"
    checkpoint.write_text("# Checkpoint\n\nAll work pushed.\n", encoding="utf-8")

    # Create out-of-tree Tier-1 SESSION_LOG.md with redirect pointer.
    handoffs = tmp_path / "handoffs"
    (handoffs / "demo" / "main").mkdir(parents=True)
    (handoffs / "chains" / "demo-chain").mkdir(parents=True)
    (handoffs / "demo" / "main" / "SESSION_LOG.md").write_text("---\nredirect: chains/demo-chain/SESSION_LOG.md\n---\n", encoding="utf-8")
    (handoffs / "chains" / "demo-chain" / "SESSION_LOG.md").write_text("# Tier-1 State\nClean.\n", encoding="utf-8")

    claims_dir = tmp_path / "claims"
    reports_dir = tmp_path / "reports"
    claims_dir.mkdir()
    reports_dir.mkdir()
    state = tmp_path / "ss-state"
    home_bigmac = tmp_path / "paseo-bigmac"
    home_vps = tmp_path / "paseo-vps"
    home_bigmac.mkdir()
    home_vps.mkdir()

    store = _MockLeadStore()
    t0 = 1_700_000_000_000
    now_box = [t0]
    store.cas_lead("demo", 0, {
        "repo": "demo", "epoch": 1, "state": "active",
        "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
        "candidate": None, "predecessor": None,
    })

    # 1. Unlabeled human chat (no --headless, no ade.lead_mode=headless) falls back cleanly to local!
    seen_unlab: list[list[str]] = []
    env_unlab = {
        "HOME": str(tmp_path), "PATH": os.environ.get("PATH", os.defpath),
        "PASEO_AGENT_ID": A, "PASEO_WORKSPACE_ID": "wks_0123456789abcdef",
        "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac", "ADE_SELF_SESSION_SKIP_QUOTA": "1",
    }
    svc_unlab = ss.Service(
        tmp_path / "ss-unlab", home_bigmac, env=env_unlab,
        runner=_make_self_session_runner(A, B, str(repo), {}, seen_unlab),
        quota_checker=lambda *_a, **_k: {"ok": True},
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_now_ms=lambda: now_box[0],
        fleet_claims_dir=claims_dir,
        fleet_reports_dir=reports_dir,
        fleet_handoffs_dir=handoffs,
    )
    rec_unlab = svc_unlab.handoff(checkpoint, quiesced=True, headless=False, migrate_host="auto")
    assert rec_unlab["fleet_migration"]["outcome"] == "local_fallback"
    assert "lead_not_headless_opt_in" in rec_unlab["fleet_migration"]["blockers"]
    assert "fleet_transfer" not in rec_unlab
    assert "ade.lead_mode" not in rec_unlab["identity"]["labels"]
    run_cmd_unlab = [c for c in seen_unlab if "run" in c][0]
    assert "--host" not in run_cmd_unlab

    # 2. Staging failure falls back cleanly to local WITHOUT fencing P!
    stager_fail = _TwoHostStager(tmp_path / "vps-home-fail", repo, fail=True)
    svc_fail = ss.Service(
        tmp_path / "ss-stage-fail", home_bigmac, env=env_unlab,
        runner=_make_self_session_runner(A, B, str(repo), {"ade.lead_mode": "headless"}, []),
        quota_checker=lambda *_a, **_k: {"ok": True},
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_now_ms=lambda: now_box[0],
        fleet_claims_dir=claims_dir,
        fleet_reports_dir=reports_dir,
        fleet_handoffs_dir=handoffs,
        fleet_artifact_stager=stager_fail,
    )
    rec_sfail = svc_fail.handoff(checkpoint, quiesced=True, headless=True, migrate_host="auto")
    assert rec_sfail["fleet_migration"]["outcome"] == "local_fallback"
    assert any("remote_staging_failed" in b for b in rec_sfail["fleet_migration"]["blockers"])
    assert store.get_lead("demo")[1]["state"] == "active"

    # 3. Clean headless lead with `--headless --migrate-host auto` stages artifacts onto separate vps-hub filesystem,
    #    fences P -> transferring, launches on srv_VPS with destination-valid paths, accepts CAS, and finishes cross-host!
    vps_home_root = tmp_path / "vps-home"
    vps_repo = tmp_path / "vps-demo-clone"
    subprocess.run(["git", "clone", "-q", str(repo), str(vps_repo)], check=True)
    stager_ok = _TwoHostStager(vps_home_root, vps_repo)
    seen_remote: list[list[str]] = []
    svc_pred = ss.Service(
        state, home_bigmac, env=env_unlab,
        runner=_make_self_session_runner(A, B, str(repo), {"ade.lead_mode": "headless"}, seen_remote),
        quota_checker=lambda *_a, **_k: {"ok": True},
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_now_ms=lambda: now_box[0],
        fleet_claims_dir=claims_dir,
        fleet_reports_dir=reports_dir,
        fleet_handoffs_dir=handoffs,
        fleet_artifact_stager=stager_ok,
    )
    rec_remote = svc_pred.handoff(checkpoint, quiesced=True, headless=True, migrate_host="auto")
    assert rec_remote["status"] == "awaiting-ack"
    assert rec_remote["fleet_migration"]["outcome"] == "remote_transfer"
    ft = rec_remote["fleet_transfer"]
    assert ft["repo"] == "demo" and ft["epoch"] == 1 and ft["target_host"] == "vps-hub" and ft["target_server_id"] == "srv_VPS"
    assert ft["tier1_session_log"]["rel_canonical"] == "chains/demo-chain/SESSION_LOG.md"
    assert Path(ft["dest_paths"]["checkpoint"]).is_file()
    assert Path(ft["dest_paths"]["record"]).is_file()
    assert Path(ft["dest_paths"]["tier1_path"]).is_file()
    assert rec_remote["identity"]["labels"]["ade.lead_mode"] == "headless"
    assert rec_remote["identity"]["labels"]["ade.predecessor_server"] == "srv_BIGMAC"
    run_cmd = [c for c in seen_remote if "run" in c][0]
    assert run_cmd[:3] == ["paseo", "--host", "srv_VPS"]
    assert run_cmd[run_cmd.index("--cwd") + 1] == str(vps_repo)
    # Prompt references destination paths (never bigmac paths!).
    assert ft["dest_paths"]["checkpoint"] in run_cmd[-1]
    assert ft["dest_paths"]["record"] in run_cmd[-1]
    assert str(state) not in run_cmd[-1]
    _, cur_store, _ = store.get_lead("demo")
    assert cur_store is not None and cur_store["state"] == "transferring"

    # 4. Successor B on `vps-hub` runs `accept` + `finish` against destination record -> commits CAS epoch 2 AND
    #    retires predecessor A remotely on `--host srv_BIGMAC`!
    dest_rec_path = Path(ft["dest_paths"]["record"])
    dest_state = Path(ft["dest_paths"]["state_dir"])
    dest_paseo_home = Path(ft["dest_paths"]["paseo_home"])
    ack_file = Path(ft["dest_paths"]["ack_file"])
    ack_file.write_text(json.dumps({
        "token": rec_remote["token"],
        "checkpoint_sha256": rec_remote["checkpoint_sha256"],
        "head": rec_remote["head"],
        "next_action": "Resume demo on vps-hub",
    }), encoding="utf-8")
    env_succ = {
        "HOME": str(vps_home_root), "PATH": os.environ.get("PATH", os.defpath),
        "PASEO_AGENT_ID": B, "ADE_LOCAL_SERVER_ID": "srv_VPS",
        "ADE_LOCAL_HOST": "vps-hub",
    }
    archived_ids: set[str] = set()
    seen_finish: list[list[str]] = []
    svc_succ = ss.Service(
        dest_state, dest_paseo_home, env=env_succ,
        runner=_make_self_session_runner(
            A, B, str(repo), {"ade.lead_mode": "headless"}, seen_finish,
            archived_set=archived_ids, succ_cwd=str(vps_repo),
        ),
        fleet_lead_client=store,
        fleet_now_ms=lambda: now_box[0] + 5_000,
    )
    rec_acc = svc_succ.accept(dest_rec_path, ack_file)
    assert rec_acc["status"] == "acknowledged"
    assert rec_acc["fleet_transfer"]["accepted_epoch"] == 2
    _, after_acc, _ = store.get_lead("demo")
    assert after_acc is not None and after_acc["state"] == "active" and after_acc["epoch"] == 2
    assert after_acc["owner"]["agent_id"] == B and after_acc["predecessor"]["agent_id"] == A

    rec_fin = svc_succ.finish(dest_rec_path, stable=0, timeout=0)
    assert rec_fin["status"] == "archived"
    assert rec_fin["fleet_transfer"]["predecessor_retirement"] == "archived_remote"
    assert A in archived_ids
    archive_cmds = [c for c in seen_finish if "archive" in c]
    assert archive_cmds and archive_cmds[0][:3] == ["paseo", "--host", "srv_BIGMAC"]

    # 5. If predecessor host is unreachable after `accept` already committed epoch 2, `finish` defers cleanly to P's reconciler!
    blip_uuid = str(uuid.uuid4())
    dest_rec_blip = dest_state / f"handoff-{blip_uuid}.json"
    blip_doc = copy.deepcopy(rec_acc)
    blip_doc["record"] = str(dest_rec_blip)
    dest_rec_blip.write_text(json.dumps(blip_doc), encoding="utf-8")
    svc_blip = ss.Service(
        dest_state, dest_paseo_home, env=env_succ,
        runner=_make_self_session_runner(
            A, B, str(repo), {"ade.lead_mode": "headless"}, [],
            unreachable_hosts={"srv_BIGMAC"}, succ_cwd=str(vps_repo),
        ),
        fleet_lead_client=store,
        fleet_now_ms=lambda: now_box[0] + 6_000,
    )
    rec_blip_fin = svc_blip.finish(dest_rec_blip, stable=0, timeout=0)
    assert rec_blip_fin["status"] == "archived"
    assert rec_blip_fin["fleet_transfer"]["predecessor_retirement"] == "deferred_to_predecessor_reconciler"


def test_self_session_fleet_rollback_after_deadline_fences_late_accept(tmp_path: Path):
    repo = _init_clean_git_repo(tmp_path, "demo")
    checkpoint = tmp_path / "checkpoint.md"
    checkpoint.write_text("# Checkpoint\n", encoding="utf-8")
    claims_dir = tmp_path / "claims"
    reports_dir = tmp_path / "reports"
    claims_dir.mkdir()
    reports_dir.mkdir()
    state = tmp_path / "ss-rb"
    home_bigmac = tmp_path / "paseo-bigmac"
    home_vps = tmp_path / "paseo-vps"
    home_bigmac.mkdir()
    home_vps.mkdir()

    store = _MockLeadStore()
    t0 = 1_700_000_000_000
    now_box = [t0]
    store.cas_lead("demo", 0, {
        "repo": "demo", "epoch": 1, "state": "active",
        "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
        "candidate": None, "predecessor": None,
    })

    env_pred = {
        "HOME": str(tmp_path), "PATH": os.environ.get("PATH", os.defpath),
        "PASEO_AGENT_ID": A, "PASEO_WORKSPACE_ID": "wks_0123456789abcdef",
        "ADE_LOCAL_SERVER_ID": "srv_BIGMAC", "ADE_LOCAL_HOST": "bigmac",
    }
    vps_rb_home = tmp_path / "vps-rb-home"
    vps_rb_repo = tmp_path / "vps-rb-repo"
    subprocess.run(["git", "clone", "-q", str(repo), str(vps_rb_repo)], check=True)
    stager_rb = _TwoHostStager(vps_rb_home, vps_rb_repo)
    svc_pred = ss.Service(
        state, home_bigmac, env=env_pred,
        runner=_make_self_session_runner(A, B, str(repo), {"ade.lead_mode": "headless"}, []),
        quota_checker=lambda *_a, **_k: {"ok": True},
        fleet_lead_client=store,
        fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPS"),
        fleet_now_ms=lambda: now_box[0],
        fleet_claims_dir=claims_dir,
        fleet_reports_dir=reports_dir,
        fleet_artifact_stager=stager_rb,
    )
    rec = svc_pred.handoff(checkpoint, quiesced=True, headless=True, migrate_host="auto")
    rec_path = Path(rec["record"])
    vps_rec_path = Path(rec["fleet_transfer"]["dest_paths"]["record"])
    vps_state = Path(rec["fleet_transfer"]["dest_paths"]["state_dir"])
    vps_paseo_home = Path(rec["fleet_transfer"]["dest_paths"]["paseo_home"])

    # Rollback before fence_deadline_ms (120 s) is refused!
    with pytest.raises(ss.SessionError, match="fence_not_expired"):
        svc_pred.rollback_fleet_transfer(rec_path, now_ms=t0 + 60_000)

    # After 120 s deadline elapses, predecessor rolls back bumping epoch 1 -> 2!
    rb = svc_pred.rollback_fleet_transfer(rec_path, now_ms=t0 + 125_000)
    assert rb["status"] == "predecessor-restored" and rb["fleet_transfer"]["rolled_back_epoch"] == 2

    # Late successor B on `vps-hub` attempting `accept` against its staged destination copy is permanently fenced by NATS CAS!
    ack_file = Path(rec["fleet_transfer"]["dest_paths"]["ack_file"])
    ack_file.write_text(json.dumps({
        "token": rec["token"],
        "checkpoint_sha256": rec["checkpoint_sha256"],
        "head": rec["head"],
        "next_action": "Late takeover attempt",
    }), encoding="utf-8")
    svc_succ = ss.Service(
        vps_state, vps_paseo_home,
        env={"HOME": str(vps_rb_home), "PATH": os.environ.get("PATH", os.defpath),
             "PASEO_AGENT_ID": B, "ADE_LOCAL_SERVER_ID": "srv_VPS"},
        runner=_make_self_session_runner(A, B, str(repo), {"ade.lead_mode": "headless"}, [], succ_cwd=str(vps_rb_repo)),
        fleet_lead_client=store,
        fleet_now_ms=lambda: t0 + 126_000,
    )
    with pytest.raises(ss.SessionError, match="cross-host transfer fenced"):
        svc_succ.accept(vps_rec_path, ack_file)


def test_ssh_fleet_artifact_stager_executes_cleanly_through_posix_sh(tmp_path: Path):
    """Verify `_SshFleetArtifactStager` remote command runs cleanly through `/bin/sh -c` like OpenSSH."""
    src_repo = _init_clean_git_repo(tmp_path, "demo")
    head = subprocess.run(["git", "-C", str(src_repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    dest_home = tmp_path / "remote-home"
    dest_repo = dest_home / "src" / "demo"
    dest_repo.parent.mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", str(src_repo), str(dest_repo)], check=True)

    chk = tmp_path / "chk.md"
    chk.write_text("# Remote staged checkpoint\n", encoding="utf-8")
    chk_sha = hashlib.sha256(chk.read_bytes()).hexdigest()
    t1_dir = tmp_path / "handoffs" / "chains"
    t1_dir.mkdir(parents=True)
    t1_file = t1_dir / "c-1.md"
    t1_file.write_text("# Tier-1 log\n", encoding="utf-8")
    t1_sha = hashlib.sha256(t1_file.read_bytes()).hexdigest()

    def _sh_ssh_runner(argv, **kwargs):
        # OpenSSH joins remote command args and runs them in `/bin/sh -c` on the target host.
        assert argv[0] == "ssh"
        idx = argv.index("--")
        remote_cmd = " ".join(argv[idx + 2:])
        sh_env = {**os.environ, "HOME": str(dest_home)}
        return subprocess.run(["/bin/sh", "-c", remote_cmd], input=kwargs.get("input"), env=sh_env, capture_output=True, text=True, check=False)

    stager = ss._SshFleetArtifactStager(env={"HOME": str(tmp_path)}, runner=_sh_ssh_runner)
    stager._ssh_target = lambda _h: "vps-hub"  # type: ignore[method-assign]
    tok = "11111111-2222-4333-8444-555555555555"
    rec_name = f"handoff-{A}.json"
    staged = stager.stage_bundle(
        "vps-hub",
        repo_name="demo",
        token=tok,
        checkpoint_path=str(chk),
        checkpoint_sha256=chk_sha,
        tier1_meta={
            "canonical_path": str(t1_file),
            "rel_canonical": "chains/c-1.md",
            "rel_pointer": "demo/master/SESSION_LOG.md",
            "sha256": t1_sha,
        },
        head_sha=head,
        record_filename=rec_name,
    )
    assert staged["ok"] is True
    assert Path(staged["checkpoint"]).read_text(encoding="utf-8") == "# Remote staged checkpoint\n"
    assert Path(staged["tier1_path"]).read_text(encoding="utf-8") == "# Tier-1 log\n"
    ptr = dest_home / ".local" / "state" / "handoffs" / "demo" / "master" / "SESSION_LOG.md"
    assert "redirect: chains/c-1.md" in ptr.read_text(encoding="utf-8")

    stager.stage_record("vps-hub", record_path=staged["record"], record_doc={"token": tok, "status": "awaiting-ack"})
    saved = json.loads(Path(staged["record"]).read_text(encoding="utf-8"))
    assert saved["token"] == tok and saved["status"] == "awaiting-ack"



def test_fleet_ensure_tells_a_hermes_lead_its_id_only_after_commit_and_activation(tmp_path: Path):
    store = _MockLeadStore()
    repo_dir = tmp_path / "demo"
    repo_dir.mkdir()
    home = tmp_path / "paseo-home"
    home.mkdir()
    state = tmp_path / "state"
    # Hermes leads run on the one `[lead_launch].hosts` host only (vps-hub since 2026-12-19): this mac opens one on the remote vps-hub daemon.
    env = {"HOME": str(tmp_path), "PASEO_HOME": str(home), "ADE_LOCAL_SERVER_ID": "srv_MAC", "ADE_LOCAL_HOST": "mac"}
    events: list[str] = []
    launched_id = str(uuid.uuid4())

    def _launch(repo, *, cwd, flags, brief, predecessor, paseo="paseo", env=None):
        events.append("launch_standby")
        return launched_id

    def _activate(agent_id, brief, *, paseo="paseo", remote_host=None, env=None):
        events.append("activate")
        _, cur, _ = store.get_lead("demo")
        assert cur is not None and cur["state"] == "active"

    def _identify(agent_id, *, paseo="paseo", remote_host=None, env=None):
        events.append("identify")
        _, cur, _ = store.get_lead("demo")
        assert agent_id == launched_id and remote_host == "srv_VPSHUB" and cur["state"] == "active"
        return True

    opened = lead_of.ensure_repo_lead(
        "demo", inspect=lambda _i: (_ for _ in ()).throw(LookupError()), list_agents=lambda: [],
        plan=lambda repo, *, cwd, lead_hint, env=None: ["--provider", "hermes/anthropic:claude-opus-5-5", "--no-wait"],
        launch=_launch, cwd=str(repo_dir), state_dir=state, repo_leads_dir=state / "repo-leads", home=home, env=env,
        fleet_lead_client=store, fleet_host_selector=lambda _r, _c: ("vps-hub", "srv_VPSHUB"),
        host_resolver=lambda _env: "mac",
        fleet_inspect_owner=lambda _o: "absent", fleet_activate=_activate, fleet_archive=lambda *a, **k: True,
        fleet_now_ms=lambda: 1_700_000_000_000, identify=_identify,
    )
    assert opened["status"] == "opened" and opened["identity_message"] is True
    assert events == ["launch_standby", "activate", "identify"]


# --- Hermes runs on one host only (operator ruling 2026-12-13; vps-hub since 2026-12-19) -------------------------------------------------------------


def _fleet_hermes_ensure(tmp_path: Path, *, local: tuple[str, str], target: tuple[str, str] | None, dry_run: bool = False,
                         plan: Any = None, store: _MockLeadStore | None = None, owner_state: str = "absent") -> tuple[dict[str, Any], _MockLeadStore, list[list[str]]]:
    """A fleet `ensure` with the default (config, Hermes) planner unless `plan` is given; `local`/`target` = (host, server id)."""
    store = store if store is not None else _MockLeadStore()
    repo_dir = tmp_path / "demo"
    repo_dir.mkdir(parents=True, exist_ok=True)
    home = tmp_path / "paseo-home"
    home.mkdir(exist_ok=True)
    state = tmp_path / "state"
    env = {"HOME": str(tmp_path), "PASEO_HOME": str(home), "ADE_LOCAL_SERVER_ID": local[1], "ADE_LOCAL_HOST": local[0]}
    launches: list[list[str]] = []

    def _launch(repo, *, cwd, flags, brief, predecessor, paseo="paseo", env=None):
        launches.append(list(flags))
        return str(uuid.uuid4())

    kw: dict[str, Any] = {} if plan is None else {"plan": plan}
    try:
        res = lead_of.ensure_repo_lead(
            "demo", inspect=lambda _i: (_ for _ in ()).throw(LookupError()), list_agents=lambda: [], launch=_launch,
            cwd=str(repo_dir), dry_run=dry_run, state_dir=state, repo_leads_dir=state / "repo-leads", home=home, env=env,
            fleet_lead_client=store, host_resolver=lambda _env: local[0],
            fleet_host_selector=(lambda _r, _c: target) if target is not None else None,
            fleet_inspect_owner=lambda _o: owner_state,
            fleet_activate=lambda *a, **k: None, fleet_archive=lambda *a, **k: True,
            fleet_now_ms=lambda: 1_700_000_000_000, identify=lambda *a, **k: True, **kw)
    except lead_of.EnsureError as exc:
        res = {"error": str(exc)}
    return res, store, launches


def test_fleet_hermes_lead_on_the_remote_vps_hub_opens_from_mac(tmp_path: Path):
    res, store, launches = _fleet_hermes_ensure(tmp_path, local=("mac", "srv_MAC"), target=("vps-hub", "srv_VPSHUB"))
    assert res.get("status") == "opened" and res["host"] == "vps-hub", res
    assert launches and launches[0][1].startswith("hermes/")


@pytest.mark.parametrize("provider", ["hermes", "hermes-demo"])
def test_fleet_hermes_lead_falls_back_to_local_vps_hub_when_mac_is_selected(tmp_path: Path, provider):
    res, store, launches = _fleet_hermes_ensure(
        tmp_path, local=("VPS-Hub.example.net", "srv_VPSHUB"), target=("mac", "srv_MAC"),
        plan=lambda *a, **k: ["--provider", f"{provider}/model"],
    )
    assert res.get("status") == "opened" and res["host"] == "vps-hub" and res["server_id"] == "srv_VPSHUB", res
    assert store.get_lead("demo")[1]["owner"]["host"] == "vps-hub"
    assert launches == [["--provider", f"{provider}/model"]]


@pytest.mark.parametrize("target", [("", "srv_X"), ("bigmac", "srv_BIGMAC")])  # bigmac: the pre-2026-12-19 Hermes host
@pytest.mark.parametrize("provider", ["Hermes", "Hermes-Demo"])
def test_fleet_custom_hermes_plan_refused_before_any_cas_on_mac(tmp_path: Path, target, provider):
    res, store, launches = _fleet_hermes_ensure(
        tmp_path, local=("mac", "srv_MAC"), target=target,
        plan=lambda *a, **k: ["--provider", f"{provider}/model"],
    )
    assert "refused" in res.get("error", ""), res
    assert store.get_lead("demo") == (0, None, None) and launches == []


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("state, expected", [("active", "live"), ("creating", "in_progress")])
def test_fleet_existing_lead_or_fence_takes_precedence_over_host_guard(tmp_path: Path, dry_run, state, expected):
    store = _MockLeadStore()
    owner = {"agent_id": str(uuid.uuid4()), "host": "vps-hub", "server_id": "srv_VPSHUB"}
    store.cas_lead("demo", 0, {"repo": "demo", "epoch": 1, "state": state, "owner": owner,
                              "candidate": {"fence_deadline_ms": 1_700_000_090_000} if state == "creating" else None})
    before = store.get_lead("demo")
    res, _, launches = _fleet_hermes_ensure(
        tmp_path, local=("mac", "srv_MAC"), target=("mac", "srv_MAC"), dry_run=dry_run,
        plan=lambda *a, **k: pytest.fail("must report the fleet owner or fence before planning"),
        store=store, owner_state="live",
    )
    assert res.get("status") == expected and res["epoch"] == 1, res
    if expected == "live":
        assert res["lead"] == owner["agent_id"] and res["host"] == "vps-hub"
    assert store.get_lead("demo") == before and launches == []


def test_fleet_hermes_dry_run_on_mac_or_bigmac_is_refused_and_on_vps_hub_reports_the_lead(tmp_path: Path):
    res, store, launches = _fleet_hermes_ensure(tmp_path, local=("mac", "srv_MAC"), target=("mac", "srv_MAC"), dry_run=True)
    assert "target host 'mac' refused" in res.get("error", ""), res
    ok, _store, _l = _fleet_hermes_ensure(tmp_path / "b", local=("vps-hub", "srv_VPSHUB"), target=("vps-hub", "srv_VPSHUB"),
                                          dry_run=True)
    assert ok.get("status") == "dry-run" and ok["flags"][1].startswith("hermes/"), ok
    old, _s, _l = _fleet_hermes_ensure(tmp_path / "d", local=("bigmac", "srv_BIGMAC"), target=("bigmac", "srv_BIGMAC"),
                                       dry_run=True)
    assert "target host 'bigmac' refused" in old.get("error", ""), old
    hermes_plan = lambda repo, *, cwd, lead_hint, env=None: ["--provider", "hermes/x", "--no-wait"]  # noqa: E731
    res2, store2, _l2 = _fleet_hermes_ensure(tmp_path / "c", local=("mac", "srv_MAC"), target=("mac", "srv_MAC"),
                                            dry_run=True, plan=hermes_plan)
    assert "target host 'mac' refused" in res2.get("error", ""), res2
    assert store.get_lead("demo") == store2.get_lead("demo") == (0, None, None) and launches == []
