"""Tests for bin/ade_watch_ensure_leads.py (always have a lead for repos with live work)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_watch_ensure_leads as wel  # noqa: E402

LEAD_OLD = "11111111-1111-4111-8111-111111111111"
LEAD_NEW = "22222222-2222-4222-8222-222222222222"
LEAD_LIVE = "33333333-3333-4333-8333-333333333333"
WORKER_1 = "44444444-4444-4444-8444-444444444444"
WORKER_2 = "55555555-5555-4555-8555-555555555555"
OTHER_1 = "66666666-6666-4666-8666-666666666666"
DANN_WORKER = "77777777-7777-4777-8777-777777777777"
SUCC_ID = "88888888-8888-4888-8888-888888888888"


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _good_route(*_args, **_kwargs) -> dict:
    return {
        "eligible": True,
        "selected": {
            "service": "claude",
            "provider": "claude",
            "model": "claude-opus-5-5",
            "thinking": "high",
            "mode_plan": {"provider": "claude", "mode_id": "bypassPermissions"},
        },
        "reason": "selected claude/claude-opus-5-5",
    }


def _no_pool_route(*_args, **_kwargs) -> dict:
    return {"eligible": False, "selected": None, "reason": "no-eligible-successor-route"}


def _setup_env(tmp_path: Path, repo: str = "myrepo") -> dict[str, str]:
    home = tmp_path / "home"
    checkout = home / "src" / repo
    checkout.mkdir(parents=True)
    paseo_home = tmp_path / ".paseo"
    paseo_home.mkdir()
    return {
        "HOME": str(home),
        "PASEO_HOME": str(paseo_home),
        "ADE_LOCAL_HOST": "vps-hub",
        "PASEO_AGENT_ID": "99999999-9999-4999-8999-999999999999",
        "PASEO_WORKSPACE_ID": "wks_0123456789abcdef",
    }


def test_load_config_from_repo_ade_toml():
    cfg = wel.load_config(config_path=ROOT / "config" / "ade.toml", include_local=False)
    assert cfg.notify_cooldown_s == 3600
    assert cfg.open_grace_s == 600
    assert "dann" in cfg.dann_hosts
    assert "techno-euphora" in cfg.dann_repos


def test_opens_lead_for_orphaned_worker_with_dead_lead(tmp_path):
    env = _setup_env(tmp_path, "myrepo")
    # Create an orphaned worker report on disk to verify discovery in the brief.
    rep_dir = Path(env["HOME"]) / ".local" / "state" / "agent-reports" / LEAD_OLD
    rep_dir.mkdir(parents=True)
    rep_file = rep_dir / "fix-bug-report.md"
    rep_file.write_text("STATUS: working\n", encoding="utf-8")

    agents = [
        {
            "id": LEAD_OLD,
            "title": "LEAD myrepo",
            "status": "closed",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "myrepo"),
            "labels": {"ade.repo": "myrepo", "ade.box": "LEAD"},
            "_host": "vps-hub",
            "_local": True,
        },
        {
            "id": WORKER_1,
            "title": "worker fix bug",
            "status": "running",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "myrepo"),
            "labels": {"ade.repo": "myrepo", "ade.box": "WORKER", "ade.lead": LEAD_OLD, "slice": "fix-bug"},
            "_host": "vps-hub",
            "_local": True,
        },
    ]
    workspaces = [
        {"workspaceId": "wks_aaaaaaaaaaaaaaaa", "name": "LEAD myrepo", "_host": "vps-hub", "_local": True},
    ]
    launched = []

    def fake_launch(repo, **kw):
        launched.append((repo, kw))
        return LEAD_NEW, kw["lead_workspace_id"]

    report = wel.run_ensure_leads_scan(
        agents,
        workspaces,
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=fake_launch,
        ping_fn=lambda text: (True, "hermes-ping"),
        env=env,
    )
    assert report["errors"] == 0
    assert len(launched) == 1
    repo, kw = launched[0]
    assert repo == "myrepo"
    assert kw["lead_workspace_id"] == "wks_aaaaaaaaaaaaaaaa"
    assert WORKER_1 in kw["brief"]
    assert str(rep_file) in kw["brief"]
    assert "Adopt the orphaned live workers" in kw["brief"]
    assert "Tell every orphaned worker your new lead agent ID" in kw["brief"]
    assert report["actions"][0]["action"] == "open_lead"
    assert report["actions"][0]["tab_title"] == "LEAD myrepo"
    assert report["actions"][0]["lead"] == LEAD_NEW

    # Repo lead record and audit line written.
    saved = json.loads((tmp_path / "repo-leads" / "myrepo.json").read_text(encoding="utf-8"))
    assert saved["lead"] == LEAD_NEW
    audit = _read_jsonl(tmp_path / "ensure-state" / "audit.jsonl")
    assert len(audit) == 1
    assert audit[0]["action"] == "open_lead"
    assert audit[0]["lead"] == LEAD_NEW


def test_opens_lead_for_other_box_live_work_with_no_lead(tmp_path):
    env = _setup_env(tmp_path, "otherrepo")
    agents = [
        {
            "id": OTHER_1,
            "title": "other scratch",
            "status": "idle",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "otherrepo"),
            "labels": {"ade.repo": "otherrepo", "ade.box": "OTHER"},
            "_host": "vps-hub",
            "_local": True,
        },
    ]
    launched = []
    report = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, "wks_bbbbbbbbbbbbbbbb"))[1],
        env=env,
    )
    assert report["errors"] == 0
    assert launched == ["otherrepo"]


def test_never_opens_second_lead_when_live_lead_exists(tmp_path):
    env = _setup_env(tmp_path, "myrepo")
    agents = [
        {
            "id": LEAD_LIVE,
            "title": "LEAD myrepo",
            "status": "idle",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "myrepo"),
            "labels": {"ade.repo": "myrepo", "ade.box": "LEAD"},
            "_host": "bigmac",
            "_local": False,
        },
        {
            "id": WORKER_1,
            "title": "worker task",
            "status": "running",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "myrepo"),
            "labels": {"ade.repo": "myrepo", "ade.box": "WORKER", "ade.lead": LEAD_OLD},
            "_host": "vps-hub",
            "_local": True,
        },
    ]
    launched = []
    report = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub", "bigmac"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, None))[1],
        env=env,
    )
    assert report["errors"] == 0
    assert launched == []


def test_lead_mid_handoff_counts_as_live(tmp_path):
    env = _setup_env(tmp_path, "myrepo")
    ss_dir = tmp_path / "ss-state"
    ss_dir.mkdir()
    now = datetime(2026, 12, 21, 4, 0, tzinfo=timezone.utc)
    (ss_dir / f"handoff-{LEAD_OLD}.json").write_text(
        json.dumps({
            "schema_version": 1,
            "kind": "handoff",
            "status": "awaiting-ack",
            "predecessor": LEAD_OLD,
            "successor": SUCC_ID,
            "repo_lead": "myrepo",
            "home": env["PASEO_HOME"],
            "created_at": (now - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }),
        encoding="utf-8",
    )
    agents = [
        {
            "id": WORKER_1,
            "title": "worker slice",
            "status": "running",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "myrepo"),
            "labels": {"ade.repo": "myrepo", "ade.box": "WORKER", "ade.lead": LEAD_OLD},
            "_host": "vps-hub",
            "_local": True,
        },
    ]
    launched = []
    report = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=ss_dir,
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        now=now,
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, None))[1],
        env=env,
    )
    assert launched == []
    assert report["actions"][0]["action"] == "skip_mid_handoff"


def test_never_takes_over_remote_dann_agents(tmp_path):
    env = _setup_env(tmp_path, "techno-euphora")
    agents = [
        {
            "id": DANN_WORKER,
            "title": "worker keeper",
            "status": "running",
            "archivedAt": None,
            "cwd": "/home/djbclark/src/techno-euphora",
            "labels": {"ade.repo": "techno-euphora", "ade.box": "WORKER", "ade.lead": LEAD_OLD},
            "_host": "dann",
            "_local": False,
        },
    ]
    launched = []
    report = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub", "dann"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, None))[1],
        env=env,
    )
    assert launched == []
    assert report["repos_with_live_work"] == []


def test_no_eligible_pool_pings_hermes_and_dedupes(tmp_path):
    env = _setup_env(tmp_path, "myrepo")
    now = datetime(2026, 12, 21, 4, 0, tzinfo=timezone.utc)
    agents = [
        {
            "id": WORKER_1,
            "title": "worker task",
            "status": "running",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "myrepo"),
            "labels": {"ade.repo": "myrepo", "ade.box": "WORKER", "ade.lead": LEAD_OLD},
            "_host": "vps-hub",
            "_local": True,
        },
    ]
    launched = []
    pings = []

    def scan(ts: datetime):
        return wel.run_ensure_leads_scan(
            agents,
            [],
            cfg=wel.EnsureLeadsConfig(notify_cooldown_s=3600),
            local_host="vps-hub",
            reachable_hosts=["vps-hub"],
            state_dir=tmp_path / "ensure-state",
            self_session_state_dir=tmp_path / "ss-state",
            repo_leads_dir=tmp_path / "repo-leads",
            paseo_home=Path(env["PASEO_HOME"]),
            now=ts,
            enrolled_hold_fn=lambda *a, **kw: None,
            route_fn=_no_pool_route,
            launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, None))[1],
            ping_fn=lambda text: (pings.append(text), (True, "hermes-ping"))[1],
            env=env,
        )

    rep1 = scan(now)
    assert launched == []
    assert len(pings) == 1
    assert "no eligible pool" in pings[0]
    assert "ade-lead-of ensure myrepo --cwd" in pings[0]
    assert rep1["actions"][0]["action"] == "no_eligible_pool_ping"
    assert len(_read_jsonl(tmp_path / "ensure-state" / "audit.jsonl")) == 1

    # Within cooldown -> deduped.
    rep2 = scan(now + timedelta(minutes=10))
    assert len(pings) == 1
    assert rep2["actions"][0]["action"] == "deduped_no_eligible_pool_ping"

    # Past cooldown -> notifies again.
    scan(now + timedelta(hours=2))
    assert len(pings) == 2


def test_dedupe_prevents_double_open_within_grace_and_dry_run_is_readonly(tmp_path):
    env = _setup_env(tmp_path, "myrepo")
    now = datetime(2026, 12, 21, 4, 0, tzinfo=timezone.utc)
    agents = [
        {
            "id": WORKER_1,
            "title": "worker task",
            "status": "running",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "myrepo"),
            "labels": {"ade.repo": "myrepo", "ade.box": "WORKER", "ade.lead": LEAD_OLD},
            "_host": "vps-hub",
            "_local": True,
        },
    ]
    launched = []

    # Dry-run writes nothing and launches nothing.
    dry = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        dry_run=True,
        now=now,
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, None))[1],
        env=env,
    )
    assert dry["actions"][0]["result"] == "dry-run"
    assert launched == []
    assert not (tmp_path / "ensure-state" / "state.json").exists()
    assert not (tmp_path / "ensure-state" / "audit.jsonl").exists()

    # Real run opens once.
    wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(open_grace_s=600),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        now=now,
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, None))[1],
        env=env,
    )
    assert len(launched) == 1

    # Second run 60s later (even before new lead appears in listing) is deduped.
    rep2 = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(open_grace_s=600),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        now=now + timedelta(seconds=60),
        enrolled_hold_fn=lambda *a, **kw: None,
        route_fn=_good_route,
        launch_fn=lambda repo, **kw: (launched.append(repo), (LEAD_NEW, None))[1],
        env=env,
    )
    assert len(launched) == 1
    assert rep2["actions"][0]["action"] == "deduped_recently_opened"


def test_default_lead_launcher_strips_parent_env_and_uses_lead_window_and_title(tmp_path):
    calls = []

    class FakeProc:
        returncode = 0
        stdout = json.dumps({"agentId": LEAD_NEW, "workspaceId": "wks_new1234567890ab"})
        stderr = ""

    def fake_run(argv, **kw):
        calls.append((argv, kw["env"]))
        return FakeProc()

    env = _setup_env(tmp_path, "myrepo")
    # 1. Existing LEAD window -> uses --workspace, strips PASEO_AGENT_ID/PASEO_WORKSPACE_ID, tab title LEAD myrepo.
    aid, ws_id = wel.default_lead_launcher(
        "myrepo",
        cwd=str(Path(env["HOME"]) / "src" / "myrepo"),
        selected_route=_good_route()["selected"],
        brief="adopt workers",
        lead_workspace_id="wks_existing123456",
        predecessor=LEAD_OLD,
        env=env,
        runner=fake_run,
    )
    assert aid == LEAD_NEW
    assert ws_id == "wks_new1234567890ab"
    assert len(calls) == 1
    argv, launch_env = calls[0]
    assert "--workspace" in argv and "wks_existing123456" in argv
    assert "--title" in argv and argv[argv.index("--title") + 1] == "LEAD myrepo"
    assert "--provider" in argv and argv[argv.index("--provider") + 1] == "claude/claude-opus-5-5"
    assert "--thinking" in argv and argv[argv.index("--thinking") + 1] == "high"
    assert "--mode" in argv and argv[argv.index("--mode") + 1] == "bypassPermissions"
    assert "PASEO_AGENT_ID" not in launch_env
    assert "PASEO_WORKSPACE_ID" not in launch_env

    # 2. No existing LEAD window -> creates new workspace and renames it to LEAD myrepo.
    calls.clear()
    wel.default_lead_launcher(
        "myrepo",
        cwd=str(Path(env["HOME"]) / "src" / "myrepo"),
        selected_route=_good_route()["selected"],
        brief="adopt workers",
        lead_workspace_id=None,
        predecessor=None,
        env=env,
        runner=fake_run,
    )
    assert len(calls) == 2
    assert "--new-workspace" in calls[0][0]
    assert calls[1][0] == ["paseo", "workspace", "rename", "wks_new1234567890ab", "LEAD myrepo"]


def test_reuses_ade_lead_of_ensure_universal_fallback_on_non_bigmac_host(tmp_path):
    """Default (no route_fn) reuses `ade_lead_of.ensure_repo_lead` and picks [lead_launch.fallback] (Pi, no --mode) on vps-hub."""
    env = _setup_env(tmp_path, "plektra-djbclark")
    agents = [
        {
            "id": WORKER_1,
            "title": "worker task",
            "status": "running",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "plektra-djbclark"),
            "labels": {"ade.repo": "plektra-djbclark", "ade.box": "WORKER", "ade.lead": LEAD_OLD},
            "_host": "vps-hub",
            "_local": True,
        },
    ]
    launched = []

    dry = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        dry_run=True,
        enrolled_hold_fn=lambda *a, **kw: None,
        launch_fn=lambda repo, **kw: (launched.append((repo, kw)), (LEAD_NEW, None))[1],
        env=env,
    )
    assert dry["errors"] == 0 and launched == []
    act_dry = dry["actions"][0]
    assert act_dry["result"] == "dry-run"
    assert act_dry["launch_choice"]["policy"] == "fallback"
    assert act_dry["launch_choice"]["provider"] == "pi"
    assert "--mode" not in act_dry["flags"]

    real = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="vps-hub",
        reachable_hosts=["vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        dry_run=False,
        enrolled_hold_fn=lambda *a, **kw: None,
        launch_fn=lambda repo, **kw: (launched.append((repo, kw)), (LEAD_NEW, None))[1],
        env=env,
    )
    assert real["errors"] == 0 and len(launched) == 1
    assert real["actions"][0]["lead"] == LEAD_NEW
    assert real["actions"][0]["launch_choice"]["policy"] == "fallback"
    saved = json.loads((tmp_path / "repo-leads" / "plektra-djbclark.json").read_text(encoding="utf-8"))
    assert saved["lead"] == LEAD_NEW


def test_stale_remote_enrollment_is_taken_over_via_ensure_leads(tmp_path, monkeypatch):
    """A stale remote coordination enrollment (archived on its own host) never blocks watch-ensure-leads."""
    import ade_lead_of as lead_of

    stale_owner = "99628d30-dae8-4056-a147-d7051556528a"
    env = _setup_env(tmp_path, "plektra-djbclark")

    class Coord:
        @staticmethod
        def message_owner_address(key):
            if key == "lead_plektra-djbclark":
                return {"host": "vps-hub", "server": "srv_vpshub", "agent": stale_owner}
            return None

        @staticmethod
        def message_owner(key):
            return stale_owner if key == "lead_plektra-djbclark" else None

        @staticmethod
        def role_for(key):
            return "lead_plektra-djbclark" if key == "lead_plektra-djbclark" else None

    monkeypatch.setattr(lead_of, "_coord", lambda: Coord)

    agents = [
        {
            "id": WORKER_1,
            "title": "worker task",
            "status": "running",
            "archivedAt": None,
            "cwd": str(Path(env["HOME"]) / "src" / "plektra-djbclark"),
            "labels": {"ade.repo": "plektra-djbclark", "ade.box": "WORKER"},
            "_host": "bigmac",
            "_local": True,
        },
    ]
    takeovers = []

    def fake_takeover(stale_entries, *, new_agent_id, new_host, new_server_id):
        takeovers.append((stale_entries, new_agent_id, new_host, new_server_id))
        return [{"role_id": "lead_plektra-djbclark", "status": "transferred", "next_owner": {"agent": new_agent_id}}]

    report = wel.run_ensure_leads_scan(
        agents,
        [],
        cfg=wel.EnsureLeadsConfig(),
        local_host="bigmac",
        local_server_id="srv_bigmac",
        reachable_hosts=["bigmac", "vps-hub"],
        state_dir=tmp_path / "ensure-state",
        self_session_state_dir=tmp_path / "ss-state",
        repo_leads_dir=tmp_path / "repo-leads",
        paseo_home=Path(env["PASEO_HOME"]),
        owner_inspect_fn=lambda aid, srv: {"Id": aid, "Archived": True, "Status": "closed"},
        coord_takeover_fn=fake_takeover,
        launch_fn=lambda repo, **kw: (LEAD_NEW, None),
        env={**env, "ADE_LOCAL_HOST": "bigmac"},
    )
    assert report["errors"] == 0
    assert report["actions"][0]["action"] == "open_lead"
    assert report["actions"][0]["lead"] == LEAD_NEW
    assert len(takeovers) == 1
    assert takeovers[0][1] == LEAD_NEW
    assert report["actions"][0]["coord_takeover"][0]["status"] == "transferred"
