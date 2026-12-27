"""Tests for `ade-lead-of ensure` and the dead-lead refusal text (operator ruling 2026-12-05: open a fresh lead by default).

Paseo is stubbed everywhere: no real `paseo run`, no real `paseo send`, no router run, no hermes-ping.
"""
from __future__ import annotations

from functools import partial
import json
import re
from pathlib import Path
import subprocess
import sys
import threading
import time
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "claude" / "hooks"))
import ade_lead_of as lead_of  # noqa: E402
import ade_send_guard as guard  # noqa: E402
import archived_send_gate as gate  # noqa: E402
from test_ade_lead_succession import A, B, C  # noqa: E402
from test_ade_fleet_leads import _MockLeadStore  # noqa: E402

FLAGS = ["--provider", "claude/opus-routed", "--thinking", "high", "--label", "ade.kind=judgment", "--no-wait"]


class Paseo:
    """An in-memory Paseo: inspect / ls over `agents` (id -> record), `new_lead` stands for a launch, `calls` log every attempt."""

    def __init__(self, agents: dict[str, dict]):
        self.agents = agents
        self.plans: list[dict] = []
        self.launches: list[dict] = []
        self.sends: list[str] = []
        self.ls_fails = False
        self.launch_delay = 0.0
        self.launch_fails = False
        self.lock = threading.Lock()

    def inspect(self, ident: str) -> dict:
        if ident not in self.agents:
            raise LookupError(ident)
        return {"Id": ident, "ParentAgentId": None, **self.agents[ident]}

    def list_agents(self) -> list[dict]:
        if self.ls_fails:
            raise OSError("paseo daemon down")
        return [{"id": i, "status": r.get("Status", "idle"), "labels": r.get("Labels", {}), "cwd": r.get("Cwd"),
                 "archived": r.get("Archived") is True}
                for i, r in self.agents.items() if r.get("Archived") is not True]

    def plan(self, repo, *, cwd, lead_hint, env=None):
        self.plans.append({"repo": repo, "cwd": cwd, "lead_hint": lead_hint})
        return list(FLAGS)

    def launch(self, repo, *, cwd, flags, brief, predecessor, paseo="paseo", env=None):
        time.sleep(self.launch_delay)
        if self.launch_fails:
            raise lead_of.EnsureError("paseo run failed (rc 1): nope")
        with self.lock:
            new = str(uuid.uuid4())
            self.agents[new] = {"Archived": False, "Status": "idle",
                                "Labels": {"ade.repo": repo, "ade.box": "LEAD"}, "Cwd": cwd}
            self.launches.append({"repo": repo, "cwd": cwd, "flags": flags, "brief": brief, "predecessor": predecessor, "id": new})
        return new

    def ensure(self, world, repo="secretspec-all", **kw):
        return lead_of.ensure_repo_lead(
            repo, inspect=self.inspect, list_agents=self.list_agents, plan=self.plan, launch=self.launch,
            cwd=str(world["checkout"]), state_dir=world["state"], repo_leads_dir=world["rdir"], home=world["home"],
            ws_state_dir=world["ws"], env=world["env"], **kw)


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(lead_of.socket, "gethostname", lambda: "VPS-Hub.example.net")
    home = tmp_path / "paseo-home"
    home.mkdir()
    checkout = tmp_path / "secretspec-all"
    checkout.mkdir()
    w = {"state": tmp_path / "state", "rdir": tmp_path / "state" / "repo-leads", "home": home, "checkout": checkout,
         "ws": tmp_path / "ws", "env": {"HOME": str(tmp_path), "PASEO_HOME": str(home),
                                         "ADE_LOCAL_HOST": "vps-hub"}}  # Hermes leads open only on vps-hub (2026-12-13)
    return w


def record(world, lead=A, repo="secretspec-all"):
    lead_of.write_repo_lead(repo, lead, source="manual", state_dir=world["state"], repo_leads_dir=world["rdir"], home=world["home"])


def recorded(world, repo="secretspec-all"):
    rec = lead_of.read_repo_lead(repo, repo_leads_dir=world["rdir"], state_dir=world["state"], home=world["home"])
    return rec["lead"] if rec else None


def test_archived_lead_is_replaced_by_a_fresh_recorded_lead(world):
    px = Paseo({A: {"Archived": True, "Status": "closed"}})
    record(world)
    out = px.ensure(world)
    assert out["status"] == "opened" and len(px.launches) == 1
    new = out["lead"]
    assert new == px.launches[0]["id"] != A
    assert recorded(world) == new  # recorded by the existing set path's record (kind repo-lead)
    rec = lead_of.read_repo_lead("secretspec-all", repo_leads_dir=world["rdir"], state_dir=world["state"], home=world["home"])
    assert rec["source"] == "auto-open" and rec["predecessor"] == A and rec["cwd"] == str(world["checkout"].resolve())
    assert px.launches[0]["flags"] == FLAGS and px.launches[0]["predecessor"] == A
    assert A in px.launches[0]["brief"] and "archived" in px.launches[0]["brief"]
    assert px.plans[0]["lead_hint"] == A
    assert px.agents[A]["Archived"] is True  # never un-archived, never messaged
    assert px.sends == []


def test_closed_but_unarchived_lead_counts_as_dead(world):
    px = Paseo({A: {"Archived": False, "Status": "closed"}})
    record(world)
    out = px.ensure(world)
    assert out["status"] == "opened" and out["predecessor_state"] == "closed"
    assert px.agents[A] == {"Archived": False, "Status": "closed"}


def test_errored_lead_counts_as_dead(world):
    px = Paseo({A: {"Archived": False, "Status": "error"}})
    record(world)
    assert px.ensure(world)["predecessor_state"] == "error"


def test_gone_lead_is_replaced(world):
    px = Paseo({})
    record(world)
    out = px.ensure(world)
    assert out["status"] == "opened" and out["predecessor_state"] == "gone"
    assert recorded(world) == out["lead"]


def test_no_record_and_no_candidate_opens_a_lead(world):
    px = Paseo({})
    out = px.ensure(world)
    assert out["status"] == "opened" and out["predecessor"] is None
    assert px.plans[0]["lead_hint"] == lead_of.NIL_UUID
    assert recorded(world) == out["lead"]


def test_live_lead_is_refused_and_nothing_opens(world):
    px = Paseo({A: {"Archived": False, "Status": "idle"}})
    record(world)
    out = px.ensure(world)
    assert out["status"] == "live" and out["lead"] == A and px.launches == [] and px.plans == []
    assert recorded(world) == A


def test_running_lead_is_refused(world):
    px = Paseo({A: {"Archived": False, "Status": "running"}})
    record(world)
    assert px.ensure(world)["status"] == "live"
    assert px.launches == []


def test_live_unrecorded_candidate_blocks_opening_a_second_lead(world):
    px = Paseo({A: {"Archived": True}, B: {"Archived": False, "Status": "idle", "Labels": {"ade.repo": "secretspec-all", "ade.box": "LEAD"}}})
    record(world)
    out = px.ensure(world)
    assert out["status"] == "candidate" and B in out["message"] and "ade-lead-of set secretspec-all" in out["message"]
    assert px.launches == [] and recorded(world) == A


def test_closed_candidate_is_not_a_candidate(world):
    px = Paseo({A: {"Archived": True}, B: {"Archived": False, "Status": "closed", "Labels": {"ade.repo": "secretspec-all", "ade.box": "LEAD"}}})
    record(world)
    assert px.ensure(world)["status"] == "opened"


def test_paseo_down_refuses_to_open_on_a_guess(world):
    px = Paseo({A: {"Archived": True}})
    px.ls_fails = True
    record(world)
    with pytest.raises(lead_of.EnsureError, match="paseo cannot list agents"):
        px.ensure(world)
    assert px.launches == [] and recorded(world) == A


def test_inspect_failure_on_the_recorded_lead_refuses(world):
    px = Paseo({A: {"Archived": True}})
    record(world)

    def broken(_ident):
        raise OSError("timeout")
    with pytest.raises(lead_of.EnsureError, match="cannot confirm"):
        lead_of.ensure_repo_lead("secretspec-all", inspect=broken, list_agents=px.list_agents, plan=px.plan, launch=px.launch,
                                 cwd=str(world["checkout"]), state_dir=world["state"], repo_leads_dir=world["rdir"],
                                 home=world["home"], ws_state_dir=world["ws"], env=world["env"])
    assert px.launches == []


def test_dry_run_launches_and_records_nothing(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    out = px.ensure(world, dry_run=True)
    assert out["status"] == "dry-run" and out["flags"] == FLAGS and px.launches == []
    assert recorded(world) == A


def test_failed_launch_leaves_the_record_alone(world):
    px = Paseo({A: {"Archived": True}})
    px.launch_fails = True
    record(world)
    with pytest.raises(lead_of.EnsureError, match="paseo run failed"):
        px.ensure(world)
    assert recorded(world) == A


def test_second_ensure_after_an_open_is_refused_as_live(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    first = px.ensure(world)
    second = px.ensure(world)
    assert first["status"] == "opened" and second["status"] == "live" and second["lead"] == first["lead"]
    assert len(px.launches) == 1


def test_two_concurrent_callers_open_exactly_one_lead(world):
    px = Paseo({A: {"Archived": True}})
    px.launch_delay = 0.4  # the first caller is still launching when the second arrives
    record(world)
    results: list[dict] = []
    barrier = threading.Barrier(2)

    def caller():
        barrier.wait()
        results.append(px.ensure(world))
    threads = [threading.Thread(target=caller) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert sorted(r["status"] for r in results) == ["live", "opened"]
    assert len(px.launches) == 1
    opened = next(r for r in results if r["status"] == "opened")
    live = next(r for r in results if r["status"] == "live")
    assert live["lead"] == opened["lead"] == recorded(world)


def test_lock_wait_times_out_instead_of_hanging(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    with lead_of._repo_lead_lock("secretspec-all", repo_leads_dir=world["rdir"], state_dir=world["state"]):
        with pytest.raises(TimeoutError):
            px.ensure(world, lock_timeout=0.2)
    assert px.launches == []


def test_missing_checkout_is_an_error(world, tmp_path):
    px = Paseo({})
    world = {**world, "checkout": tmp_path / "nope", "env": {"HOME": str(tmp_path / "emptyhome")}}
    with pytest.raises(lead_of.EnsureError, match="no checkout"):
        px.ensure(world)


# --- the [lead_launch] launch (operator 2026-12-13: every repo lead is a Hermes agent) ---------------------------------------

HERMES_FLAGS = ["--provider", "hermes/anthropic:claude-opus-5-5", "--thinking", "high", "--mode", "full-access",
                "--label", "ade.kind=judgment", "--no-wait"]


def _runner(stdout, rc=0, record=None):
    seen = {}

    def run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        if record is not None:
            record.append(list(argv))
        return subprocess.CompletedProcess(argv, rc, stdout, "")
    run.seen = seen
    return run


def _config_root(tmp_path, body):
    root = tmp_path / "cfgroot"
    (root / "config").mkdir(parents=True)
    (root / "config" / "ade.schema.json").write_bytes((ROOT / "config" / "ade.schema.json").read_bytes())
    (root / "config" / "ade.toml").write_text("schema_version = 1\n" + body)
    home = tmp_path / "cfghome"
    home.mkdir()
    return root, home


def test_plan_builds_the_hermes_flags_from_the_shipped_lead_launch_table(tmp_path):
    flags = lead_of.plan_lead_launch("r", cwd="/c", lead_hint=A, env={"HOME": str(tmp_path)})
    assert flags == HERMES_FLAGS


def test_plan_follows_the_table_and_never_runs_the_router(tmp_path, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("the planner must not run any subprocess"))
    root, home = _config_root(tmp_path, '[lead_launch]\nprovider = "hermes"\nmodel = "anthropic:claude-opus-6"\n'
                                       'thinking = "medium"\nmode = "full-access"\nhosts = ["vps-hub"]\n')
    flags = lead_of.plan_lead_launch("r", cwd="/c", lead_hint=A, env={"HOME": str(home)}, root=root, home=home)
    assert flags[:6] == ["--provider", "hermes/anthropic:claude-opus-6", "--thinking", "medium", "--mode", "full-access"]


@pytest.mark.parametrize("body", [
    "",                                                                                    # table missing
    '[lead_launch]\nprovider = "hermes"\nmodel = "m"\nthinking = "high"\n',              # key missing
    '[lead_launch]\nprovider = "hermes"\nmodel = ""\nthinking = "high"\nmode = "m"\n',    # empty value
    '[lead_launch]\nprovider = "hermes"\nmodel = "m x"\nthinking = "high"\nmode = "m"\n',  # not a plain token
])
def test_missing_or_malformed_lead_launch_fails_closed(tmp_path, body):
    root, home = _config_root(tmp_path, body)
    with pytest.raises(lead_of.EnsureError, match="no lead opened"):
        lead_of.plan_lead_launch("r", cwd="/c", lead_hint=A, env={"HOME": str(home)}, root=root, home=home)


def test_unknown_lead_launch_key_fails_closed(tmp_path):
    root, home = _config_root(tmp_path, '[lead_launch]\nprovider = "h"\nmodel = "m"\nthinking = "t"\nmode = "x"\nextra = "y"\n')
    with pytest.raises(lead_of.EnsureError, match="no lead opened"):
        lead_of.plan_lead_launch("r", cwd="/c", lead_hint=A, env={"HOME": str(home)}, root=root, home=home)


def test_ensure_uses_the_default_planner_and_dry_run_prints_the_hermes_flags(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    out = lead_of.ensure_repo_lead(
        "secretspec-all", inspect=px.inspect, list_agents=px.list_agents, launch=px.launch, dry_run=True,
        cwd=str(world["checkout"]), state_dir=world["state"], repo_leads_dir=world["rdir"], home=world["home"],
        ws_state_dir=world["ws"], env=world["env"])
    assert out["status"] == "dry-run" and out["flags"] == HERMES_FLAGS
    assert "--provider hermes/anthropic:claude-opus-5-5" in out["message"] and px.launches == []


def test_launch_is_a_top_level_paseo_run_without_the_callers_agent_variables():
    new = str(uuid.uuid4())
    run = _runner(json.dumps({"agentId": new}))
    env = {"PASEO_AGENT_ID": B, "PASEO_AGENT_CWD": "/x", "PASEO_WORKSPACE_ID": "wks_1", "PATH": "/usr/bin"}
    got = lead_of.launch_top_level_lead("r", cwd="/c", flags=list(FLAGS), brief="BRIEF", predecessor=A, env=env, runner=run)
    assert got == new
    argv = run.seen["argv"]
    assert argv[:2] == ["paseo", "run"] and "send" not in argv
    assert argv[argv.index("--new-workspace") + 1] == "local" and argv[argv.index("--cwd") + 1] == "/c"
    assert "ade.repo=r" in argv and "ade.box=LEAD" in argv and f"ade.predecessor={A}" in argv and "--json" in argv
    assert argv[argv.index("--title") + 1] == "LEAD r"
    assert argv[-2:] == ["--", "BRIEF"]
    assert not {"PASEO_AGENT_ID", "PASEO_AGENT_CWD", "PASEO_WORKSPACE_ID"} & set(run.seen["kw"]["env"])


@pytest.mark.parametrize("out, rc", [("", 1), ("{}", 0), ('{"agentId": "short"}', 0), ("nope", 0)])
def test_launch_refuses_a_failed_or_unusable_launch(out, rc):
    with pytest.raises(lead_of.EnsureError):
        lead_of.launch_top_level_lead("r", cwd="/c", flags=list(FLAGS), brief="B", predecessor=None, runner=_runner(out, rc))


FAILED_WORKSPACE = "wks_ac20f57635f01f6e"
OTHER_WORKSPACE = "wks_0000000000000001"
CREATE_ERROR = {"error": {"code": "AGENT_CREATE_FAILED", "message": "Provider 'hermes' is disabled"}}


@pytest.mark.parametrize(
    "agents, terminals, archive_rc, expected, steps",
    [
        ([{"workspaceId": OTHER_WORKSPACE}], [], 0, "empty workspace archived", 4),
        ([{"workspaceId": FAILED_WORKSPACE}], [], 0, "membership is nonempty", 2),
        ([{"id": A}], [], 0, "membership is nonempty or unknown", 2),
        ([{"workspaceId": None}], [], 0, "membership is nonempty or unknown", 2),
        ([{"workspaceId": ""}], [], 0, "membership is nonempty or unknown", 2),
        ([], [{"id": "terminal-1"}], 0, "terminals are present", 3),
        ([], [], 1, "archive failed (rc 1): terminal opened", 4),
    ],
)
def test_failed_agent_create_only_archives_its_empty_workspace(agents, terminals, archive_rc, expected, steps):
    calls = []

    def run(argv, **kwargs):
        assert argv[:3] == ["paseo", "--host", "srv_VPS"]
        assert "--force" not in argv and "PASEO_WORKSPACE_ID" not in kwargs["env"]
        calls.append(argv[3:])
        if argv[3] == "run":
            stderr = (
                f"Created workspace {FAILED_WORKSPACE} - repo\nTip: use --workspace\n"
                f"{json.dumps(CREATE_ERROR, indent=2)}\nTrailing diagnostic\n"
            )
            return subprocess.CompletedProcess(argv, 1, "", stderr)
        if argv[3] == "ls":
            return subprocess.CompletedProcess(argv, 0, json.dumps(agents), "")
        if argv[3] == "terminal":
            return subprocess.CompletedProcess(argv, 0, json.dumps(terminals), "")
        return subprocess.CompletedProcess(argv, archive_rc, "{}", "terminal opened " + "x" * 200)

    with pytest.raises(lead_of.LeadAgentCreateFailed, match=re.escape(expected)) as failed:
        lead_of.launch_top_level_lead("r", cwd="/c", flags=list(FLAGS), brief="B", predecessor=None,
                                     runner=run, remote_host="srv_VPS", env={"PASEO_WORKSPACE_ID": OTHER_WORKSPACE})
    assert len(calls) == steps
    assert failed.value.agent_absent_verified == (steps > 2)
    if archive_rc:
        assert str(failed.value).endswith(("terminal opened " + "x" * 200)[:160])
    expected_cleanup = [["ls", "-ag", "--json"], ["terminal", "ls", "--workspace", FAILED_WORKSPACE, "--json"],
                        ["workspace", "archive", FAILED_WORKSPACE, "--json"]]
    assert calls[1:] == expected_cleanup[:steps - 1]


@pytest.mark.parametrize("code", ["AGENT_CREATE_FAILED", "OTHER_ERROR"])
def test_launch_failure_without_a_creation_receipt_does_not_use_an_existing_workspace(code):
    calls = []

    def run(argv, **_):
        calls.append(argv)
        error = {"error": {"code": code, "message": "could not launch"}}
        return subprocess.CompletedProcess(argv, 1, json.dumps(error), f"Using workspace {OTHER_WORKSPACE}\n")

    with pytest.raises(lead_of.EnsureError) as failed:
        lead_of.launch_top_level_lead("r", cwd="/c", flags=list(FLAGS), brief="B", predecessor=None, runner=run)
    assert isinstance(failed.value, lead_of.LeadAgentCreateFailed) == (code == "AGENT_CREATE_FAILED")
    if code == "AGENT_CREATE_FAILED":
        assert failed.value.agent_absent_verified is False
    assert len(calls) == 1


def _ensure_with_fleet(world, store, **kwargs):
    px = Paseo({})
    return lead_of.ensure_repo_lead(
        "secretspec-all", inspect=px.inspect, list_agents=px.list_agents,
        cwd=str(world["checkout"]), state_dir=world["state"], repo_leads_dir=world["rdir"],
        home=world["home"], ws_state_dir=world["ws"], env=world["env"], fleet_lead_client=store,
        fleet_inspect_owner=lambda _: "absent", fleet_host_selector=lambda *_: ("vps-hub", "srv_VPS"),
        fleet_now_ms=lambda: 1_798_342_300_000, fleet_activate=lambda *_, **__: None, **kwargs,
    )


@pytest.mark.parametrize(("rc", "stdout", "message"), [
    (0, json.dumps([{"provider": "hermes", "enabled": "Disabled", "status": "unavailable"},
                    {"provider": "hermes-paseo", "enabled": "Enabled", "status": "available"}]),
     "provider 'hermes' is disabled or unavailable for secretspec-all"),
    (1, "[]", "cannot verify Paseo provider"),
    (0, "{invalid JSON", "cannot verify Paseo provider"),
    (0, '{"provider":"hermes"}', "cannot verify Paseo provider"),
])
def test_unverified_hermes_blocks_fleet_ensure_before_reservation(world, monkeypatch, rc, stdout, message):
    store = _MockLeadStore()
    calls = []

    def run(argv, **_):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, rc, stdout, "")

    monkeypatch.setattr(lead_of.subprocess, "run", run)
    with pytest.raises(lead_of.EnsureError, match=message):
        _ensure_with_fleet(world, store)
    assert [argv[-3:] for argv in calls] == [["provider", "ls", "--json"]]
    assert store.seq == 0


@pytest.mark.parametrize(("provider", "host", "message"), [
    (None, None, "missing Paseo provider"),
    ("", None, "missing Paseo provider"),
    ("hermes", "--json", "invalid remote_host selector"),
])
def test_provider_precheck_refuses_invalid_inputs(monkeypatch, provider, host, message):
    monkeypatch.setattr(lead_of.subprocess, "run", lambda *_, **__: pytest.fail("ran provider ls with invalid inputs"))
    with pytest.raises(lead_of.EnsureError, match=message):
        lead_of._check_lead_provider("repo", provider, "paseo", {}, host)


@pytest.mark.parametrize("evidence", [
    "absent", "workspace occupant", "attempt match", "missing labels", "invalid labels",
    "unknown workspace", "list nonzero", "list malformed", "no receipt",
])
def test_fleet_create_failure_expires_fence_only_with_verified_absence(world, monkeypatch, evidence):
    store = _MockLeadStore()
    calls = []

    def run(argv, **_):
        args = argv[argv.index("--host") + 2:] if "--host" in argv else argv[1:]
        calls.append(args[0])
        if args[0] == "run":
            receipt = "" if evidence == "no receipt" else f"Created workspace {FAILED_WORKSPACE} - repo\n"
            return subprocess.CompletedProcess(argv, 1, "", receipt + json.dumps(CREATE_ERROR))
        if args[0] == "ls":
            assert args == ["ls", "-ag", "--json"]
            _, reservation, _ = store.get_lead("secretspec-all")
            attempt_id = reservation["candidate"]["attempt_id"]
            row = {"workspaceId": OTHER_WORKSPACE, "labels": {}}
            match evidence:
                case "workspace occupant":
                    row["workspaceId"] = FAILED_WORKSPACE
                case "attempt match":
                    row["labels"] = {"ade.creating_attempt": attempt_id}
                case "missing labels":
                    del row["labels"]
                case "invalid labels":
                    row["labels"] = []
                case "unknown workspace":
                    row["workspaceId"] = None
                case "list nonzero":
                    return subprocess.CompletedProcess(argv, 1, "[]", "daemon unavailable")
                case "list malformed":
                    return subprocess.CompletedProcess(argv, 0, "not JSON", "")
            return subprocess.CompletedProcess(argv, 0, json.dumps([row]), "")
        return subprocess.CompletedProcess(argv, 0, "[]", "")

    launcher = partial(lead_of.launch_top_level_lead, runner=run)
    monkeypatch.setattr(lead_of, "launch_top_level_lead", launcher)
    match = "empty workspace archived" if evidence == "absent" else "reservation kept because agent absence could not be verified"
    with pytest.raises(lead_of.EnsureError, match=match):
        _ensure_with_fleet(world, store)
    _, reservation, _ = store.get_lead("secretspec-all")
    if evidence == "absent":
        assert reservation["candidate"]["fence_deadline_ms"] == 1
        assert calls == ["run", "ls", "terminal", "workspace"]
    else:
        assert reservation["candidate"]["fence_deadline_ms"] > 1_798_342_300_000
        assert calls == (["run"] if evidence == "no receipt" else ["run", "ls"])
        out = _ensure_with_fleet(world, store, launch=lambda *_, **__: pytest.fail("launched through active fence"))
        assert out["status"] == "in_progress"


@pytest.mark.parametrize("failure", ["create", "superseded", "uncertain"])
def test_failed_create_releases_only_its_fleet_reservation(world, failure):
    store = _MockLeadStore()
    repo = "secretspec-all"
    predecessor = {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": A}
    store.cas_lead(repo, 0, {"repo": repo, "state": "active", "epoch": 1, "owner": predecessor})

    def launch(*_, **__):
        seq, reservation, _ = store.get_lead(repo)
        assert reservation["state"] == "creating"
        if failure == "superseded":
            successor = {**reservation, "epoch": 3, "candidate": {**reservation["candidate"], "attempt_id": "other"}}
            store.cas_lead(repo, seq, successor)
        if failure == "uncertain":
            raise lead_of.EnsureError("paseo run did not finish")
        raise lead_of.LeadAgentCreateFailed("AGENT_CREATE_FAILED", agent_absent_verified=True)

    with pytest.raises(lead_of.EnsureError):
        _ensure_with_fleet(world, store, launch=launch)

    _, reservation, _ = store.get_lead(repo)
    assert reservation["predecessor"] == predecessor
    if failure == "create":
        assert reservation["epoch"] == 2
        out = _ensure_with_fleet(world, store, launch=lambda *_, **__: B)
        assert out["status"] == "opened" and out["epoch"] == 3 and out["lead"] == B
    else:
        assert reservation["candidate"]["fence_deadline_ms"] > 1_798_342_300_000
        assert reservation["epoch"] == (3 if failure == "superseded" else 2)
        out = _ensure_with_fleet(world, store, launch=lambda *_, **__: pytest.fail("launched through active fence"))
        assert out["status"] == "in_progress"


def test_the_launcher_itself_sends_nothing_after_the_run():
    new = str(uuid.uuid4())
    calls = []

    def run(argv, **kw):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, json.dumps({"agentId": new}), "")
    got = lead_of.launch_top_level_lead("r", cwd="/c", flags=list(HERMES_FLAGS), brief="BRIEF", predecessor=None, runner=run)
    assert got == new and len(calls) == 1 and calls[0][1] == "run"


def test_send_lead_identity_queues_one_message_without_the_callers_agent_variables():
    new = str(uuid.uuid4())
    calls = []

    def run(argv, **kw):
        calls.append((list(argv), kw))
        return subprocess.CompletedProcess(argv, 0, "{}", "")
    assert lead_of.send_lead_identity(new, env={"PATH": "/usr/bin", "PASEO_AGENT_ID": B}, runner=run) is True
    argv, kw = calls[0]
    assert argv[:7] == ["paseo", "send", "--json", "--no-wait", "--behavior", "queue", "--"] and argv[7] == new
    assert f"export PASEO_AGENT_ID={new}" in argv[8] and "PASEO_AGENT_ID" not in kw["env"]


@pytest.mark.parametrize("exc", [OSError("x"), subprocess.TimeoutExpired("paseo", 1), RuntimeError("boom")])
def test_a_failed_id_send_warns_and_returns_false(exc, capsys):
    def run(argv, **kw):
        raise exc
    assert lead_of.send_lead_identity(str(uuid.uuid4()), runner=run) is False
    assert "follow-up could not be queued" in capsys.readouterr().err


def test_a_nonzero_id_send_returns_false(capsys):
    assert lead_of.send_lead_identity(str(uuid.uuid4()), runner=_runner("", 1)) is False
    assert "follow-up could not be queued" in capsys.readouterr().err


def test_ensure_tells_a_hermes_lead_its_id_after_it_is_recorded(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    told = []

    def identify(new_id, **kw):
        # the lead is already recorded when the message goes out
        rec = lead_of.read_repo_lead("secretspec-all", repo_leads_dir=world["rdir"], state_dir=world["state"], home=world["home"], env=world["env"])
        told.append((new_id, rec and rec["lead"]))
        return True
    px.plan = lambda repo, *, cwd, lead_hint, env=None: list(HERMES_FLAGS)
    out = px.ensure(world, identify=identify)
    assert out["status"] == "opened" and out["identity_message"] is True
    assert told == [(out["lead"], out["lead"])]


def test_ensure_sends_no_id_message_for_a_non_hermes_lead_or_a_dry_run(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    told = []
    out = px.ensure(world, identify=lambda *a, **k: told.append(1))  # FLAGS are claude
    assert out["identity_message"] is None and told == []
    px2 = Paseo({A: {"Archived": True}})
    px2.plan = lambda repo, *, cwd, lead_hint, env=None: list(HERMES_FLAGS)
    px2.ensure(world, identify=lambda *a, **k: told.append(1), dry_run=True)
    assert told == [] and px2.launches == []


def test_the_lead_brief_tells_a_hermes_lead_about_its_agent_id():
    brief = lead_of.lead_brief("r", "/c", None, "closed")
    assert "PASEO_AGENT_ID" in brief and "follow-up" in brief


# --- Hermes runs on one host only (vps-hub since 2026-12-19) (operator ruling 2026-12-13) -------------------------------------------------------------

LAUNCH_BODY = '[lead_launch]\nprovider = "hermes"\nmodel = "m"\nthinking = "high"\nmode = "full-access"\n'


def test_the_shipped_lead_launch_table_allows_vps_hub_only(tmp_path):
    assert lead_of.load_lead_hosts({"HOME": str(tmp_path)}) == ("vps-hub",)
    assert "hosts" not in lead_of.load_lead_launch({"HOME": str(tmp_path)})  # the planner's keys stay the four launch keys


@pytest.mark.parametrize("hosts", [
    None,                 # missing
    "[]",                 # empty
    '"vps-hub"',           # not a list
    '[""]',               # empty name
    '["VPS-Hub"]',         # not lowercase
    '["big mac"]',        # not a plain token
    '["local"]',          # a placeholder, no host
    '["vps-hub", 1]',      # not a string
    '["bigmac", "vps-hub"]',  # two hosts: Hermes runs on exactly one (hard flip, never dual-run)
    '["vps-hub", "vps-hub"]',  # a duplicate is still more than one item
])
def test_missing_or_malformed_hosts_fails_closed(tmp_path, hosts):
    root, home = _config_root(tmp_path, LAUNCH_BODY + (f"hosts = {hosts}\n" if hosts is not None else ""))
    for fn in (lead_of.load_lead_hosts, lead_of.load_lead_launch):
        with pytest.raises(lead_of.EnsureError, match="no lead opened"):
            fn({"HOME": str(home)}, root=root, home=home)
    with pytest.raises(lead_of.EnsureError, match="no lead opened"):
        lead_of.check_hermes_host("hermes", "vps-hub", env={"HOME": str(home)}, root=root, home=home)


def test_schema_rejects_empty_lead_hosts_before_launch_validation(tmp_path):
    import ade_config

    root, home = _config_root(tmp_path, LAUNCH_BODY + 'hosts = []\n')
    with pytest.raises(ade_config.ConfigError, match=r'lead_launch.hosts: array has too few items'):
        ade_config.load_effective(root=root, home=home, domains={'routing'}, environ={})


def test_schema_rejects_two_lead_hosts_before_launch_validation(tmp_path):
    import ade_config

    root, home = _config_root(tmp_path, LAUNCH_BODY + 'hosts = ["bigmac", "vps-hub"]\n')
    with pytest.raises(ade_config.ConfigError, match=r'lead_launch.hosts: array has too many items'):
        ade_config.load_effective(root=root, home=home, domains={'routing'}, environ={})


def test_runtime_rejects_two_lead_hosts_even_if_schema_is_bypassed(tmp_path, monkeypatch):
    # Defense in depth: even if a schema change dropped maxItems, the loader itself refuses a two-host list, so
    # check_hermes_host never allows both the old and the new Hermes host.
    import ade_config

    root, home = _config_root(tmp_path, LAUNCH_BODY + 'hosts = ["vps-hub"]\n')
    real = ade_config.load_effective

    def two_hosts(*args, **kwargs):
        eff = real(*args, **kwargs)
        eff.data["lead_launch"]["hosts"] = ["bigmac", "vps-hub"]
        return eff
    monkeypatch.setattr(ade_config, "load_effective", two_hosts)
    for fn in (lead_of.load_lead_hosts, lead_of.load_lead_launch):
        with pytest.raises(lead_of.EnsureError, match="exactly one short lowercase host"):
            fn({"HOME": str(home)}, root=root, home=home)
    for target in ("bigmac", "vps-hub"):
        with pytest.raises(lead_of.EnsureError, match="no lead opened"):
            lead_of.check_hermes_host("hermes", target, env={"HOME": str(home)}, root=root, home=home)


def test_lead_launch_ignores_routing_policy_and_local_config(tmp_path):
    root, home = _config_root(tmp_path, LAUNCH_BODY + 'hosts = ["vps-hub"]\n')
    local_config = home / ".config" / "djbclark-ade" / "local.toml"
    local_config.parent.mkdir(parents=True)
    override = LAUNCH_BODY.replace('"hermes"', '"codex"') + 'hosts = ["vps-hub", "mac"]\n'
    local_config.write_text("schema_version = 1\n" + override)
    routing_policy = tmp_path / "routing.toml"
    routing_policy.write_text(override)
    env = {"HOME": str(home), "ROUTING_POLICY": str(routing_policy)}
    assert lead_of.load_lead_hosts(env, root=root, home=home) == ("vps-hub",)
    assert lead_of.load_lead_launch(env, root=root, home=home)["provider"] == "hermes"
    with pytest.raises(lead_of.EnsureError, match="target host 'mac' refused"):
        lead_of.check_hermes_host("hermes", "mac", env=env, root=root, home=home)


def test_local_host_name_uses_the_short_lowercased_os_hostname(monkeypatch):
    monkeypatch.setenv("ADE_LOCAL_HOST", "vps-hub")
    monkeypatch.setattr(lead_of.socket, "gethostname", lambda: "Mac.example.org")
    assert lead_of.local_host_name() == "mac"
    monkeypatch.setattr(lead_of.socket, "gethostname", lambda: "localhost")
    assert lead_of.local_host_name() is None

    def boom():
        raise OSError("no name")
    monkeypatch.setattr(lead_of.socket, "gethostname", boom)
    assert lead_of.local_host_name() is None


def test_check_hermes_host_allows_vps_hub_and_refuses_everything_else(tmp_path):
    env = {"HOME": str(tmp_path)}
    lead_of.check_hermes_host("hermes", "vps-hub", env=env)
    lead_of.check_hermes_host("hermes", "VPS-Hub.example.net", env=env)
    lead_of.check_hermes_host("claude", "mac", env=env)  # only a Hermes launch is guarded
    lead_of.check_hermes_host(None, None, env=env)
    with pytest.raises(lead_of.EnsureError, match=r"hermes leads run only on \['vps-hub'\].*target host 'mac' refused"):
        lead_of.check_hermes_host("Hermes", "mac", env=env)
    with pytest.raises(lead_of.EnsureError, match=r"hermes leads run only on \['vps-hub'\].*target host 'bigmac' refused"):
        lead_of.check_hermes_host("hermes", "bigmac", env=env)  # the pre-2026-12-19 Hermes host is refused now
    for unknown in (None, "", "local", "localhost", "-x"):
        with pytest.raises(lead_of.EnsureError, match="cannot be determined"):
            lead_of.check_hermes_host("hermes", unknown, env=env)


@pytest.mark.parametrize("flags,provider", [
    (["--provider", " Hermes /model"], "Hermes"),
    (["--provider=Hermes-Pilot\t/model"], "Hermes-Pilot"),
    (["--provider=Hermes\ufeff/model"], "Hermes"),
])
def test_flags_provider_normalizes_whitespace_before_the_host_guard(flags, provider, tmp_path):
    assert lead_of._flags_provider(flags) == provider
    with pytest.raises(lead_of.EnsureError, match="target host 'mac' refused"):
        lead_of.check_hermes_host(f" {provider} ", "mac", env={"HOME": str(tmp_path)})


def _on(world, host):
    return {**world, "env": {**world["env"], "ADE_LOCAL_HOST": host}}


def test_ensure_refuses_a_hermes_lead_on_mac_and_dry_run_says_the_same(world, monkeypatch):
    monkeypatch.setattr(lead_of.socket, "gethostname", lambda: "mac.local")
    px = Paseo({A: {"Archived": True}})
    record(world)
    mac = _on(world, "vps-hub")  # disagreeing fleet metadata cannot bypass the guard
    for dry in (True, False):
        with pytest.raises(lead_of.EnsureError, match="target host 'mac' refused; no lead opened"):
            lead_of.ensure_repo_lead(
                "secretspec-all", inspect=px.inspect, list_agents=px.list_agents, launch=px.launch, dry_run=dry,
                cwd=str(mac["checkout"]), state_dir=mac["state"], repo_leads_dir=mac["rdir"], home=mac["home"],
                ws_state_dir=mac["ws"], env=mac["env"])
    px.plan = lambda *a, **k: ["--provider=Hermes/model"]  # injected mixed-case providers are guarded too
    with pytest.raises(lead_of.EnsureError, match="target host 'mac' refused"):
        px.ensure(mac)
    assert px.launches == [] and recorded(world) == A


def test_ensure_opens_a_hermes_lead_on_vps_hub(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    px.plan = lambda repo, *, cwd, lead_hint, env=None: list(HERMES_FLAGS)
    out = px.ensure(world, identify=lambda *a, **k: True)
    assert out["status"] == "opened" and px.launches[0]["flags"] == HERMES_FLAGS


def test_ensure_host_resolver_is_injectable_and_an_unknown_host_is_refused(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    px.plan = lambda repo, *, cwd, lead_hint, env=None: list(HERMES_FLAGS)
    with pytest.raises(lead_of.EnsureError, match="cannot be determined"):
        px.ensure(world, host_resolver=lambda _env: None)
    with pytest.raises(lead_of.EnsureError, match="target host 'mac' refused"):
        px.ensure(world, host_resolver=lambda _env: "mac")
    assert px.launches == []
    out = px.ensure(_on(world, "mac"), host_resolver=lambda _env: "vps-hub", identify=lambda *a, **k: True)
    assert out["status"] == "opened"


def test_ensure_still_opens_a_non_hermes_lead_on_mac(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    assert px.ensure(_on(world, "mac"))["status"] == "opened"  # FLAGS are claude: the guard is Hermes-only


def test_ensure_fails_closed_when_the_hosts_list_is_missing(world, tmp_path, monkeypatch):
    root, home = _config_root(tmp_path, LAUNCH_BODY)
    real = lead_of.load_lead_hosts
    monkeypatch.setattr(lead_of, "load_lead_hosts", lambda env=None, **k: real(env, root=root, home=home))
    px = Paseo({A: {"Archived": True}})
    record(world)
    px.plan = lambda repo, *, cwd, lead_hint, env=None: list(HERMES_FLAGS)
    with pytest.raises(lead_of.EnsureError, match="no lead opened"):  # the schema requires `hosts`, the loader re-checks it
        px.ensure(world)
    assert px.launches == [] and recorded(world) == A


# --- the text a dead end now carries -----------------------------------------------------------------------------------------


def test_dead_lead_text_names_state_repo_and_the_exact_command():
    for state, word in (("archived", "archived"), ("closed", "closed"), ("gone", "gone"), ("error", "error")):
        text = lead_of.dead_lead_text("secretspec-all", A, state)
        assert word in text and "secretspec-all" in text and A in text
        assert "`~/src/djbclark-ade/bin/ade-lead-of ensure secretspec-all`" in text
        assert "never un-archives" in text


def test_refusal_hint_for_an_archived_recorded_lead_carries_the_command(world):
    px = Paseo({A: {"Archived": True}})
    record(world)
    hint = lead_of.candidates_hint_for_refusal(
        px.inspect(A) | {"Cwd": str(world["checkout"])}, inspect=px.inspect, list_agents=px.list_agents,
        state_dir=world["state"], repo_leads_dir=world["rdir"], home=world["home"], ws_state_dir=world["ws"], env=world["env"])
    assert "ade-lead-of ensure secretspec-all" in hint and "archived" in hint


def test_refusal_hint_skips_an_archived_worker_that_is_not_the_lead(world):
    px = Paseo({A: {"Archived": False}, B: {"Archived": True, "Labels": {"ade.lead": A, "ade.repo": "secretspec-all"}}})
    record(world)
    hint = lead_of.candidates_hint_for_refusal(
        px.inspect(B), inspect=px.inspect, list_agents=px.list_agents,
        state_dir=world["state"], repo_leads_dir=world["rdir"], home=world["home"], ws_state_dir=world["ws"], env=world["env"])
    assert "ensure" not in hint


def test_send_guard_refusal_of_an_archived_lead_names_the_command(world, monkeypatch):
    px = Paseo({A: {"Archived": True, "Labels": {"ade.repo": "secretspec-all"}}})
    record(world)
    d = guard.decide(A, px.inspect, state_dir=world["state"], home=world["home"], find_candidates=lambda rec: lead_of.candidates_hint_for_refusal(
        rec, inspect=px.inspect, list_agents=px.list_agents, state_dir=world["state"], repo_leads_dir=world["rdir"],
        home=world["home"], ws_state_dir=world["ws"], env=world["env"]))
    assert d.action == guard.REFUSE and "ade-lead-of ensure secretspec-all" in d.reason


def _enrolled_failure(monkeypatch):
    class Boom:
        @staticmethod
        def message_owner(_target):
            raise RuntimeError("enrollment unreadable")
    monkeypatch.setattr(guard, "_coord", lambda: Boom)


def test_enrolled_authority_refusal_names_the_dead_state_and_the_command(world, monkeypatch):
    """The 2026-12-05 dead end: `enrolled authority unavailable; no local fallback` for a closed repo lead."""
    px = Paseo({A: {"Archived": False, "Status": "closed", "Labels": {"ade.repo": "secretspec-all"}}})
    record(world)
    _enrolled_failure(monkeypatch)
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: px.inspect)
    d = guard.guard(A, env=dict(world["env"]), state_dir=world["state"], home=world["home"])
    assert d.action == guard.REFUSE and d.reason.startswith("enrolled authority unavailable; no local fallback")
    assert "closed" in d.reason and "secretspec-all" in d.reason
    assert "`~/src/djbclark-ade/bin/ade-lead-of ensure secretspec-all`" in d.reason


@pytest.mark.parametrize("agents, word", [({A: {"Archived": True}}, "archived"), ({}, "gone")])
def test_enrolled_authority_refusal_for_archived_and_gone_leads(world, monkeypatch, agents, word):
    px = Paseo(agents)
    record(world)
    _enrolled_failure(monkeypatch)
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: px.inspect)
    d = guard.guard(A, env=dict(world["env"]), state_dir=world["state"], home=world["home"])
    assert word in d.reason and "ade-lead-of ensure secretspec-all" in d.reason


def test_enrolled_authority_refusal_for_a_live_target_stays_plain(world, monkeypatch):
    px = Paseo({A: {"Archived": False, "Status": "idle"}})
    record(world)
    _enrolled_failure(monkeypatch)
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: px.inspect)
    d = guard.guard(A, env=dict(world["env"]), state_dir=world["state"], home=world["home"])
    assert d.reason == "enrolled authority unavailable; no local fallback"


def test_enrolled_authority_hint_never_breaks_the_refusal(world, monkeypatch):
    _enrolled_failure(monkeypatch)

    def explode(*a, **k):
        raise RuntimeError("paseo exploded")
    monkeypatch.setattr(guard, "paseo_inspect", explode)
    d = guard.guard(A, env=dict(world["env"]), state_dir=world["state"], home=world["home"])
    assert d.action == guard.REFUSE and d.reason == "enrolled authority unavailable; no local fallback"


def test_the_pretooluse_gate_message_contains_the_command(world, monkeypatch):
    px = Paseo({A: {"Archived": False, "Status": "closed", "Labels": {"ade.repo": "secretspec-all"}}})
    record(world)
    _enrolled_failure(monkeypatch)
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: px.inspect)
    real = guard.guard
    monkeypatch.setattr(guard, "guard", lambda target, **k: real(target, state_dir=world["state"], home=world["home"], **k))
    monkeypatch.setenv("PASEO_AGENT_ID", B)
    reason = gate.judge(A, None)
    assert reason and reason.startswith("Blocked by archived_send_gate:")
    assert "ade-lead-of ensure secretspec-all" in reason and "closed" in reason
    # the hook itself never launches anything: judge only reads
    assert px.launches == [] and px.sends == []


# --- CLI ---------------------------------------------------------------------------------------------------------------------


def test_ensure_is_a_command_not_a_repo_name():
    assert lead_of._insert_default_get(["ensure", "r"]) == ["ensure", "r"]
    assert lead_of._insert_default_get(["--state-dir", "/s", "ensure", "r"]) == ["--state-dir", "/s", "ensure", "r"]


def _cli_world(monkeypatch, world, px, **kw):
    monkeypatch.delenv("ADE_PASEO_URL", raising=False)
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: px.inspect)
    monkeypatch.setattr(lead_of, "paseo_list_agents_fn", lambda *a, **k: px.list_agents)
    monkeypatch.setattr(lead_of, "paseo_list_workspaces_fn", lambda *a, **k: (lambda: []))
    monkeypatch.setattr(lead_of, "plan_lead_launch", px.plan)
    monkeypatch.setattr(lead_of, "launch_top_level_lead", px.launch)
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(world["ws"]))
    return ["--state-dir", str(world["state"]), "--repo-leads-dir", str(world["rdir"]), "--paseo-home", str(world["home"])]


def test_cli_ensure_opens_and_prints_the_new_full_id(world, monkeypatch, capsys):
    px = Paseo({A: {"Archived": True}})
    record(world)
    base = _cli_world(monkeypatch, world, px)
    rc = lead_of.main([*base, "ensure", "secretspec-all", "--cwd", str(world["checkout"])])
    out = capsys.readouterr().out
    assert rc == lead_of.EXIT_OK and px.launches[0]["id"] in out and len(px.launches) == 1
    # and the second call is the idempotent refusal
    rc2 = lead_of.main([*base, "ensure", "secretspec-all", "--cwd", str(world["checkout"]), "--json"])
    assert rc2 == lead_of.EXIT_LIVE and json.loads(capsys.readouterr().out)["status"] == "live"
    assert len(px.launches) == 1


def test_cli_ensure_failure_exits_one_and_bad_repo_exits_two(world, monkeypatch, capsys):
    px = Paseo({A: {"Archived": True}})
    px.ls_fails = True
    record(world)
    base = _cli_world(monkeypatch, world, px)
    assert lead_of.main([*base, "ensure", "secretspec-all", "--cwd", str(world["checkout"])]) == lead_of.EXIT_NOT_FOUND
    assert "paseo cannot list agents" in capsys.readouterr().err
    assert lead_of.main([*base, "ensure", "../x"]) == lead_of.EXIT_USAGE


def test_cli_get_for_a_dead_lead_prints_the_command(world, monkeypatch, capsys):
    px = Paseo({A: {"Archived": True}})
    record(world)
    base = _cli_world(monkeypatch, world, px)
    assert lead_of.main([*base, "get", "secretspec-all"]) == lead_of.EXIT_NOT_FOUND
    assert "ade-lead-of ensure secretspec-all" in capsys.readouterr().out


def test_cli_get_for_a_closed_lead_prints_the_state_and_the_command(world, monkeypatch, capsys):
    px = Paseo({A: {"Archived": False, "Status": "closed"}})
    record(world)
    base = _cli_world(monkeypatch, world, px)
    lead_of.main([*base, "get", "secretspec-all"])
    out = capsys.readouterr().out
    assert "closed" in out and "ade-lead-of ensure secretspec-all" in out


def test_cli_list_check_names_dead_leads(world, monkeypatch, capsys):
    px = Paseo({A: {"Archived": True}, C: {"Archived": False, "Status": "idle"}})
    record(world)
    record(world, lead=C, repo="other")
    base = _cli_world(monkeypatch, world, px)
    assert lead_of.main([*base, "list", "--check", "--json"]) == lead_of.EXIT_OK
    rows = {r["repo"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["secretspec-all"]["state"] == "archived" and "ensure secretspec-all" in rows["secretspec-all"]["ensure_command"]
    assert rows["other"]["state"] == "live" and "ensure_command" not in rows["other"]


def test_discover_skips_closed_leads(world):
    rows = [{"id": B, "status": "closed", "labels": {"ade.repo": "r", "ade.box": "LEAD"}}]
    assert lead_of.discover_live_candidates("r", list_agents=lambda: rows, ws_state_dir=world["ws"], env=world["env"]) == []
    rows[0]["status"] = "idle"
    assert [c["id"] for c in lead_of.discover_live_candidates("r", list_agents=lambda: rows, ws_state_dir=world["ws"], env=world["env"])] == [B]


# --- the coordination authority outranks this host's Paseo (adversary review of PR 1331) ----------------------------------------

OWNER_REMOTE = "2490d8f2-647f-4f4a-8e95-6179eeabe25b"


def _coord_fake(monkeypatch, owner_of=None, error=None):
    """Patch `ade_lead_of._coord` with a stand-in `message_owner(id)`: `owner_of` maps id -> role owner, `error` is raised instead."""
    class Coord:
        @staticmethod
        def message_owner(ident):
            if error is not None:
                raise error
            return (owner_of or {}).get(ident)
    monkeypatch.setattr(lead_of, "_coord", lambda: Coord)


def test_ensure_refuses_when_the_recorded_lead_is_owned_by_another_owner(world, monkeypatch):
    px = Paseo({A: {"Archived": True, "Status": "closed"}})
    record(world)
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    out = px.ensure(world)
    assert out["status"] == "enrolled" and OWNER_REMOTE in out["message"] and "nothing opened" in out["message"]
    assert px.launches == [] and px.plans == [] and recorded(world) == A


def test_ensure_refuses_when_the_enrolled_owner_is_on_another_host(world, monkeypatch):
    """The live example: the paseo repo's record names a vps-hub lead that this Paseo does not know ("gone")."""
    px = Paseo({})
    record(world, lead=OWNER_REMOTE)
    _coord_fake(monkeypatch, {OWNER_REMOTE: OWNER_REMOTE})
    out = px.ensure(world)
    assert out["status"] == "enrolled" and "another host" in out["message"] and px.launches == []


def test_ensure_still_opens_when_the_enrolled_owner_itself_is_dead_here(world, monkeypatch):
    px = Paseo({A: {"Archived": True, "Status": "closed"}})
    record(world)
    _coord_fake(monkeypatch, {A: A})  # the role owner is this very agent and this Paseo knows it is archived
    assert px.ensure(world)["status"] == "opened"


def test_ensure_fails_closed_when_the_coordination_authority_cannot_be_read(world, monkeypatch):
    px = Paseo({A: {"Archived": True}})
    record(world)
    _coord_fake(monkeypatch, error=RuntimeError("enrollment unreadable"))
    with pytest.raises(lead_of.EnsureError, match="coordination authority"):
        px.ensure(world)
    assert px.launches == [] and px.plans == []


def test_the_enrolled_refusal_exits_4_on_the_cli(world, monkeypatch, capsys):
    px = Paseo({})
    record(world, lead=OWNER_REMOTE)
    _coord_fake(monkeypatch, {OWNER_REMOTE: OWNER_REMOTE})
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: px.inspect)
    monkeypatch.setattr(lead_of, "paseo_list_agents_fn", lambda *a, **k: px.list_agents)
    monkeypatch.setattr(lead_of, "paseo_list_workspaces_fn", lambda *a, **k: (lambda: []))
    monkeypatch.setattr(lead_of, "plan_lead_launch", px.plan)
    monkeypatch.setattr(lead_of, "launch_top_level_lead", px.launch)
    rc = lead_of.main(["--state-dir", str(world["state"]), "--repo-leads-dir", str(world["rdir"]), "--paseo-home", str(world["home"]),
                       "ensure", "secretspec-all", "--cwd", str(world["checkout"])])
    assert rc == lead_of.EXIT_LIVE and px.launches == []


def test_no_ensure_command_is_advertised_for_a_held_lead(world, monkeypatch):
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    held = lead_of.dead_lead_text("secretspec-all", A, "gone")
    assert "ensure" in held and "does not apply" in held and "ade-lead-of ensure secretspec-all" not in held
    _coord_fake(monkeypatch, {})
    assert "ade-lead-of ensure secretspec-all" in lead_of.dead_lead_text("secretspec-all", A, "gone")
    _coord_fake(monkeypatch, error=RuntimeError("x"))  # an unreadable authority never advertises either
    assert "ade-lead-of ensure secretspec-all" not in lead_of.dead_lead_text("secretspec-all", A, "gone")


def test_list_check_withholds_the_ensure_command_for_a_held_lead(world, monkeypatch, capsys):
    px = Paseo({})
    record(world, lead=OWNER_REMOTE)
    _coord_fake(monkeypatch, {OWNER_REMOTE: OWNER_REMOTE})
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: px.inspect)
    rc = lead_of.main(["--state-dir", str(world["state"]), "--repo-leads-dir", str(world["rdir"]), "--paseo-home", str(world["home"]),
                       "list", "--check", "--json"])
    rows = json.loads(capsys.readouterr().out)
    assert rc == 0 and rows[0]["state"] == "gone" and "ensure_command" not in rows[0] and "role owner" in rows[0]["held"]


def test_the_send_guard_hint_withholds_ensure_for_a_held_lead(world, monkeypatch):
    px = Paseo({A: {"Archived": False, "Status": "closed", "Labels": {"ade.repo": "secretspec-all"}}})
    record(world)
    _enrolled_failure(monkeypatch)  # the guard's own authority read fails; the hint's own read says another owner holds A
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: px.inspect)
    d = guard.guard(A, env=dict(world["env"]), state_dir=world["state"], home=world["home"])
    assert d.action == guard.REFUSE and "ade-lead-of ensure secretspec-all" not in d.reason and "does not apply" in d.reason


def test_dead_lead_note_never_inspects_an_option(monkeypatch):
    seen = []
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: (lambda ident: seen.append(ident) or {}))
    assert guard._dead_lead_note("--help", "paseo", {}, {}) == "" and seen == []


def test_a_stale_record_of_unknown_state_refuses(world):
    """The record names A, Paseo answers with a row that says neither live nor dead: nothing opens."""
    px = Paseo({A: {"Status": "idle"}})  # no Archived field: `lead_state` reads `unknown`
    record(world)
    with pytest.raises(lead_of.EnsureError, match="cannot"):
        px.ensure(world)
    assert px.launches == []


def test_ensure_refuses_a_closed_unarchived_lead_held_by_another_owner(world, monkeypatch):
    px = Paseo({A: {"Archived": False, "Status": "closed"}})
    record(world)
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    out = px.ensure(world)
    assert out["status"] == "enrolled" and out["state"] == "closed" and px.launches == []


def test_the_send_guard_hint_for_an_unrecorded_target_withholds_ensure_too(world, monkeypatch):
    px = Paseo({A: {"Archived": False, "Status": "closed"}})  # no repo record, no repo label
    _enrolled_failure(monkeypatch)
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: px.inspect)
    d = guard.guard(A, env=dict(world["env"]), state_dir=world["state"], home=world["home"])
    assert "does not apply" in d.reason and "ensure REPO" not in d.reason


# --- round 2 of the adversary review of PR 1331 (head 10414bec): holes A, B, E -------------------------------------------------

ROLE = "lead_secretspec-all"  # the repo's own enrollment role: `lead_<repo>`


def test_a_recorded_lead_that_is_not_an_alias_is_held_by_the_repo_role_owned_elsewhere(world, monkeypatch):
    """A: `message_owner(<dead id>)` reads None (never aliased), but `lead_<repo>` is active and owned on another host."""
    px = Paseo({A: {"Archived": True, "Status": "closed"}})
    record(world)
    _coord_fake(monkeypatch, {ROLE: OWNER_REMOTE})  # the dead id itself is not enrolled
    out = px.ensure(world)
    assert out["status"] == "enrolled" and ROLE in out["message"] and OWNER_REMOTE in out["message"]
    assert px.launches == [] and px.plans == [] and recorded(world) == A


def test_a_repo_with_no_recorded_lead_is_held_by_its_role_too(world, monkeypatch):
    px = Paseo({})
    _coord_fake(monkeypatch, {ROLE: OWNER_REMOTE})
    out = px.ensure(world)
    assert out["status"] == "enrolled" and out["lead"] is None and "no recorded lead" in out["message"]
    assert px.launches == [] and recorded(world) is None
    _coord_fake(monkeypatch, {})  # no role at all: a lead opens as before
    assert px.ensure(world)["status"] == "opened"


def test_a_role_owner_archived_on_this_paseo_releases_the_hold(world, monkeypatch):
    """The role names another agent that this Paseo knows is archived: the send guard refuses it, so nothing holds the repo."""
    owner = str(uuid.uuid4())
    px = Paseo({A: {"Archived": True}, owner: {"Archived": True}})
    record(world)
    _coord_fake(monkeypatch, {ROLE: owner})
    assert px.ensure(world)["status"] == "opened"


def test_a_role_owner_closed_on_this_paseo_still_holds(world, monkeypatch):
    owner = str(uuid.uuid4())
    px = Paseo({A: {"Archived": True}, owner: {"Archived": False, "Status": "closed"}})
    record(world)
    _coord_fake(monkeypatch, {ROLE: owner})
    assert px.ensure(world)["status"] == "enrolled" and px.launches == []


def test_an_unreadable_owner_inspect_fails_closed(world, monkeypatch):
    px = Paseo({A: {"Archived": True}})
    record(world)
    _coord_fake(monkeypatch, {ROLE: OWNER_REMOTE})

    def inspect(ident):
        if ident == OWNER_REMOTE:
            raise OSError("paseo daemon down")
        return px.inspect(ident)
    with pytest.raises(lead_of.EnsureError, match="coordination authority"):
        lead_of.ensure_repo_lead("secretspec-all", inspect=inspect, list_agents=px.list_agents, plan=px.plan, launch=px.launch,
                                 cwd=str(world["checkout"]), state_dir=world["state"], repo_leads_dir=world["rdir"],
                                 home=world["home"], ws_state_dir=world["ws"], env=world["env"])
    assert px.launches == []


def test_the_role_lookup_failure_names_the_code_and_the_way_out(world, monkeypatch):
    px = Paseo({A: {"Archived": True}})
    record(world)
    _coord_fake(monkeypatch, error=lead_of._coord().CoordinationError("ROLE_RETIRED"))
    with pytest.raises(lead_of.EnsureError, match=r"ROLE_RETIRED.*ade-lead-of set secretspec-all"):
        px.ensure(world)


@pytest.mark.parametrize("status", ["closed", "error"])
def test_a_closed_enrolled_owner_is_not_replaced(world, monkeypatch, status):
    """B: the role owner is the recorded lead and is closed (not archived) here: the send guard still resumes it, so no second lead."""
    px = Paseo({A: {"Archived": False, "Status": status}})
    record(world)
    _coord_fake(monkeypatch, {A: A})
    out = px.ensure(world)
    assert out["status"] == "enrolled" and out["state"] == status and "not archived" in out["message"]
    assert px.launches == [] and px.plans == [] and recorded(world) == A


def test_a_closed_enrolled_owner_found_through_the_role_is_not_replaced(world, monkeypatch):
    px = Paseo({A: {"Archived": False, "Status": "closed"}})
    record(world)
    _coord_fake(monkeypatch, {ROLE: A})  # the record is the role's owner but was never aliased
    assert px.ensure(world)["status"] == "enrolled" and px.launches == []


def test_the_role_holds_in_every_hint(world, monkeypatch, capsys):
    """The hints agree with `ensure`: `dead_lead_text`, `list --check` and the send-guard note advertise nothing for a held repo."""
    _coord_fake(monkeypatch, {ROLE: OWNER_REMOTE})
    text = lead_of.dead_lead_text("secretspec-all", A, "archived")
    assert "does not apply" in text and "ade-lead-of ensure secretspec-all" not in text
    px = Paseo({A: {"Archived": True}})
    record(world)
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: px.inspect)
    rc = lead_of.main(["--state-dir", str(world["state"]), "--repo-leads-dir", str(world["rdir"]), "--paseo-home", str(world["home"]),
                       "list", "--check", "--json"])
    rows = json.loads(capsys.readouterr().out)
    assert rc == 0 and "ensure_command" not in rows[0] and ROLE in rows[0]["held"]


def test_the_closed_owner_hint_withholds_ensure(world, monkeypatch):
    _coord_fake(monkeypatch, {A: A})
    text = lead_of.dead_lead_text("secretspec-all", A, "closed")
    assert "does not apply" in text and "ade-lead-of ensure secretspec-all" not in text
    assert "ade-lead-of ensure secretspec-all" in lead_of.dead_lead_text("secretspec-all", A, "archived")  # archived releases the hold


def test_get_plain_text_withholds_ensure_for_a_held_stale_lead(world, monkeypatch, capsys):
    """E: `ade-lead-of get` (human output) for a stale record held by a remote owner prints no `ensure` command."""
    px = Paseo({A: {"Archived": True}})
    record(world)
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    base = _cli_world(monkeypatch, world, px)
    assert lead_of.main([*base, "get", "secretspec-all"]) == lead_of.EXIT_NOT_FOUND
    out = capsys.readouterr().out
    assert "does not apply" in out and "ade-lead-of ensure secretspec-all" not in out
    _coord_fake(monkeypatch, {})
    lead_of.main([*base, "get", "secretspec-all"])
    assert "ade-lead-of ensure secretspec-all" in capsys.readouterr().out


# --- round 4 (adversary M1 at 5cbd42b): ensure uses #1315's death test, never opens beside a live successor or rival ---

from test_ade_lead_succession import write_link  # noqa: E402

_REPO_LABELS = {"ade.repo": "secretspec-all"}


@pytest.mark.parametrize("a_state, hop", [
    ({"Archived": True}, {"status": "archive-unknown"}),
    ({"Archived": True}, {"status": "acknowledged", "acknowledged_at": "2020-01-01T00:00:00Z"}),
    ({"Archived": False, "Status": "closed"}, {"status": "started"}),
    ({"Archived": False, "Status": "closed"}, {"status": "archive-unknown"}),
])
@pytest.mark.parametrize("labelled", [False, True])
def test_ensure_never_opens_beside_a_live_successor_behind_an_unfinished_hop(world, a_state, hop, labelled):
    """The four probe cases, with and without an `ade.repo` label on the live successor."""
    px = Paseo({A: dict(a_state), C: {"Archived": False, "Status": "idle", "Labels": dict(_REPO_LABELS) if labelled else {}}})
    record(world)
    write_link(world["state"], world["home"], A, C, **hop)
    out = px.ensure(world)
    assert out["status"] in ("live", "candidate") and C in out["message"], out
    assert px.launches == [] and recorded(world) == A
    # the successor's own `finish` is not refused afterwards: the record still names A, so the chain advances to C
    ok, rec = lead_of.advance_repo_lead("secretspec-all", C, predecessor=A, state_dir=world["state"],
                                        repo_leads_dir=world["rdir"], home=world["home"])
    assert ok is True and rec["lead"] == C and recorded(world) == C


def test_ensure_cli_exits_4_for_a_live_successor_behind_an_unfinished_hop(world, monkeypatch, capsys):
    px = Paseo({A: {"Archived": True}, C: {"Archived": False, "Status": "idle", "Labels": {}}})
    record(world)
    write_link(world["state"], world["home"], A, C, status="archive-unknown")
    base = _cli_world(monkeypatch, world, px)
    rc = lead_of.main([*base, "ensure", "secretspec-all", "--cwd", str(world["checkout"])])
    assert rc == lead_of.EXIT_LIVE == 4 and px.launches == []


def test_ensure_refuses_beside_a_live_unlabelled_rival_found_by_cwd(world):
    """`live_rivals_in_repo` also counts a live top-level agent whose cwd is the repo, with no lead label at all."""
    px = Paseo({A: {"Archived": True}, C: {"Archived": False, "Status": "idle", "Labels": {}, "Cwd": str(world["checkout"])}})
    record(world)
    out = px.ensure(world)
    assert out["status"] == "candidate" and C in out["message"] and px.launches == [] and recorded(world) == A


def test_ensure_with_no_record_still_refuses_beside_a_live_rival(world):
    px = Paseo({C: {"Archived": False, "Status": "idle", "Labels": {}, "Cwd": str(world["checkout"])}})
    out = px.ensure(world)
    assert out["status"] == "candidate" and px.launches == []


def test_ensure_fails_closed_when_a_handoff_hop_cannot_be_seen_or_read(world):
    px = Paseo({A: {"Archived": True}})  # C is unknown to Paseo: a hop we cannot see is no proof of death
    record(world)
    write_link(world["state"], world["home"], A, C, status="archive-unknown")
    with pytest.raises(lead_of.EnsureError, match="cannot prove"):
        px.ensure(world)
    px.agents[C] = {"Archived": True}
    (world["state"] / f"handoff-{C}.json").write_text("{")  # exists but unreadable
    with pytest.raises(lead_of.EnsureError, match="cannot prove"):
        px.ensure(world)
    assert px.launches == []


def test_a_truly_dead_lead_with_archived_successors_and_no_rival_still_gets_a_fresh_lead(world):
    px = Paseo({A: {"Archived": True}, C: {"Archived": True}})
    record(world)
    write_link(world["state"], world["home"], A, C, status="archive-unknown")
    out = px.ensure(world)
    assert out["status"] == "opened" and len(px.launches) == 1 and recorded(world) == out["lead"]


def test_ensure_shares_the_one_hop_walk_with_assess_repo_lead():
    src = Path(lead_of.__file__).read_text()
    assert src.count("handoff-{node}.json") == 1  # one hop walk, not a second copy in ensure


def test_help_says_exit_4_differs_per_subcommand(capsys):
    with pytest.raises(SystemExit):
        lead_of.main(["--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "MEANS OPPOSITE THINGS" in out and "HEALTHY" in out and "UNHEALTHY" in out


# --- review-bot triage fixes -------------------------------------------------------------------------------------------------


def test_ensure_reuses_single_list_agents_call(world):
    """A single `list_agents()` snapshot is reused across discovery and rival checks (a flaky second call cannot hide candidates)."""
    calls = []
    px = Paseo({A: {"Archived": True}, C: {"Archived": False, "Status": "idle", "Labels": {"ade.repo": "secretspec-all", "ade.box": "LEAD"}}})
    record(world)
    orig = px.list_agents

    def once():
        calls.append(1)
        if len(calls) > 1:
            raise OSError("second list_agents call failed")
        return orig()

    px.list_agents = once
    out = px.ensure(world)
    assert out["status"] == "candidate" and C in out["message"] and px.launches == [] and len(calls) == 1


def test_ensure_checks_live_candidates_before_replacing_closed_lead(world):
    """When the recorded lead is closed (Archived: false), a live labeled candidate stops `ensure` from opening a second lead."""
    px = Paseo({
        A: {"Archived": False, "Status": "closed", "Labels": {"ade.repo": "secretspec-all", "ade.box": "LEAD"}},
        C: {"Archived": False, "Status": "idle", "Labels": {"ade.repo": "secretspec-all", "ade.box": "LEAD"}},
    })
    record(world)
    out = px.ensure(world, dry_run=True)
    assert out["status"] == "candidate" and C in out["message"] and px.launches == []


def test_ensure_refuses_to_overwrite_record_for_another_paseo_home(world, tmp_path):
    px = Paseo({A: {"Archived": False, "Status": "idle"}})
    record(world)
    other_home = tmp_path / "other-paseo-home"
    other_home.mkdir()
    with pytest.raises(lead_of.EnsureError, match="another Paseo home.*--repo-leads-dir"):
        lead_of.ensure_repo_lead(
            "secretspec-all",
            inspect=px.inspect,
            list_agents=px.list_agents,
            list_workspaces=lambda: [],
            plan=px.plan,
            launch=px.launch,
            cwd=str(world["checkout"]),
            state_dir=world["state"],
            repo_leads_dir=world["rdir"],
            home=other_home,
            ws_state_dir=world["ws"],
            env=world["env"],
        )
    assert px.launches == [] and recorded(world) == A


def test_ensure_checks_recorded_id_authority_after_succession(world, monkeypatch):
    """Record names A -> completed handoff to archived B; broker holds A (remote owner) with no mapping for B or lead_<repo>."""
    px = Paseo({A: {"Archived": True}, B: {"Archived": True}})
    record(world, lead=A)
    write_link(world["state"], world["home"], A, B, status="archived")
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    out = px.ensure(world)
    assert out["status"] == "enrolled" and OWNER_REMOTE in out["message"] and px.launches == []


def test_ensure_handles_draining_and_retired_coordination_errors_cleanly(world, monkeypatch, capsys):
    """Draining role raises ROLE_NOT_ACTIVE in active-only `effective_lead`; `ensure` falls back to `message_owner` (exit 4) or EnsureError (exit 1)."""
    class CoordinationError(ValueError):
        pass

    px = Paseo({A: {"Archived": True}})
    record(world)
    monkeypatch.setattr(lead_of.succ, "effective_lead", lambda *a, **k: (_ for _ in ()).throw(CoordinationError("ROLE_NOT_ACTIVE")))
    _coord_fake(monkeypatch, {A: OWNER_REMOTE})
    base = _cli_world(monkeypatch, world, px)
    rc = lead_of.main([*base, "ensure", "secretspec-all", "--cwd", str(world["checkout"]), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == lead_of.EXIT_LIVE and payload["status"] == "enrolled" and px.launches == []

    _coord_fake(monkeypatch, error=CoordinationError("ROLE_RETIRED"))
    rc2 = lead_of.main([*base, "ensure", "secretspec-all", "--cwd", str(world["checkout"])])
    assert rc2 == lead_of.EXIT_NOT_FOUND and "ROLE_RETIRED" in capsys.readouterr().err and px.launches == []


def test_cli_list_check_follows_succession_before_advertising_ensure(world, monkeypatch, capsys):
    """Record names archived A with completed handoff to live C: `list --check` reports live effective lead and omits `ensure`."""
    px = Paseo({A: {"Archived": True}, C: {"Archived": False, "Status": "idle"}})
    record(world, lead=A)
    write_link(world["state"], world["home"], A, C, status="archived")
    base = _cli_world(monkeypatch, world, px)
    rc = lead_of.main([*base, "list", "--check", "--json"])
    rows = json.loads(capsys.readouterr().out)
    assert rc == lead_of.EXIT_OK and len(rows) == 1
    assert rows[0]["lead"] == A and rows[0]["effective_lead"] == C
    assert rows[0]["state"] == "live" and "ensure_command" not in rows[0]


def test_registered_repo_uses_profile_and_model_override(tmp_path):
    root, home = _config_root(tmp_path, LAUNCH_BODY + 'hosts = ["vps-hub"]\n')
    (root / "config/lead-profiles.toml").write_text(
        '[lead_profiles]\npilot = {model = "anthropic:other-model"}\n',
    )
    env = {"HOME": str(home)}
    flags = lead_of.plan_lead_launch("pilot", cwd="/c", lead_hint=A, env=env, root=root, home=home)
    assert flags[:2] == ["--provider", "hermes-pilot/anthropic:other-model"]
    flags = lead_of.plan_lead_launch("another", cwd="/c", lead_hint=A, env=env, root=root, home=home)
    assert flags[:2] == ["--provider", "hermes/m"]
    lead_of.check_hermes_host("Hermes-Pilot", "VPS-Hub.example.net", env=env, root=root, home=home)
    with pytest.raises(lead_of.EnsureError, match="target host 'mac' refused"):
        lead_of.check_hermes_host("Hermes-Pilot", "mac", env=env, root=root, home=home)


@pytest.mark.parametrize("repo", ["djbclark-ade", "paseo", "site-djbclark"])
def test_shipped_profile_inherits_lead_model(tmp_path, repo):
    flags = lead_of.plan_lead_launch(repo, cwd="/c", lead_hint=A, env={"HOME": str(tmp_path)})
    assert flags[:2] == ["--provider", f"hermes-{repo}/anthropic:claude-opus-5-5"]
    assert "--mode" not in flags


# Current-tense docs must name the Hermes host through `[lead_launch].hosts`, never hardcode the pre-migration
# host (2026-12-19 bigmac -> vps-hub migration, #1655). Dated research snapshots and history are exempt.
_CURRENT_HERMES_DOCS = (
    "AGENTS.md",
    "agents/README.md",
    "docs/archived-send-guard.md",
    "docs/hermes-lead-profiles.md",
    "docs/mcp-servers.md",
    "docs/model-routing.md",
    "skills/self-handoff/SKILL.md",
)
_STALE_HERMES_HOST_CLAIM = re.compile(r"Hermes runs on `?bigmac|runs on the Hermes host \(`bigmac`\)", re.IGNORECASE)


@pytest.mark.parametrize("rel", _CURRENT_HERMES_DOCS)
def test_current_docs_do_not_hardcode_the_old_hermes_host(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    assert not _STALE_HERMES_HOST_CLAIM.search(text), f"{rel} still says Hermes runs on bigmac"
