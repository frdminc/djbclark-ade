"""A repo-lead record whose lead is dead is replaced by `finish` and reported by `ade-lead-of check` (2026-12-05).

The anti-clobber guard of `advance_repo_lead` stays for live leads: only a lead that is `Archived: true` with no live
successor, proven from Paseo at finish time, may be replaced, and only for a finishing chain that identifies as a lead
of the same repo. Everything here is mocked: no live agent, no live state directory."""
from __future__ import annotations

import json
from datetime import datetime, timezone
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))
import ade_lead_of as lead_of  # noqa: E402
import ade_self_session as ss  # noqa: E402
from test_ade_lead_succession import write_link  # noqa: E402
from test_self_session import Native, PRED, SUCC, WS  # noqa: E402

DEAD = "dddddddd-2222-4222-8222-222222222222"
HEIR = "eeeeeeee-3333-4333-8333-333333333333"
RIVAL = "ffffffff-4444-4444-8444-444444444444"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    monkeypatch.setenv("ADE_SUPERVISOR_STATE_DIR", str(tmp_path / "supervisor"))
    monkeypatch.setenv("ADE_NET_RESUME_PLIST", str(tmp_path / "LaunchAgents" / "x.plist"))
    monkeypatch.setenv("ROUTE_AGENT_AIUSE", "off")
    monkeypatch.setenv("ROUTE_AGENT_PASEO", "off")
    monkeypatch.setenv("AIUSE_SNAPSHOT", str(tmp_path / "no-aiuse.json"))
    monkeypatch.delenv("ROUTE_AGENT_AIUSE_JSON", raising=False)
    monkeypatch.delenv("ROUTE_AGENT_PASEO_USAGE_JSON", raising=False)


class LabelledNative(Native):
    """An `agent ls -g --background` after the archive answers `ls_rows` (rows with labels) when set; the rest is the shared stub."""

    def __init__(self, root):
        super().__init__(root)
        self.ls_rows = None
        self.ls_error = False

    def __call__(self, argv, **kwargs):
        if len(argv) == 8 and argv[4:8] == ["agent", "ls", "-g", "--background"]:
            # finish's own listing check runs before the archive; the failure and the rows apply from then on
            archived = self.rows[PRED]["Archived"]
            if self.ls_error and archived:
                return subprocess.CompletedProcess(argv, 1, "", "boom")
            self.background_listings = getattr(self, "background_listings", 0) + 1
            if self.ls_rows is not None:
                rows = [{"id": PRED}, *self.ls_rows]
                return subprocess.CompletedProcess(argv, 0, json.dumps(rows), "")
        return super().__call__(argv, **kwargs)


def agent_row(agent, *, archived, cwd, **extra):
    return {"Id": agent, "Provider": "claude", "Model": "sonnet", "Status": "idle", "Archived": archived,
            "PendingPermissions": [], "Cwd": str(cwd), "Mode": "bypassPermissions", "ParentAgentId": None, **extra}


def finish_chain(tmp_path, *, dead_row="archived", tweak=None, repo="paseo", write_record=True, edit_record=None):
    """Chain PRED -> SUCC in repo `repo` (cwd named like it) finishes while repo-leads/<repo>.json names DEAD."""
    repo_dir = tmp_path / repo
    repo_dir.mkdir()
    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir(exist_ok=True)
    if write_record:
        lead_of.write_repo_lead(repo, DEAD, source="finish", state_dir=state, home=home)
    env = {"PASEO_AGENT_ID": PRED, "PASEO_AGENT_CWD": str(repo_dir), "PASEO_WORKSPACE_ID": WS,
           "PASEO_HOME": str(home), "ADE_WORKER_RUN_STATE": str(tmp_path / "ws-state")}
    native = LabelledNative(repo_dir)
    if dead_row == "archived":
        native.rows[DEAD] = agent_row(DEAD, archived=True, cwd=repo_dir)
    elif dead_row == "live":
        native.rows[DEAD] = agent_row(DEAD, archived=False, cwd=repo_dir)
    # dead_row == "absent": Paseo answers nothing for it
    service = ss.Service(
        state, home, env=env, runner=native,
        planner=lambda p, c, **k: {"status": "ready", "provider": "claude", "mode_id": "bypassPermissions",
                                   "provider_options": {}},
        verifier=lambda plan, row: {"ok": row["Mode"] == plan["mode_id"], "reason": "readback"},
        clock=native.clock, sleep=native.clock.sleep,
    )
    cp = tmp_path / "brief.md"
    cp.write_text(f"---\nrepo: {repo}\n---\nContinue.\n")
    record = service.handoff(cp, quiesced=True)
    rec_path = Path(record["record"])
    service.env["PASEO_AGENT_ID"] = SUCC
    ack = tmp_path / "ack.json"
    ack.write_text(json.dumps({"token": record["token"], "checkpoint_sha256": record["checkpoint_sha256"],
                               "head": record["head"], "next_action": "go"}))
    service.accept(rec_path, ack)
    native.rows[PRED]["Status"] = "idle"
    if tweak:
        tweak(native, repo_dir)
    if edit_record:
        edit_record(rec_path)
    finished = service.finish(rec_path, stable=0, timeout=0, poll=0.5)
    return service, native, rec_path, finished, state, home


def stored(state, home, repo="paseo"):
    return lead_of.read_repo_lead(repo, state_dir=state, home=home)


def test_dead_lead_is_replaced_by_finish_and_recorded(tmp_path):
    service, native, rec_path, finished, state, home = finish_chain(tmp_path)
    assert finished["repo_lead"] == {"status": "recorded", "repo": "paseo", "lead": SUCC,
                                     "source": "finish-stale-takeover", "replaced": DEAD}
    rec = stored(state, home)
    assert rec["lead"] == SUCC and rec["source"] == "finish-stale-takeover" and rec["replaced_lead"] == DEAD
    assert stat.S_IMODE(lead_of.repo_record_path("paseo", state_dir=state).stat().st_mode) == 0o600
    # an idempotent re-run of finish keeps the takeover on the record
    again = service.finish(rec_path, stable=0, timeout=0, poll=0.5)
    assert again["repo_lead"]["replaced"] == DEAD and again["repo_lead"]["source"] == "finish-stale-takeover"


def test_live_recorded_lead_is_never_clobbered(tmp_path):
    _, _, _, finished, state, home = finish_chain(tmp_path, dead_row="live")
    assert finished["repo_lead"] == {"status": "skipped-not-repo-lead", "repo": "paseo", "lead": DEAD}
    assert stored(state, home)["lead"] == DEAD


def test_archived_lead_with_live_successor_is_not_clobbered(tmp_path):
    def tweak(native, repo_dir):
        native.rows[HEIR] = agent_row(HEIR, archived=False, cwd=repo_dir)

    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir()
    write_link(state, home, DEAD, HEIR)  # DEAD handed off to HEIR, which is live
    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"] == {"status": "skipped-not-repo-lead", "repo": "paseo", "lead": DEAD}
    assert stored(state, home)["lead"] == DEAD
    # and the lookup resolves the record to the live successor, as before
    res = lead_of.resolve_repo_lead(
        "paseo", inspect=lambda a: {"Id": a, "Archived": a == DEAD}, list_agents=lambda: [],
        state_dir=state, home=home)
    assert res["lead"] == HEIR and res["verified"] is True


def test_unreadable_paseo_state_for_recorded_lead_fails_closed(tmp_path):
    _, _, _, finished, state, home = finish_chain(tmp_path, dead_row="absent")
    assert finished["repo_lead"] == {"status": "skipped-not-repo-lead", "repo": "paseo", "lead": DEAD}
    assert stored(state, home)["lead"] == DEAD


def test_worker_successor_does_not_take_over(tmp_path):
    def tweak(native, repo_dir):
        native.rows[SUCC]["Labels"] = {"ade.lead": RIVAL}

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert stored(state, home)["lead"] == DEAD


def test_worker_predecessor_does_not_take_over(tmp_path):
    def tweak(native, repo_dir):
        native.rows[PRED]["Labels"] = {"ade.box": "WORKER"}

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert stored(state, home)["lead"] == DEAD


def test_successor_whose_cwd_is_another_repo_does_not_take_over(tmp_path):
    def tweak(native, repo_dir):
        native.rows[SUCC]["Labels"] = {"ade.repo": "elsewhere"}

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert stored(state, home)["lead"] == DEAD


def test_another_live_lead_candidate_blocks_takeover(tmp_path):
    def tweak(native, repo_dir):
        native.ls_rows = [{"id": RIVAL, "labels": {"ade.repo": "paseo", "ade.box": "LEAD", "ade.chain": RIVAL},
                           "cwd": str(repo_dir), "status": "idle"}]

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert stored(state, home)["lead"] == DEAD


def test_unlabelled_live_lead_of_the_repo_blocks_takeover(tmp_path):
    """M1 (2026-12-05): a fresh lead that never handed off has no lead label, no chain and no registered window."""
    def tweak(native, repo_dir):
        native.ls_rows = [{"id": RIVAL, "labels": {}, "cwd": str(repo_dir), "background": False}]

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"] == {"status": "skipped-not-repo-lead", "repo": "paseo", "lead": DEAD}
    assert stored(state, home)["lead"] == DEAD


def test_takeover_listing_asks_for_background_agents(tmp_path):
    """N1 (2026-12-05): a plain `agent ls -g` hides background agents, so a background lead of the repo went unseen."""
    def tweak(native, repo_dir):
        native.ls_rows = [{"id": RIVAL, "labels": {}, "cwd": str(repo_dir), "background": True}]

    _, native, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert native.background_listings  # the rival is visible only through the `--background` listing (LabelledNative)
    assert finished["repo_lead"] == {"status": "skipped-not-repo-lead", "repo": "paseo", "lead": DEAD}
    assert stored(state, home)["lead"] == DEAD


def test_link_never_takes_over_a_stale_record(tmp_path):
    """L3 residual: only `finish` may replace a dead lead (source == 'finish'); `link` of an unrelated pair keeps it."""
    repo_dir = tmp_path / "paseo"
    repo_dir.mkdir()
    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("paseo", DEAD, source="finish", state_dir=state, home=home)
    native = Native(repo_dir)
    native.rows[DEAD] = agent_row(DEAD, archived=True, cwd=repo_dir)
    native.rows[PRED] = agent_row(PRED, archived=True, cwd=repo_dir)
    native.rows[SUCC] = agent_row(SUCC, archived=False, cwd=repo_dir)
    service = ss.Service(state, home, env={"PASEO_HOME": str(home)}, runner=native)
    rec = service.link(PRED, SUCC, operator_attested=True, reason="test")
    assert rec["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert "replaced" not in rec["repo_lead"]
    assert stored(state, home)["lead"] == DEAD


def test_unlabelled_rows_that_are_not_rivals_do_not_block_takeover(tmp_path):
    """Workers, archived rows and agents of another repo are not rivals (the fix must not freeze every takeover)."""
    def tweak(native, repo_dir):
        native.ls_rows = [
            {"id": RIVAL, "labels": {"ade.lead": SUCC}, "cwd": str(repo_dir)},                 # a worker
            {"id": HEIR, "labels": {}, "cwd": str(repo_dir), "archived": True},                # archived
            {"id": "99999999-9999-4999-8999-999999999999", "labels": {}, "cwd": str(tmp_path)},  # another place
        ]

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "recorded" and finished["repo_lead"]["replaced"] == DEAD


def test_live_rivals_in_repo_unit(tmp_path):
    repo = tmp_path / "paseo"
    repo.mkdir()
    rows = [
        {"id": RIVAL, "labels": {}, "cwd": str(repo)},
        {"id": HEIR, "labels": {"ade.repo": "paseo"}, "cwd": str(tmp_path)},
        {"id": DEAD, "labels": {"ade.repo": "paseo"}, "Archived": True},
        {"id": SUCC, "labels": {"ade.repo": "other"}, "cwd": str(repo)},                       # label beats cwd
        {"id": PRED, "labels": {"ade.repo": "paseo"}, "background": True},                    # background still counts
        {"id": "88888888-8888-4888-8888-888888888888", "labels": {"ade.box": "WORKER", "ade.repo": "paseo"}},
    ]
    assert lead_of.live_rivals_in_repo("paseo", rows) == [RIVAL, HEIR, PRED]
    assert lead_of.live_rivals_in_repo("paseo", rows, exclude={RIVAL, PRED}) == [HEIR]
    assert lead_of.live_rivals_in_repo("paseo", None) == []


def test_agent_listing_failure_blocks_takeover(tmp_path):
    def tweak(native, repo_dir):
        native.ls_error = True

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert stored(state, home)["lead"] == DEAD


def test_takeover_is_compare_and_swap_under_the_lock(tmp_path):
    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir()
    lead_of.write_repo_lead("paseo", RIVAL, source="manual", state_dir=state, home=home)
    # the dead lead the caller proved is no longer what the record names: nothing is written
    updated, existing = lead_of.advance_repo_lead("paseo", SUCC, predecessor=PRED, source="finish-stale-takeover",
                                                  takeover_of=DEAD, state_dir=state, home=home)
    assert updated is False and existing["lead"] == RIVAL
    updated, written = lead_of.advance_repo_lead("paseo", SUCC, predecessor=PRED, source="finish-stale-takeover",
                                                 takeover_of=RIVAL, state_dir=state, home=home)
    assert updated is True and written["replaced_lead"] == RIVAL
    with pytest.raises(ValueError):
        lead_of.advance_repo_lead("paseo", SUCC, takeover_of="not-a-uuid", state_dir=state, home=home)


# ---- detection -------------------------------------------------------------------------------------------------


def inspect_of(agents):
    def inspect(ident):
        if ident not in agents:
            raise LookupError(ident)
        return dict(agents[ident])
    return inspect


def rec_for(tmp_path, lead):
    state, home = tmp_path / "state", tmp_path / "paseo-home"
    home.mkdir(exist_ok=True)
    return state, home, lead_of.write_repo_lead("myrepo", lead, source="finish", state_dir=state, home=home)


def test_assess_classes(tmp_path):
    state, home, rec = rec_for(tmp_path, DEAD)
    assess = lambda agents: lead_of.assess_repo_lead(rec, inspect=inspect_of(agents), state_dir=state, home=home)  # noqa: E731
    assert assess({DEAD: {"Archived": True}})["state"] == "stale"
    assert assess({DEAD: {"Archived": False}})["state"] == "live"
    assert assess({})["state"] == "missing"
    assert assess({DEAD: {"Name": "no flag"}})["state"] == "unknown"

    def boom(_):
        raise OSError("daemon offline")
    assert lead_of.assess_repo_lead(rec, inspect=boom, state_dir=state, home=home)["state"] == "unknown"
    # archived with a live acknowledged successor: live; with an unverifiable one: not stale
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    write_link(state, home, DEAD, HEIR, status="acknowledged", acknowledged_at=now)
    assert assess({DEAD: {"Archived": True}, HEIR: {"Archived": False}})["state"] == "live"
    assert assess({DEAD: {"Archived": True}})["state"] == "unknown"
    assert assess({DEAD: {"Archived": True}, HEIR: {"Archived": True}})["state"] == "stale"


def test_check_cli_classes_exit_codes_and_remedy(tmp_path, monkeypatch, capsys):
    state, home, _ = rec_for(tmp_path, DEAD)
    lead_of.write_repo_lead("fine", HEIR, source="finish", state_dir=state, home=home)
    agents = {DEAD: {"Id": DEAD, "Archived": True}, HEIR: {"Id": HEIR, "Archived": False}}
    live_row = {"id": RIVAL, "labels": {"ade.repo": "myrepo", "ade.box": "LEAD", "ade.chain": RIVAL},
                "cwd": str(tmp_path), "status": "idle"}
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: inspect_of(agents))
    monkeypatch.setattr(lead_of, "paseo_list_agents_fn", lambda *a, **k: (lambda: [live_row]))
    monkeypatch.setattr(lead_of, "paseo_list_workspaces_fn", lambda *a, **k: (lambda: []))
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(tmp_path / "ws-state"))
    base = ["--state-dir", str(state), "--paseo-home", str(home)]

    assert lead_of.main([*base, "check", "--json"]) == lead_of.EXIT_STALE == 4
    rows = {r["repo"]: r for r in json.loads(capsys.readouterr().out)}
    assert rows["fine"]["state"] == "live" and "remedy" not in rows["fine"]
    assert rows["myrepo"]["state"] == "stale"
    assert rows["myrepo"]["remedy"] == (f"ade-self-session link --predecessor {DEAD} --successor {RIVAL} "
                                        "--operator-attested --repo myrepo")
    assert lead_of.main([*base, "check", "fine"]) == lead_of.EXIT_OK
    assert "fine: live" in capsys.readouterr().out
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: (lambda _i: (_ for _ in ()).throw(OSError("down"))))
    assert lead_of.main([*base, "check", "myrepo"]) == lead_of.EXIT_UNVERIFIED
    assert lead_of.main([*base, "check", "bad name"]) == lead_of.EXIT_USAGE


def test_check_notify_pings_once_per_stale_record_and_resets_on_recovery(tmp_path, monkeypatch, capsys):
    state, home, _ = rec_for(tmp_path, DEAD)
    ping = tmp_path / "hermes-ping"
    log = tmp_path / "pings.log"
    ping.write_text(f"#!/bin/sh\necho \"$1\" >> {log}\n")
    ping.chmod(0o755)
    agents = {DEAD: {"Id": DEAD, "Archived": True}}
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: inspect_of(agents))
    live_row = {"id": RIVAL, "labels": {"ade.repo": "myrepo", "ade.box": "LEAD", "ade.chain": RIVAL},
                "cwd": str(tmp_path), "status": "idle"}
    other_row = {**live_row, "id": HEIR, "labels": {"ade.repo": "other", "ade.box": "LEAD", "ade.chain": HEIR}}
    monkeypatch.setattr(lead_of, "paseo_list_agents_fn", lambda *a, **k: (lambda: [live_row, other_row]))
    monkeypatch.setattr(lead_of, "paseo_list_workspaces_fn", lambda *a, **k: (lambda: []))
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(tmp_path / "ws-state"))
    args = ["--state-dir", str(state), "--paseo-home", str(home), "check", "--notify", "--hermes-ping", str(ping)]

    assert lead_of.main([*args, "--dry-run"]) == 0 and not log.exists()
    assert not (state / "repo-lead-stale-notices.json").exists()
    assert lead_of.main(args) == 0
    assert len(log.read_text().splitlines()) == 1 and DEAD in log.read_text()
    assert lead_of.main(args) == 0 and len(log.read_text().splitlines()) == 1  # same stale record: silent
    agents[DEAD]["Archived"] = False  # recovers: ledger entry dropped
    assert lead_of.main(args) == 0
    agents[DEAD]["Archived"] = True
    assert lead_of.main(args) == 0 and len(log.read_text().splitlines()) == 2  # recurrence pings again
    ping.write_text("#!/bin/sh\nexit 3\n")
    lead_of.write_repo_lead("other", DEAD, source="finish", state_dir=state, home=home)
    assert lead_of.main(args) == lead_of.EXIT_NOT_FOUND  # a failed ping is reported, not recorded
    capsys.readouterr()
