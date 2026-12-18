"""Hardening cases from the adversary review of the stale repo-lead change (2026-12-05)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))
import ade_lead_of as lead_of  # noqa: E402
from test_ade_lead_succession import write_link  # noqa: E402
from test_repo_lead_stale import (  # noqa: E402,F401
    DEAD, HEIR, PRED, SUCC, finish_chain, inspect_of, isolated, rec_for, stored,
)


def test_retired_predecessor_stamp_does_not_block_takeover(tmp_path):
    """`finish` stamps ade.retired on the predecessor; a re-run must still be able to take over."""
    def tweak(native, repo_dir):
        native.rows[PRED]["Labels"] = {"ade.retired": "1"}

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "recorded" and finished["repo_lead"]["replaced"] == DEAD


def test_predecessor_in_another_repo_does_not_take_over(tmp_path):
    def tweak(native, repo_dir):
        native.rows[PRED]["Labels"] = {"ade.repo": "elsewhere"}

    _, _, _, finished, state, home = finish_chain(tmp_path, tweak=tweak)
    assert finished["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert stored(state, home)["lead"] == DEAD


def test_live_agent_behind_an_unfinished_or_stale_handoff_record_keeps_the_record(tmp_path):
    """Records the succession readers ignore (archive-unknown without a reason, an old `acknowledged`) still hide a live lead."""
    state, home, rec = rec_for(tmp_path, DEAD)
    agents = {DEAD: {"Archived": True}, HEIR: {"Archived": False}}

    def assess():
        return lead_of.assess_repo_lead(rec, inspect=inspect_of(agents), state_dir=state, home=home)

    write_link(state, home, DEAD, HEIR, status="archive-unknown")  # crash between archive and the `archived` save
    assert assess()["state"] == "live"
    write_link(state, home, DEAD, HEIR, status="acknowledged", acknowledged_at="2020-01-01T00:00:00Z")
    assert assess()["state"] == "live"
    # two hops: DEAD -> MID (archived, handed off) -> HEIR (live)
    mid = "99999999-9999-4999-8999-999999999999"
    write_link(state, home, DEAD, mid, status="archive-unknown")
    write_link(state, home, mid, HEIR)
    agents[mid] = {"Archived": True}
    assert assess()["state"] == "live"
    agents[HEIR] = {"Archived": True}
    assert assess()["state"] == "stale"
    del agents[HEIR]  # a hop Paseo cannot show is no proof of death
    assert assess()["state"] == "unknown"
    # a record that exists but cannot be read is no proof either
    agents[HEIR] = {"Archived": True}
    unreadable = state / f"handoff-{HEIR}.json"
    unreadable.write_text("{")
    assert assess()["state"] == "unknown"


def test_archived_successor_does_not_take_over(tmp_path):
    """`finish` refuses an archived successor earlier, so the guard itself is asserted on a finished chain."""
    service, native, rec_path, finished, state, home = finish_chain(tmp_path)
    assert finished["repo_lead"]["status"] == "recorded"
    record = json.loads(rec_path.read_text())
    existing = {"lead": DEAD}
    assert service.stale_repo_lead_to_replace("paseo", record, existing) == DEAD
    native.rows[SUCC]["Archived"] = True
    assert service.stale_repo_lead_to_replace("paseo", record, existing) is None


def test_record_without_a_chain_identity_does_not_take_over(tmp_path):
    def edit(rec_path):
        rec = json.loads(rec_path.read_text())
        rec["identity"]["labels"].pop("ade.chain", None)
        rec_path.write_text(json.dumps(rec))

    _, _, _, finished, state, home = finish_chain(tmp_path, edit_record=edit)
    assert finished["repo_lead"]["status"] == "skipped-not-repo-lead"
    assert stored(state, home)["lead"] == DEAD


def test_handoff_hop_of_another_home_or_without_archived_flag(tmp_path):
    state, home, rec = rec_for(tmp_path, DEAD)
    agents = {DEAD: {"Archived": True}, HEIR: {"Archived": True}}
    assess = lambda: lead_of.assess_repo_lead(rec, inspect=inspect_of(agents), state_dir=state, home=home)  # noqa: E731
    other = tmp_path / "other-home"
    other.mkdir()
    write_link(state, other, DEAD, HEIR)  # a record of another PASEO_HOME is not this home's hop
    agents[HEIR] = {"Archived": False}
    assert assess()["state"] == "stale"
    write_link(state, home, DEAD, HEIR)
    agents[HEIR] = {"Name": "no flag"}
    assert assess()["state"] == "unknown"


def stale_rows(*repos, state="stale", lead=DEAD, candidates=True):
    return [{"repo": r, "recorded": lead, "state": state, "remedy": "ade-self-session link ...",
             "candidates": [{"id": HEIR}] if candidates else []} for r in repos]


def fake_ping(tmp_path, exit_code=0):
    ping, log = tmp_path / "hermes-ping", tmp_path / "pings.log"
    ping.write_text(f"#!/bin/sh\necho \"$1\" >> {log}\nexit {exit_code}\n")
    ping.chmod(0o755)
    return ping, log


def count(log):
    return len(log.read_text().splitlines()) if log.exists() else 0


def test_notice_ledger_survives_outage_and_partial_runs_and_caps_pings(tmp_path):
    ledger = tmp_path / "ledger.json"
    ping, log = fake_ping(tmp_path)

    def run(rows, **kw):
        return lead_of._notify_stale(rows, ledger=ledger, hermes_ping=ping, dry_run=False, **kw)

    run(stale_rows("a", "b"))
    assert count(log) == 2
    run(stale_rows("a", state="unknown"), full_run=True)  # outage on `a`; `b` has no row but only a full run... see below
    run(stale_rows("a", "b"), full_run=True)
    # an unknown row never clears `a`; `b` had no row in the outage run, so a full run dropped it and it pings again
    assert count(log) == 3
    run(stale_rows("a", state="live"))  # a positive live row clears only `a`
    run(stale_rows("a"))
    assert count(log) == 4
    run([], full_run=True)  # both records gone
    assert json.loads(ledger.read_text()) == {}
    events = run(stale_rows("r1", "r2", "r3", "r4", "r5"))
    assert count(log) == 4 + lead_of.NOTIFY_MAX_PINGS
    assert any("ping cap" in e for e in events)
    assert len(json.loads(ledger.read_text())) == lead_of.NOTIFY_MAX_PINGS  # written per delivered ping


def test_partial_run_never_clears_other_repos(tmp_path):
    ledger = tmp_path / "ledger.json"
    ping, log = fake_ping(tmp_path)
    lead_of._notify_stale(stale_rows("a", "b"), ledger=ledger, hermes_ping=ping, dry_run=False)
    lead_of._notify_stale(stale_rows("a", state="unknown"), ledger=ledger, hermes_ping=ping, dry_run=False)  # not full
    lead_of._notify_stale(stale_rows("a", "b"), ledger=ledger, hermes_ping=ping, dry_run=False)
    assert count(log) == 2


def test_notice_ledger_tolerates_a_malformed_or_symlinked_file(tmp_path):
    ledger = tmp_path / "ledger.json"
    ping, log = fake_ping(tmp_path)
    ledger.write_text(json.dumps({"a": "not-a-dict", "b": {"lead": DEAD}}))
    ledger.chmod(0o600)
    lead_of._notify_stale(stale_rows("a", "b"), ledger=ledger, hermes_ping=ping, dry_run=False)
    assert count(log) == 1  # `b` already notified, `a`'s junk entry ignored
    ledger.unlink()
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text(json.dumps({"a": {"lead": DEAD}}))
    elsewhere.chmod(0o600)
    ledger.symlink_to(elsewhere)
    # a symlink is never followed, and a ledger that cannot be written pings nothing (it would repeat every run)
    events = lead_of._notify_stale(stale_rows("c"), ledger=ledger, hermes_ping=ping, dry_run=False)
    assert count(log) == 1 and any("notice ledger not written" in e for e in events)
    assert json.loads(elsewhere.read_text()) == {"a": {"lead": DEAD}}


def test_unwritable_ledger_fails_the_run_instead_of_repeating_pings(tmp_path, monkeypatch):
    """L2 (2026-12-05): an unwritable ledger exits nonzero and pings nothing, run after run."""
    state, home, _ = rec_for(tmp_path, DEAD)
    ping, log = fake_ping(tmp_path)
    live_row = {"id": HEIR, "labels": {"ade.repo": "myrepo", "ade.box": "LEAD", "ade.chain": HEIR},
                "cwd": str(tmp_path), "status": "idle"}
    monkeypatch.setattr(lead_of, "paseo_inspect_fn", lambda *a, **k: inspect_of({DEAD: {"Id": DEAD, "Archived": True}}))
    monkeypatch.setattr(lead_of, "paseo_list_agents_fn", lambda *a, **k: (lambda: [live_row]))
    monkeypatch.setattr(lead_of, "paseo_list_workspaces_fn", lambda *a, **k: (lambda: []))
    monkeypatch.setenv("ADE_WORKER_RUN_STATE", str(tmp_path / "ws-state"))
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text("{}")
    elsewhere.chmod(0o600)
    state.mkdir(parents=True, exist_ok=True)
    (state / "repo-lead-stale-notices.json").symlink_to(elsewhere)
    args = ["--state-dir", str(state), "--paseo-home", str(home), "check", "--notify", "--hermes-ping", str(ping)]
    for _ in range(2):
        assert lead_of.main(args) == lead_of.EXIT_NOT_FOUND
    assert count(log) == 0


# ---- what is worth a ping (adversary M2, 2026-12-05) --------------------------------------------------------------


def test_notify_pings_only_a_stale_record_with_a_live_lead(tmp_path):
    ledger = tmp_path / "ledger.json"
    ping, log = fake_ping(tmp_path)
    rows = [
        *stale_rows("idle-repo", candidates=False),      # last lead archived itself: normal lifecycle
        *stale_rows("remote-role", state="missing"),     # Paseo cannot resolve the lead (another host): not stale
        *stale_rows("unclear", state="unknown"),
        *stale_rows("real"),                              # archived lead, a live lead exists that the record does not name
    ]
    events = lead_of._notify_stale(rows, ledger=ledger, hermes_ping=ping, dry_run=False)
    assert count(log) == 1 and events == ["pinged: real"] and "real" in log.read_text()
    assert list(json.loads(ledger.read_text())) == ["real"]
    lead_of._notify_stale(rows, ledger=ledger, hermes_ping=ping, dry_run=False)
    assert count(log) == 1  # one stale record pings once
    dry = lead_of._notify_stale([*stale_rows("idle-repo", candidates=False), *stale_rows("fresh")], ledger=tmp_path / "l2.json",
                                hermes_ping=ping, dry_run=True)
    assert [e for e in dry if e.startswith("dry-run")] == [e for e in dry if "fresh" in e] and len(dry) == 1


def test_unarchived_recorded_lead_behind_an_archived_succession_end_is_not_stale(tmp_path):
    """PR 1315 codex thread: DEAD handed off to HEIR (archived); DEAD itself was unarchived since: it is live, never stale."""
    state, home, rec = rec_for(tmp_path, DEAD)
    write_link(state, home, DEAD, HEIR)
    agents = {DEAD: {"Archived": True}, HEIR: {"Archived": True}}

    def assess():
        return lead_of.assess_repo_lead(rec, inspect=inspect_of(agents), state_dir=state, home=home)

    verdict = assess()
    assert verdict["state"] == "stale" and verdict["resolved"] == HEIR
    agents[DEAD] = {"Archived": False}
    assert assess()["state"] == "live"
    agents[DEAD] = {"Name": "no flag"}
    assert assess()["state"] == "unknown"
    del agents[DEAD]  # Paseo cannot show the recorded lead: no proof of death
    assert assess()["state"] == "unknown"


def test_unresolvable_home_of_a_handoff_hop_is_unverifiable_not_skipped(tmp_path):
    """PR 1315 bugbot thread: a readable hop whose `home` cannot be resolved hides a possibly live successor."""
    state, home, rec = rec_for(tmp_path, DEAD)
    write_link(state, home, DEAD, HEIR, status="archive-unknown", home="bad\x00home")
    agents = {DEAD: {"Archived": True}, HEIR: {"Archived": False}}
    verdict = lead_of.assess_repo_lead(rec, inspect=inspect_of(agents), state_dir=state, home=home)
    assert verdict["state"] == "unknown" and "unresolvable home" in verdict["reason"]
    # a hop that names another, resolvable home is still ignored
    write_link(state, home, DEAD, HEIR, status="archive-unknown", home=str(tmp_path / "other-home"))
    assert lead_of.assess_repo_lead(rec, inspect=inspect_of(agents), state_dir=state, home=home)["state"] == "stale"


def test_stale_remedy_names_a_predecessor_link_can_still_use(tmp_path):
    """PR 1315 bugbot thread: the succession end may already own an unfinished handoff record, which `link` refuses."""
    state, home, rec = rec_for(tmp_path, DEAD)
    write_link(state, home, DEAD, HEIR, status="archive-unknown")  # ignored by the succession readers: resolved stays DEAD
    agents = {DEAD: {"Archived": True}, HEIR: {"Archived": True}}
    rows = lead_of.check_repo_leads(inspect=inspect_of(agents), list_agents=lambda: [], state_dir=state, home=home)
    assert len(rows) == 1 and rows[0]["state"] == "stale" and rows[0]["resolved"] == DEAD
    assert f"--predecessor {HEIR} " in rows[0]["remedy"] and f"--predecessor {DEAD} " not in rows[0]["remedy"]
    # a succession end with no record of its own is still the predecessor named
    (state / f"handoff-{DEAD}.json").unlink()
    rows = lead_of.check_repo_leads(inspect=inspect_of(agents), list_agents=lambda: [], state_dir=state, home=home)
    assert f"--predecessor {DEAD} " in rows[0]["remedy"]


def test_idempotent_finish_rerun_keeps_the_takeover_on_the_repo_lead_record(tmp_path):
    """PR 1315 bugbot thread: the re-run used to rewrite repo-leads/<repo>.json as plain `finish` without `replaced_lead`."""
    service, native, rec_path, finished, state, home = finish_chain(tmp_path)
    assert stored(state, home)["source"] == "finish-stale-takeover"
    service.finish(rec_path, stable=0, timeout=0, poll=0.5)
    rec = stored(state, home)
    assert rec["lead"] == SUCC and rec["source"] == "finish-stale-takeover" and rec["replaced_lead"] == DEAD
