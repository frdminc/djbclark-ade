"""ade_claims.rebind_successor + `successor-of` CLI (cl-succ): a self-handoff successor inherits the claims."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_claims  # noqa: E402

PRED = "11111111-1111-4111-8111-111111111111"
SUCC = "22222222-2222-4222-8222-222222222222"
THIRD = "33333333-3333-4333-8333-333333333333"
TOKEN = "44444444-4444-4444-8444-444444444444"


@pytest.fixture(autouse=True)
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "state"))
    (tmp_path / "ss").mkdir()
    return tmp_path / "ss"


def record(ss: Path, **over) -> Path:
    rec = {"kind": "handoff", "token": TOKEN, "predecessor": PRED, "successor": SUCC, "status": "acknowledged"}
    rec.update(over)
    p = ss / f"handoff-{TOKEN}.json"
    p.write_text(json.dumps(rec))
    return p


def claim(tmp_path, cid="c1", owner=PRED, **kw):
    p = tmp_path / f"wt-{cid}"
    p.mkdir()
    ade_claims.create_claim(ade_claims.make_claim(id=cid, path=p, branch="b", base_sha="a" * 40,
                                                  owner_agent=owner, owner_record=owner, **kw), pointer_for=None)


def rebind(ss, caller=SUCC, **kw):
    return ade_claims.rebind_successor(PRED, caller=caller, record_path=kw.pop("path", None) or record(ss, status="archived"),
                                       self_session_state=ss)


def test_successor_takes_over_same_id_with_audit_line(tmp_path, state):
    claim(tmp_path)
    assert ade_claims.rebind_successor(PRED, caller=SUCC, record_path=record(state, status="archived"),
                                       self_session_state=state) == ["c1"]
    c = ade_claims.read_claim("c1")
    assert c["id"] == "c1" and c["state"] == "active"
    assert c["owner"]["agent"] == SUCC and c["owner"]["record"] == SUCC and c["owner"]["session"] is None
    assert c["history"][-1].endswith(f"rebound from {PRED} by self-handoff {TOKEN}")


def test_no_claims_is_a_no_op(state):
    assert rebind(state) == []


def test_old_session_key_of_the_predecessor_stops_being_an_owner_key(tmp_path, state):
    claim(tmp_path, owner_session="claude-sess-1")
    rebind(state, path=record(state, status="archived"))
    c = ade_claims.read_claim("c1")
    assert "claude-sess-1" not in ade_claims.owner_ids(c)


def test_claim_of_another_agent_that_names_the_predecessor_as_record_is_untouched(tmp_path, state):
    claim(tmp_path)  # owner PRED
    p = tmp_path / "wt-x"
    p.mkdir()
    ade_claims.create_claim(ade_claims.make_claim(id="c-x", path=p, branch="b", base_sha="a" * 40,
                                                  owner_agent=THIRD, owner_record=PRED), pointer_for=None)
    assert rebind(state) == ["c1"]
    assert ade_claims.read_claim("c-x")["owner"]["agent"] == THIRD


def test_other_owners_claim_is_untouched(tmp_path, state):
    claim(tmp_path, owner=THIRD)
    assert rebind(state) == []
    assert ade_claims.read_claim("c1")["owner"]["agent"] == THIRD


def test_third_agent_caller_is_refused(tmp_path, state):
    claim(tmp_path)
    with pytest.raises(ValueError, match="successor"):
        rebind(state, caller=THIRD)
    assert ade_claims.read_claim("c1")["owner"]["agent"] == PRED


def test_empty_caller_is_refused(tmp_path, state):
    claim(tmp_path)
    with pytest.raises(ValueError, match="successor"):
        rebind(state, caller="")


@pytest.mark.parametrize("status", ["acknowledged", "awaiting-ack", "creation-unknown", "creation-refused", "archive-unknown"])
def test_record_not_yet_acknowledged_is_refused(tmp_path, state, status):
    claim(tmp_path)
    with pytest.raises(ValueError, match="status"):
        rebind(state, path=record(state, status=status))
    assert ade_claims.read_claim("c1")["owner"]["agent"] == PRED


def test_record_naming_another_successor_is_refused(tmp_path, state):
    claim(tmp_path)
    with pytest.raises(ValueError, match="successor"):
        rebind(state, path=record(state, successor=THIRD, status="archived"))


def test_record_naming_another_predecessor_is_refused(tmp_path, state):
    claim(tmp_path)
    with pytest.raises(ValueError, match="predecessor"):
        rebind(state, path=record(state, predecessor=THIRD, status="archived"))
    assert ade_claims.read_claim("c1")["owner"]["agent"] == PRED


def test_record_outside_state_dir_is_refused(tmp_path, state):
    claim(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    with pytest.raises(ValueError, match="state dir"):
        rebind(state, path=record(elsewhere, status="archived"))


def test_symlinked_record_and_bad_names_are_refused(tmp_path, state):
    claim(tmp_path)
    real = record(tmp_path, status="archived")  # outside; link it inside
    link = state / f"handoff-{TOKEN}.json"
    link.symlink_to(real)
    with pytest.raises(ValueError):
        rebind(state, path=link)
    bad = state / "notes.json"
    bad.write_text("{}")
    with pytest.raises(ValueError, match="state dir"):
        rebind(state, path=bad)


@pytest.mark.parametrize("body", ["not json", "[]", '{"kind": "compact"}'])
def test_unreadable_or_wrong_kind_record_is_refused(tmp_path, state, body):
    claim(tmp_path)
    p = state / f"handoff-{TOKEN}.json"
    p.write_text(body)
    with pytest.raises(ValueError):
        rebind(state, path=p)
    assert ade_claims.read_claim("c1")["owner"]["agent"] == PRED


def test_a_non_handoff_kind_is_refused_even_if_otherwise_valid(tmp_path, state):
    claim(tmp_path)
    with pytest.raises(ValueError, match="not a handoff"):
        rebind(state, path=record(state, kind="compact", status="archived"))


def test_missing_record_is_refused(state):
    with pytest.raises(ValueError, match="unreadable"):
        rebind(state, path=state / f"handoff-{TOKEN}.json")


def test_expired_and_released_claims_are_not_resurrected(tmp_path, state):
    claim(tmp_path, "old")
    ade_claims.update_claim("old", expires_at="2000-01-01T00:00:00Z")
    claim(tmp_path, "rel")
    ade_claims.set_state("rel", "released")
    assert rebind(state) == []
    for cid in ("old", "rel"):
        assert ade_claims.read_claim(cid)["owner"]["agent"] == PRED
    assert ade_claims.read_claim("rel")["state"] == "released"


def test_history_is_bounded(tmp_path, state):
    claim(tmp_path)
    ade_claims.update_claim("c1", history=[f"h{i}" for i in range(80)])
    rebind(state)
    assert len(ade_claims.read_claim("c1")["history"]) == 50


def test_second_rebind_by_the_old_owner_cannot_take_it_back(tmp_path, state):
    claim(tmp_path)
    rebind(state)
    assert ade_claims.rebind_successor(PRED, caller=SUCC, record_path=record(state, status="archived"), self_session_state=state) == []


def test_cli_successor_of(tmp_path, state):
    claim(tmp_path)
    p = record(state, status="archived")
    env = {**os.environ, "ADE_STATE_DIR": str(tmp_path / "state"), "PASEO_AGENT_ID": SUCC}
    base = [sys.executable, "-I", str(ROOT / "bin/ade_claims.py"), "successor-of", PRED, "--record", str(p),
            "--self-session-state", str(state)]
    r = subprocess.run(base, env=env, capture_output=True, text=True)
    assert r.returncode == 0 and json.loads(r.stdout) == {"rebound": ["c1"]}
    r = subprocess.run(base, env={**env, "PASEO_AGENT_ID": THIRD}, capture_output=True, text=True)
    assert r.returncode == 2 and "successor" in r.stderr


def test_oversized_record_is_refused(tmp_path, state):
    claim(tmp_path)
    p = record(state, status="archived")
    p.write_text(p.read_text() + " " * 300000)  # valid JSON that a truncated read would still parse
    with pytest.raises(ValueError, match="unreadable"):
        rebind(state, path=p)


# --- #1641: legacy records (`owner` as a plain agent-id string, workspace path under `worktree`) ---

def legacy(tmp_path, cid="leg1", owner=PRED, **extra):
    wt = tmp_path / f"wt-{cid}"
    wt.mkdir()
    rec = {"id": cid, "owner": owner, "worktree": str(wt), "branch": "b", "state": "active", "created_at": "2026-11-01T00:00:00Z"}
    rec.update(extra)
    (ade_claims.claims_dir()).mkdir(parents=True, exist_ok=True)
    (ade_claims.claims_dir() / f"{cid}.json").write_text(json.dumps(rec))
    return wt


def test_legacy_record_is_sanitized_to_the_current_schema(tmp_path, state):
    wt = legacy(tmp_path)
    c = ade_claims.read_claim("leg1")
    assert c["owner"] == {"record": None, "session": None, "agent": PRED, "model": ""}
    assert c["path"] == str(wt)
    assert PRED in ade_claims.owner_label(c)   # the listing names the real owner
    assert [x["id"] for x in ade_claims.list_claims("active")] == ["leg1"]


def test_explicit_path_wins_over_worktree_and_dict_owner_is_unchanged(tmp_path, state):
    legacy(tmp_path, path="/real/path", owner={"agent": THIRD, "record": THIRD})
    c = ade_claims.read_claim("leg1")
    assert c["path"] == "/real/path"
    assert c["owner"]["agent"] == THIRD and c["owner"]["record"] == THIRD


def test_legacy_claim_blocks_another_owner_on_its_path(tmp_path, state):
    wt = legacy(tmp_path)
    assert ade_claims.claim_at(wt)["id"] == "leg1"
    c = ade_claims.claim_at(wt)
    assert not ade_claims.is_mine(c, THIRD)
    with pytest.raises(ade_claims.PathClaimed):
        ade_claims.create_claim(ade_claims.make_claim(id="intruder", path=wt, branch="b", base_sha="a" * 40,
                                                      owner_agent=THIRD, owner_record=THIRD), pointer_for=None)


def test_legacy_owner_still_owns_its_claim(tmp_path, state):
    wt = legacy(tmp_path)

    class Ident(str):
        paseo_agent = PRED

    assert ade_claims.is_mine(ade_claims.claim_at(wt), Ident("x"))


def test_rebind_successor_moves_a_legacy_claim_to_the_caller_in_current_schema(tmp_path, state):
    wt = legacy(tmp_path)
    assert ade_claims.active_claim_ids_of(PRED) == ["leg1"]
    assert rebind(state) == ["leg1"]
    on_disk = json.loads((ade_claims.claims_dir() / "leg1.json").read_text())
    assert on_disk["owner"]["agent"] == SUCC and on_disk["owner"]["record"] == SUCC and on_disk["owner"]["session"] is None
    assert on_disk["path"] == str(wt)
    assert on_disk["history"][-1].endswith(f"rebound from {PRED} by self-handoff {TOKEN}")
    assert ade_claims.active_claim_ids_of(PRED) == []


def test_legacy_claim_of_another_owner_is_not_rebound(tmp_path, state):
    legacy(tmp_path, owner=THIRD)
    assert rebind(state) == []
    assert ade_claims.read_claim("leg1")["owner"]["agent"] == THIRD


@pytest.mark.parametrize("bad", [7, None, [], ["a"], {"x": 1}, True, 1.5])
def test_non_string_owner_and_worktree_stay_safe(tmp_path, state, bad):
    legacy(tmp_path, owner=bad, worktree=bad)
    c = ade_claims.read_claim("leg1")
    assert c["owner"] == {"record": None, "session": None, "agent": "", "model": ""} and c["path"] == ""
    assert c["state"] == "active"   # still guarded, never crashes
    assert ade_claims.active_claim_ids_of(PRED) == []
    assert rebind(state) == []


def test_empty_string_owner_and_worktree_stay_ownerless_and_pathless(tmp_path, state):
    legacy(tmp_path, owner="", worktree="")
    c = ade_claims.read_claim("leg1")
    assert c["owner"]["agent"] == "" and c["path"] == ""
