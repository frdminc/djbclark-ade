"""Send guard vs a closed (resting) lead and the operator override on the enrolled path (2026-12-05).

Before: `guard()` asked the enrolled authority first and refused with `enrolled authority unavailable; no local fallback` whenever
the role's owner was not known to the local Paseo (another host, or gone), and its enrolled branch returned before the
operator's `ADE_ALLOW_ARCHIVED_SEND=<id>` was read, so the override could never clear it. A closed but not archived agent is a
normal resting state (Paseo resumes it on a send) and is never a reason to refuse.
"""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_coord as coord  # noqa: E402
import ade_send_guard as guard  # noqa: E402

ALIAS = "f52b0a63-f3fe-4188-ba6e-34c3fcd5a303"  # an old lead of an enrolled role
OWNER = "2490d8f2-647f-4f4a-8e95-6179eeabe25b"  # the role's current owner
OTHER = "11111111-2222-4333-8444-555555555555"


class FakePaseo:
    def __init__(self, agents):
        self.agents = agents

    def inspect(self, ident):
        if ident not in self.agents:
            raise LookupError(ident)
        return {"Id": ident, **self.agents[ident]}


def wire(monkeypatch, agents, owner=OWNER, owner_error=None):
    """Mock only the enrolled lookup and the Paseo inspect; everything else is the real guard()."""
    def message_owner(target):
        if owner_error is not None:
            raise owner_error
        return owner if target in (ALIAS, OWNER) else None

    class Coord:
        pass
    Coord.message_owner = staticmethod(message_owner)
    monkeypatch.setattr(guard, "_coord", lambda: Coord)
    px = FakePaseo(agents)
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: px.inspect)
    monkeypatch.setattr(guard, "paseo_ls_label", lambda *a, **k: (lambda _kv: []))


def run(target, env=None, tmp_path=None):
    return guard.guard(target, paseo="/nonexistent/paseo", env=dict(env or {}), log_path=tmp_path and tmp_path / "log.jsonl")


@pytest.mark.parametrize("override", [False, True])
def test_closed_not_archived_enrolled_owner_passes_with_and_without_override(monkeypatch, tmp_path, override):
    wire(monkeypatch, {OWNER: {"Archived": False, "Status": "closed"}})
    d = run(OWNER, {guard.ALLOW_ENV: OWNER} if override else {}, tmp_path)
    assert (d.action, d.target) == (guard.PASS, OWNER)


@pytest.mark.parametrize("override", [False, True])
def test_alias_of_a_closed_not_archived_owner_redirects_to_it(monkeypatch, tmp_path, override):
    wire(monkeypatch, {ALIAS: {"Archived": True}, OWNER: {"Archived": False, "Status": "closed"}})
    d = run(ALIAS, {guard.ALLOW_ENV: OWNER} if override else {}, tmp_path)
    assert (d.action, d.target) == (guard.REDIRECT, OWNER)


@pytest.mark.parametrize("override", [False, True])
def test_closed_not_archived_agent_outside_any_role_passes(monkeypatch, tmp_path, override):
    wire(monkeypatch, {OTHER: {"Archived": False, "Status": "closed"}})
    d = run(OTHER, {guard.ALLOW_ENV: OTHER} if override else {}, tmp_path)
    assert d.action == guard.PASS


def test_owner_unknown_to_this_paseo_is_not_an_authority_failure(monkeypatch, tmp_path):
    """The 2026-12-05 dead end: the role's owner lives on another host, so the local inspect says not found."""
    wire(monkeypatch, {ALIAS: {"Archived": True}})
    d = run(ALIAS, {}, tmp_path)
    assert (d.action, d.target) == (guard.REDIRECT, OWNER)
    assert "enrolled authority unavailable" not in d.reason
    d = run(OWNER, {}, tmp_path)
    assert (d.action, d.target) == (guard.PASS, OWNER)


def test_archived_enrolled_owner_still_refused_without_override(monkeypatch, tmp_path):
    wire(monkeypatch, {OWNER: {"Archived": True, "Status": "closed"}})
    d = run(OWNER, {}, tmp_path)
    assert d.action == guard.REFUSE and f"{guard.ALLOW_ENV}=<its full id>" in d.reason and OWNER in d.reason


def test_archived_enrolled_owner_override_names_the_owner_only(monkeypatch, tmp_path):
    wire(monkeypatch, {ALIAS: {"Archived": True}, OWNER: {"Archived": True}})
    assert run(OWNER, {guard.ALLOW_ENV: OWNER}, tmp_path).action == guard.PASS
    assert run(OWNER, {guard.ALLOW_ENV: OTHER}, tmp_path).action == guard.REFUSE  # another id
    assert run(OWNER, {guard.ALLOW_ENV: "1"}, tmp_path).action == guard.REFUSE  # a blanket value
    # an alias of the role is replaced, not resumed: the override never beats the redirect to the owner (and the owner is archived)
    d = run(ALIAS, {guard.ALLOW_ENV: ALIAS}, tmp_path)
    assert d.action == guard.REFUSE and d.target == ALIAS


def test_a_failed_enrolled_read_still_fails_closed_and_names_the_code(monkeypatch, tmp_path):
    wire(monkeypatch, {OWNER: {"Archived": False}}, owner_error=coord.CoordinationError("ROLE_RETIRED"))
    d = run(OWNER, {guard.ALLOW_ENV: OWNER}, tmp_path)  # the override does not bypass an authority failure either
    assert d.action == guard.REFUSE and d.reason.startswith("enrolled authority unavailable; no local fallback (ROLE_RETIRED)")


def test_an_unreadable_owner_inspect_other_than_not_found_fails_closed(monkeypatch, tmp_path):
    wire(monkeypatch, {})

    def boom(*a, **k):
        def inspect(_ident):
            raise OSError("paseo daemon inspect failed")
        return inspect
    monkeypatch.setattr(guard, "paseo_inspect", boom)
    d = run(OWNER, {}, tmp_path)
    assert d.action == guard.REFUSE and d.reason.startswith("enrolled authority unavailable; no local fallback")


def test_archived_plain_agent_still_refused_and_override_resumes_it(monkeypatch, tmp_path):
    wire(monkeypatch, {OTHER: {"Archived": True}})
    assert run(OTHER, {}, tmp_path).action == guard.REFUSE
    assert run(OTHER, {guard.ALLOW_ENV: OTHER}, tmp_path).action == guard.PASS
    assert run(OTHER, {guard.ALLOW_ENV: OWNER}, tmp_path).action == guard.REFUSE


def test_hook_reads_the_override_from_the_command_prefix_only():
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "claude" / "hooks"))
    import archived_send_gate as gate  # noqa: PLC0415
    hit, = gate.targets_in_command(f"{guard.ALLOW_ENV}={OWNER} paseo send {OWNER} hi")
    assert tuple(hit) == (OWNER, OWNER)
    hit, = gate.targets_in_command(f"env {guard.ALLOW_ENV}={OWNER} paseo send {OWNER} hi")
    assert tuple(hit) == (OWNER, OWNER)
    hit, = gate.targets_in_command(f"export {guard.ALLOW_ENV}={OWNER}; paseo send {OWNER} hi")  # a separate command: not seen
    assert tuple(hit) == (OWNER, None)


def test_hook_judge_passes_the_prefix_override_through_the_enrolled_path(monkeypatch):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "claude" / "hooks"))
    import archived_send_gate as gate  # noqa: PLC0415
    wire(monkeypatch, {OWNER: {"Archived": True, "Status": "closed"}})
    assert gate.judge(OWNER, None) is not None  # archived enrolled owner, no override: denied
    assert gate.judge(OWNER, OWNER) is None  # the same send with the prefix override: allowed


def test_alias_target_with_the_owners_id_as_override_is_refused(monkeypatch, tmp_path):
    """The override names the OWNER but the send is addressed to an archived alias: never resumes the alias."""
    wire(monkeypatch, {ALIAS: {"Archived": True}, OWNER: {"Archived": True}})
    d = run(ALIAS, {guard.ALLOW_ENV: OWNER}, tmp_path)
    assert d.action == guard.REFUSE and d.target == ALIAS


def test_the_refusal_hands_out_a_placeholder_never_the_real_id(monkeypatch, tmp_path):
    wire(monkeypatch, {OWNER: {"Archived": True}})
    d = run(OWNER, {}, tmp_path)
    assert d.action == guard.REFUSE
    assert f"{guard.ALLOW_ENV}={OWNER}" not in d.reason and f"{guard.ALLOW_ENV}=<its full id>" in d.reason
    assert "operator's explicit instruction" in d.reason


def test_a_replaced_archived_owner_is_never_resumed_by_the_override(monkeypatch, tmp_path):
    """A completed handoff replaced the (archived) role owner: the override does not resurrect it beside its successor."""
    wire(monkeypatch, {OWNER: {"Archived": True}, OTHER: {"Archived": False}})
    monkeypatch.setattr(guard, "_follow", lambda ident, *a, **k: OTHER)
    d = run(OWNER, {guard.ALLOW_ENV: OWNER}, tmp_path)
    assert d.action == guard.REFUSE and "successor" in d.reason


def test_an_unreadable_succession_ledger_refuses_the_override(monkeypatch, tmp_path):
    wire(monkeypatch, {OWNER: {"Archived": True}})

    def cyclic(*a, **k):
        raise guard.succ.SuccessionError("cyclic")
    monkeypatch.setattr(guard, "_follow", cyclic)
    assert run(OWNER, {guard.ALLOW_ENV: OWNER}, tmp_path).action == guard.REFUSE


def test_cli_not_found_match_is_the_agent_not_found_text(monkeypatch):
    import subprocess as sp

    def fake(rc, out, err):
        monkeypatch.setattr(guard.subprocess, "run", lambda *a, **k: sp.CompletedProcess(a, rc, out, err))
        return guard.paseo_inspect("/x/paseo", env={"ADE_PASEO_TRANSPORT": "cli"})
    with pytest.raises(LookupError):
        fake(1, '{"error": {"code": "AGENT_NOT_FOUND", "message": "Agent not found: x"}}', "")("x")
    with pytest.raises(OSError):  # some other daemon-side failure that merely says "not found" is not the agent's absence
        fake(1, "", "route /v1/foo not found")("x")


@pytest.mark.parametrize("bad", ["--host=evil.example", "-h", "not-a-uuid", OWNER.upper(), OWNER[:8], OWNER + " --json", ""])
def test_a_malformed_broker_owner_id_is_refused_never_redirected(monkeypatch, tmp_path, bad):
    """D: the broker's owner string becomes a `paseo send` argv element: only a full canonical agent id is ever redirected to."""
    seen = []
    wire(monkeypatch, {}, owner=bad)
    px = FakePaseo({})
    monkeypatch.setattr(guard, "paseo_inspect", lambda *a, **k: (lambda ident: seen.append(ident) or px.inspect(ident)))
    for target in (ALIAS, OWNER):
        d = run(target, {}, tmp_path)
        assert d.action == guard.REFUSE and d.target == target and "malformed" in d.reason
        assert bad == "" or bad not in d.reason  # the untrusted text is never echoed
    assert seen == []  # and never handed to paseo, not even to inspect


def test_an_unreadable_handoff_file_refuses_the_enrolled_override(monkeypatch, tmp_path):
    """A malformed handoff-<owner>.json on disk is not treated as absent: the archived-owner override fails closed."""
    wire(monkeypatch, {OWNER: {"Archived": True}})
    (tmp_path / f"handoff-{OWNER}.json").write_text("{not valid json")
    d = guard.guard(OWNER, paseo="/nonexistent/paseo", env={guard.ALLOW_ENV: OWNER}, state_dir=tmp_path, log_path=tmp_path / "log.jsonl")
    assert d.action == guard.REFUSE and "successor" in d.reason


def test_a_completed_local_handoff_refuses_override_even_when_current_role_returns_owner(monkeypatch, tmp_path):
    """Real-file regression: when `current_role(OWNER) == OWNER`, a completed local `handoff-<OWNER>.json` still blocks override,
    and `ADE_SELF_SESSION_STATE`/`PASEO_HOME` from `env` are honoured consistently."""
    import json

    home = tmp_path / "paseo-home"
    state = tmp_path / "state"
    home.mkdir()
    state.mkdir()
    (state / f"handoff-{OWNER}.json").write_text(json.dumps({
        "kind": "handoff",
        "predecessor": OWNER,
        "successor": OTHER,
        "status": "archived",
        "ack": {"agent_id": OTHER},
        "home": str(home),
    }))
    wire(monkeypatch, {OWNER: {"Archived": True}, OTHER: {"Archived": False}})
    # `effective_lead()` short-circuits when `current_role(OWNER) == OWNER`; `guard()` must still check `succ.chain()`.
    monkeypatch.setattr(
        guard.succ,
        "_coord",
        lambda: type("C", (), {"current_role": staticmethod(lambda ident: OWNER if ident == OWNER else None)})(),
    )
    env = {guard.ALLOW_ENV: OWNER, "ADE_SELF_SESSION_STATE": str(state), "PASEO_HOME": str(home)}
    d = guard.guard(OWNER, paseo="/nonexistent/paseo", env=env, log_path=tmp_path / "log.jsonl")
    assert d.action == guard.REFUSE and "successor" in d.reason


def test_archived_enrolled_refusal_appends_dead_lead_recovery_guidance(monkeypatch, tmp_path):
    """An archived enrolled repo lead refusal preserves the override text and appends `ade-lead-of ensure REPO`."""
    wire(monkeypatch, {OWNER: {"Archived": True, "Status": "closed", "Labels": {"ade.repo": "secretspec-all"}}})
    monkeypatch.setattr(guard.lead_of, "_coord", lambda: type("C", (), {"message_owner": staticmethod(lambda _k: None)})())
    d = run(OWNER, {}, tmp_path)
    assert d.action == guard.REFUSE
    assert f"{guard.ALLOW_ENV}=<its full id>" in d.reason
    assert "ade-lead-of ensure secretspec-all" in d.reason
