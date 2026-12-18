"""bin/ade_herdr_lead.py and route_agent's Herdr-lead default (2026-12-05).

A session in a Herdr pane has no $PASEO_AGENT_ID. `plan --lead none` used to emit `ade-worker-run --lead none`, which refused
("lead 'none' is not an agent id"); `plan` now emits `--lead herdr` and ade-worker-run binds the pane to its Paseo agent.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_herdr_lead as hl  # noqa: E402
import route_agent as r  # noqa: E402
from test_route_agent_rd01 import _slices  # noqa: E402

UUID = "6302bea5-9b20-4134-bcc7-7726c403eea5"
BOUND = "bbbbbbbb-1111-2222-3333-444444444444"


@pytest.mark.parametrize("v,ok", [("herdr", True), ("HERDR", True), ("none", True), ("w3H:p2D", True), ("w3H:p9", True),
                                  (UUID, False), ("", False), (None, False), ("lead", False), ("w3H", False), ("a:b", False)])
def test_is_herdr_lead(v, ok):
    assert hl.is_herdr_lead(v) is ok


def test_pane_for_uses_the_environment_for_tokens_and_the_id_itself_otherwise():
    assert hl.pane_for("herdr", {"HERDR_PANE_ID": "w3H:p2D"}) == "w3H:p2D"
    assert hl.pane_for("w3H:p2D", {"HERDR_PANE_ID": "w3H:p2D"}) == "w3H:p2D"
    assert hl.pane_for("w1:p4", {}, on_behalf=True) == "w1:p4"
    for env in ({}, {"HERDR_PANE_ID": "w3H:p2D"}):  # another pane's lead needs --on-behalf-of-lead
        with pytest.raises(ValueError, match="not this session's Herdr pane"):
            hl.pane_for("w1:p4", env)
    with pytest.raises(ValueError, match="HERDR_PANE_ID is not set"):
        hl.pane_for("none", {})


def _binder(tmp_path, body, rc=0):
    s = tmp_path / "xmsg"
    s.write_text(f"#!/bin/sh\n[ \"$1 $2 $4\" = 'herdr-bind --pane --json' ] || exit 64\nprintf '%s' '{body}'\nexit {rc}\n")
    s.chmod(0o755)
    return {"ADE_XMSG_BIN": str(s)}


def test_resolve_lead_passes_ids_and_other_text_through():
    assert hl.resolve_lead(UUID, {}) == UUID
    assert hl.resolve_lead("some-slug", {}) == "some-slug"


def test_resolve_lead_prefers_the_callers_own_paseo_id_over_a_binding():
    assert hl.resolve_lead("herdr", {"PASEO_AGENT_ID": UUID, "HERDR_PANE_ID": "w3H:p2D"}) == UUID


def test_resolve_lead_binds_the_pane(tmp_path, monkeypatch):
    env = {**_binder(tmp_path, f'{{"agentId": "{BOUND}"}}'), "HERDR_PANE_ID": "w3H:p2D"}
    assert hl.resolve_lead("none", env) == BOUND
    assert hl.resolve_lead("w1:p4", env, on_behalf=True) == BOUND  # an explicit other pane is bound as given
    with pytest.raises(ValueError, match="not this session's Herdr pane"):
        hl.resolve_lead("w1:p4", env)


@pytest.mark.parametrize("body,rc,msg", [('{"agentId": "x"}', 0, "no agent id"), ("not json", 0, "non-JSON"),
                                         ('{"agentId": ""}', 1, "exited 1")])
def test_resolve_lead_fails_closed(tmp_path, body, rc, msg):
    env = {**_binder(tmp_path, body, rc), "HERDR_PANE_ID": "w3H:p2D"}
    with pytest.raises(ValueError, match=msg):
        hl.resolve_lead("herdr", env)


def test_resolve_lead_reports_a_missing_binder(tmp_path):
    with pytest.raises(ValueError, match="cannot bind"):
        hl.resolve_lead("herdr", {"ADE_XMSG_BIN": str(tmp_path / "absent"), "HERDR_PANE_ID": "w3H:p2D"})


HERDR_ENV = {"PASEO_AGENT_ID": None, "HERDR_PANE_ID": "w3H:p2D"}
PLAIN_ENV = {"PASEO_AGENT_ID": None, "HERDR_PANE_ID": None}
ARGS = ("plan", "--kinds", "code", "--slice", "s0", "--cwd", "/Users/x/src/repo")


def test_plan_in_a_herdr_pane_emits_the_herdr_lead_without_warnings():
    slices, err = _slices(*ARGS, env=HERDR_ENV)
    assert " --lead w3H:p2D " in slices[0]["dispatch"] and "not an agent id" not in err and "no lead id" not in err


@pytest.mark.parametrize("flag", ["none", "herdr"])
def test_plan_lead_none_or_herdr_in_a_herdr_pane_is_the_herdr_lead(flag):
    slices, err = _slices(*ARGS, "--lead", flag, env=HERDR_ENV)
    assert " --lead w3H:p2D " in slices[0]["dispatch"] and "not an agent id" not in err


def test_plan_explicit_pane_id_is_kept_and_not_warned():
    slices, err = _slices(*ARGS, "--lead", "w3H:p2D", env=HERDR_ENV)
    assert " --lead w3H:p2D " in slices[0]["dispatch"] and "not an agent id" not in err


def test_plan_lead_none_outside_herdr_and_paseo_keeps_the_placeholder_warning():
    slices, err = _slices(*ARGS, "--lead", "none", env=PLAIN_ENV)
    assert r.LEAD_PLACEHOLDER in slices[0]["dispatch"] and "no lead id" in err


def test_plan_lead_none_inside_a_paseo_agent_is_its_own_id():
    slices, err = _slices(*ARGS, "--lead", "none", env={"PASEO_AGENT_ID": UUID, "HERDR_PANE_ID": "w3H:p2D"})
    assert f" --lead {UUID} " in slices[0]["dispatch"]


def test_plan_still_flags_a_garbage_lead():
    slices, err = _slices(*ARGS, "--lead", "lead-abc", env=HERDR_ENV)
    assert "not an agent id" in err


def test_plan_warns_about_another_panes_lead_but_not_the_sessions_own():
    _, err = _slices(*ARGS, "--lead", "w9:p1", env=HERDR_ENV)
    assert "not this session's Herdr pane (w3H:p2D)" in err
    _, err = _slices(*ARGS, "--lead", "w9:p1", env=PLAIN_ENV)
    assert "not this session's Herdr pane (unset)" in err
    _, err = _slices(*ARGS, "--lead", "w3H:p2D", env=HERDR_ENV)
    assert "Herdr pane" not in err


def test_plan_pane_lead_with_a_paseo_caller_gets_no_foreign_lead_warning():
    _, err = _slices(*ARGS, "--lead", "w3H:p2D", env={"PASEO_AGENT_ID": UUID, "HERDR_PANE_ID": "w3H:p2D"})
    assert "not the caller's own id" not in err


def test_resolve_lead_own_pane_id_with_a_paseo_caller_is_the_caller_without_binding(tmp_path):
    log = tmp_path / "bind.log"
    s = tmp_path / "xmsg"
    s.write_text(f"#!/bin/sh\necho bound >> {log}\nexit 1\n")
    s.chmod(0o755)
    env = {"ADE_XMSG_BIN": str(s), "PASEO_AGENT_ID": UUID, "HERDR_PANE_ID": "w3H:p2D"}
    assert hl.resolve_lead("w3H:p2D", env) == UUID and not log.exists()
    with pytest.raises(ValueError, match="not this session's Herdr pane"):  # another pane still needs --on-behalf-of-lead
        hl.resolve_lead("w9:p1", env)


def test_resolve_lead_own_pane_id_with_on_behalf_still_resolves_to_a_paseo_caller(tmp_path):
    """--on-behalf-of-lead means "a lead other than myself"; one's own pane names no other lead, so it stays the caller."""
    log = tmp_path / "bind.log"
    s = tmp_path / "xmsg"
    s.write_text(f"#!/bin/sh\necho bound >> {log}\nprintf '%s' '{{\"agentId\": \"{BOUND}\"}}'\n")
    s.chmod(0o755)
    env = {"ADE_XMSG_BIN": str(s), "PASEO_AGENT_ID": UUID, "HERDR_PANE_ID": "w3H:p2D"}
    assert hl.resolve_lead("w3H:p2D", env, on_behalf=True) == UUID and not log.exists()
    assert hl.resolve_lead("herdr", env, on_behalf=True) == UUID and not log.exists()
    assert hl.resolve_lead("w9:p1", env, on_behalf=True) == BOUND and log.exists()  # another pane is bound as given
