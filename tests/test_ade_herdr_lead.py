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


@pytest.mark.parametrize("bad", [None, 123, ["herdr"], {"lead": "herdr"}, b"herdr"])
def test_non_str_lead_value_is_rejected_or_false(bad):
    assert hl.is_herdr_lead(bad) is False
    with pytest.raises(ValueError, match="lead value must be a string"):
        hl.pane_for(bad, {"HERDR_PANE_ID": "w3H:p2D"})
    with pytest.raises(ValueError, match="lead value must be a string"):
        hl.resolve_lead(bad, {"HERDR_PANE_ID": "w3H:p2D"})


@pytest.mark.parametrize("bad_env", ["not-a-mapping", 42, [("HERDR_PANE_ID", "w3H:p2D")], object()])
def test_non_mapping_env_is_rejected(bad_env):
    with pytest.raises(ValueError, match="env must be a mapping"):
        hl.pane_for("herdr", bad_env)
    with pytest.raises(ValueError, match="env must be a mapping"):
        hl.xmsg_bin(bad_env)
    with pytest.raises(ValueError, match="env must be a mapping"):
        hl.resolve_lead("herdr", bad_env)


def test_xmsg_bin_blank_or_whitespace_uses_default_path():
    default = str(Path(hl.__file__).resolve().parent / "xmsg")
    for val in (None, "", "   ", "\t\n "):
        assert hl.xmsg_bin({hl.XMSG_ENV: val}) == default
    assert hl.xmsg_bin({}) == default
    assert hl.xmsg_bin({hl.XMSG_ENV: "  /fake/xmsg  "}) == "/fake/xmsg"


@pytest.mark.parametrize(
    "bad_bin",
    [
        "/fake/xmsg\x00evil",
        "/fake/xmsg\nextra",
        "/fake/xmsg\r",
        "/fake/xmsg\t",
        "/fake/xmsg\x7f",
        "-x",
        "  --help",
        123,
        ["/fake/xmsg"],
    ],
)
def test_xmsg_bin_rejects_invalid_values(bad_bin):
    with pytest.raises(ValueError, match="invalid XMSG_BIN path"):
        hl.xmsg_bin({hl.XMSG_ENV: bad_bin})
    with pytest.raises(ValueError, match="cannot bind.*invalid XMSG_BIN path"):
        hl.resolve_lead("herdr", {hl.XMSG_ENV: bad_bin, "HERDR_PANE_ID": "w3H:p2D"})


def test_resolve_lead_sanitizes_env_and_passes_safe_subprocess_kwargs(monkeypatch):
    seen = {}

    class _Proc:
        returncode = 0
        stdout = f'{{"agentId": "{BOUND}"}}'
        stderr = ""

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return _Proc()

    monkeypatch.setattr(hl.subprocess, "run", fake_run)
    env = {
        "HERDR_PANE_ID": "w3H:p2D",
        "PASEO_AGENT_ID": None,
        "OK_KEY": "ok-val",
        "INT_VAL": 123,
        "NUL_VAL": "bad\x00val",
        "BAD\x00KEY": "nope",
        99: "non-str-key",
        hl.XMSG_ENV: "/fake/xmsg",
    }
    assert hl.resolve_lead("herdr", env) == BOUND
    assert seen["cmd"] == ["/fake/xmsg", "herdr-bind", "--pane", "w3H:p2D", "--json"]
    kwargs = seen["kwargs"]
    assert kwargs["stdin"] is hl.subprocess.DEVNULL
    assert kwargs["capture_output"] is True
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["errors"] == "replace"
    assert kwargs["check"] is False
    assert kwargs["timeout"] == hl.BIND_TIMEOUT_S
    assert kwargs["env"] == {"HERDR_PANE_ID": "w3H:p2D", "OK_KEY": "ok-val", hl.XMSG_ENV: "/fake/xmsg"}


@pytest.mark.parametrize(
    "stdout,msg",
    [
        ("x" * (hl._MAX_STDOUT_BYTES + 1), "oversized"),
        ("é" * (hl._MAX_STDOUT_BYTES // 2 + 1), "oversized"),
        (b'{"agentId": "bad"}', "non-JSON"),
        (12345, "non-JSON"),
    ],
)
def test_resolve_lead_guards_stdout_size_and_type(monkeypatch, stdout, msg):
    class _Proc:
        returncode = 0
        stderr = ""

    _Proc.stdout = stdout
    monkeypatch.setattr(hl.subprocess, "run", lambda *a, **kw: _Proc())
    with pytest.raises(ValueError, match=msg):
        hl.resolve_lead("herdr", {"HERDR_PANE_ID": "w3H:p2D"})


def test_resolve_lead_handles_json_recursion_error(monkeypatch):
    class _Proc:
        returncode = 0
        stdout = "{}"
        stderr = ""

    def raise_recursion(_text):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(hl.subprocess, "run", lambda *a, **kw: _Proc())
    monkeypatch.setattr(hl.json, "loads", raise_recursion)
    with pytest.raises(ValueError, match="non-JSON"):
        hl.resolve_lead("herdr", {"HERDR_PANE_ID": "w3H:p2D"})


@pytest.mark.parametrize("bad_id", [123, None, [BOUND], {"id": BOUND}])
def test_resolve_lead_rejects_non_str_agent_id(monkeypatch, bad_id):
    class _Proc:
        returncode = 0
        stdout = hl.json.dumps({"agentId": bad_id})
        stderr = ""

    monkeypatch.setattr(hl.subprocess, "run", lambda *a, **kw: _Proc())
    with pytest.raises(ValueError, match="no agent id"):
        hl.resolve_lead("herdr", {"HERDR_PANE_ID": "w3H:p2D"})


def test_control_chars_are_sanitized_in_error_messages(monkeypatch):
    with pytest.raises(ValueError) as exc_info:
        hl.pane_for("w1:p4", {"HERDR_PANE_ID": "w3\x1b[31m\n\t:p2\x7f"})
    msg = str(exc_info.value)
    assert all(ord(c) >= 32 and ord(c) != 127 for c in msg)
    assert "w3 [31m :p2" in msg

    with pytest.raises(ValueError) as exc_info:
        hl.pane_for("herdr\x1b[31m\r\nfoo\x7f", {})
    msg = str(exc_info.value)
    assert all(ord(c) >= 32 and ord(c) != 127 for c in msg)
    assert "herdr [31m foo" in msg

    class _Proc:
        returncode = 2
        stdout = ""
        stderr = "boom\x1b[31m\n\tline2\r\n\x7fend"

    monkeypatch.setattr(hl.subprocess, "run", lambda *a, **kw: _Proc())
    with pytest.raises(ValueError) as exc_info:
        hl.resolve_lead("herdr", {"HERDR_PANE_ID": "w3H:p2D"})
    msg = str(exc_info.value)
    assert all(ord(c) >= 32 and ord(c) != 127 for c in msg)
    assert "exited 2: boom [31m line2 end" in msg
