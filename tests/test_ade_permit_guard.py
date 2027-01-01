"""Tests for bin/ade_permit_guard.py, ade-paseo-guard permit enforcement, and archived_send_gate respond_to_permission."""
from __future__ import annotations

import os
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "claude" / "hooks"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_permit_guard as pguard  # noqa: E402
from test_ade_paseo_client import FakeUnixPaseoDaemon  # noqa: E402
from test_ade_paseo_guard import SHIM, sw  # noqa: E402,F401  (pytest fixture)
from test_archived_send_guard import HOOK, world  # noqa: E402,F401  (pytest fixture required by sw)
from test_ade_lead_succession import A, B, STRANGER  # noqa: E402


_TEST_AGENT_ENV_KEYS = (
    "PASEO_AGENT_ID",
    "PASEO_WORKSPACE_ID",
    "CLAUDECODE",
    "CODEX_THREAD_ID",
    "ANTIGRAVITY_AGENT",
    "PI_CODING_AGENT",
    "PASEO_HOST",
    pguard.ALLOW_PEER_PERMIT_ENV,
)


def _clean_operator_env(base_env: dict[str, str]) -> dict[str, str]:
    env = dict(base_env)
    for k in _TEST_AGENT_ENV_KEYS:
        env.pop(k, None)
    return env


# --- parse_permit_argv ------------------------------------------------------------------------------------------------

def test_parse_permit_argv_allow_and_deny_forms():
    cmd = pguard.parse_permit_argv(["permit", "allow", A, "req-123"])
    assert cmd.verb == "allow"
    assert cmd.target == A
    assert cmd.request_id == "req-123"
    assert not cmd.allow_all
    assert cmd.parse_error == ""

    # Global -o / -qo short options before permit and before subverb (HIGH 1).
    cmd_o = pguard.parse_permit_argv(["-o", "json", "permit", "allow", A, "elicitation:call_1:6"])
    assert cmd_o.verb == "allow"
    assert cmd_o.target == A
    assert cmd_o.request_id == "elicitation:call_1:6"

    cmd_qo = pguard.parse_permit_argv(["-qo", "json", "permit", "allow", A, "--all"])
    assert cmd_qo.verb == "allow"
    assert cmd_qo.target == A
    assert cmd_qo.allow_all is True

    cmd_mid_o = pguard.parse_permit_argv(["permit", "-o", "json", "allow", A, "elicitation:call_1:6"])
    assert cmd_mid_o.verb == "allow"
    assert cmd_mid_o.target == A
    assert cmd_mid_o.request_id == "elicitation:call_1:6"

    # Real Paseo options after verb: -o json, --interrupt, --no-headers, --input JSON (HIGH 1 & HIGH 3).
    cmd_opts = pguard.parse_permit_argv(
        ["permit", "deny", "-o", "json", "--no-headers", "--interrupt", A, "req-1", "--input", '{"answers":{"q1":"y"}}']
    )
    assert cmd_opts.verb == "deny"
    assert cmd_opts.target == A
    assert cmd_opts.request_id == "req-1"
    assert cmd_opts.input_json == '{"answers":{"q1":"y"}}'
    assert cmd_opts.parse_error == ""

    cmd_deny = pguard.parse_permit_argv(["--host", "vps-hub", "permit", "deny", A, "--all"])
    assert cmd_deny.verb == "deny"
    assert cmd_deny.target == A
    assert cmd_deny.allow_all is True
    assert cmd_deny.remote_host == "vps-hub"

    cmd_reason = pguard.parse_permit_argv(["permit", "deny", "--reason", "not allowed", A, "elicitation:call_1:6"])
    assert cmd_reason.verb == "deny"
    assert cmd_reason.target == A
    assert cmd_reason.request_id == "elicitation:call_1:6"

    # Read-only permit ls and --help pass through unguarded.
    assert pguard.parse_permit_argv(["permit", "ls", "--json"]).verb is None
    assert pguard.parse_permit_argv(["permit", "allow", "--help"]).verb is None
    assert pguard.parse_permit_argv(["send", A, "--prompt", "permit allow"]).verb is None


# --- check_permit_call ------------------------------------------------------------------------------------------------

def _make_inspector(records: dict[str, dict]):
    def inspect(ident: str) -> dict:
        if ident in records:
            return records[ident]
        raise LookupError(ident)

    return inspect


def test_operator_shell_without_agent_markers_passes_cli():
    dec = pguard.check_permit_call(
        A,
        "elicitation:call_1:6",
        sender=None,
        require_agent_caller=False,
    )
    assert dec.allowed is True
    assert dec.proof == "operator-shell"


def test_agent_blocked_on_elicitation_request_id_even_for_owned_child():
    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {"Id": B, "Archived": False, "ParentAgentId": A},
    }
    dec = pguard.check_permit_call(
        B,
        "elicitation:call_195963202998480703:6",
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _lbl: [],
        allow_peer_override=f"{B}:elicitation:call_195963202998480703:6",
    )
    assert dec.allowed is False
    assert "elicitation" in dec.reason.lower()


def test_agent_blocked_on_question_answers_payload_and_cli_input_json():
    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {"Id": B, "Archived": False, "ParentAgentId": A},
    }
    dec = pguard.check_permit_call(
        B,
        "req-opaque-42",
        response={"behavior": "allow", "updatedInput": {"answers": {"q1": "yes"}}},
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _lbl: [],
    )
    assert dec.allowed is False
    assert "answers" in dec.reason.lower()

    # CLI --input JSON with question answers blocked (HIGH 3).
    dec_cli = pguard.check_permit_call(
        B,
        "req-opaque-42",
        input_json='{"answers":{"q1":"yes"}}',
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _lbl: [],
    )
    assert dec_cli.allowed is False
    assert "answers" in dec_cli.reason.lower()

    # Malformed CLI --input JSON fails closed (HIGH 3).
    dec_bad = pguard.check_permit_call(
        B,
        "req-opaque-42",
        input_json="{not-json",
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _lbl: [],
    )
    assert dec_bad.allowed is False
    assert "malformed --input" in dec_bad.reason.lower()


def test_agent_blocked_on_real_paseo_pending_permissions_schema_and_prefix_bypass():
    # Real `paseo agent inspect --json` emits {"id": ..., "tool": ...} (HIGH 2 + R2 LOW 1 Pi UI prompts).
    for tool_name in (
        "AskUserQuestion", "ask_question", "request_user_input",
        "ExitPlanMode", "EnterPlanMode", "SwitchMode",
        "select", "confirm", "input", "editor",
    ):
        records = {
            A: {"Id": A, "Archived": False, "ParentAgentId": None},
            B: {
                "Id": B,
                "Archived": False,
                "ParentAgentId": A,
                "PendingPermissions": [{"id": "req-opaque-7", "tool": tool_name}],
            },
        }
        dec = pguard.check_permit_call(
            B,
            "req-opaque-7",
            sender=A,
            inspect=_make_inspector(records),
            ls_label=lambda _lbl: [],
        )
        assert dec.allowed is False, f"expected refusal for tool={tool_name}"

    # Non-"tool" kind refused when present (HIGH 2).
    records_plan = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "req-8", "kind": "plan", "tool": "custom"}],
        },
    }
    assert pguard.check_permit_call(B, "req-8", sender=A, inspect=_make_inspector(records_plan), ls_label=lambda _: []).allowed is False

    # Prefix-match bypass blocked: short prefix "el" against "elicitation:call_1:6" (HIGH 2).
    records_prefix = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "elicitation:call_195963202998480703:6", "tool": "ask_question"}],
        },
    }
    dec_prefix = pguard.check_permit_call(
        B,
        "el",
        sender=A,
        inspect=_make_inspector(records_prefix),
        ls_label=lambda _lbl: [],
    )
    assert dec_prefix.allowed is False
    assert "elicitation" in dec_prefix.reason.lower() or "question" in dec_prefix.reason.lower()

    # Strict prefix of a normal tool request also refused (must pass full exact id).
    records_tool_prefix = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "tool-req-999", "tool": "Bash"}],
        },
    }
    dec_tp = pguard.check_permit_call(
        B,
        "tool-req",
        sender=A,
        inspect=_make_inspector(records_tool_prefix),
        ls_label=lambda _lbl: [],
    )
    assert dec_tp.allowed is False
    assert "prefix" in dec_tp.reason.lower()


def test_agent_blocked_on_allow_all():
    dec = pguard.check_permit_call(B, "", allow_all=True, sender=A)
    assert dec.allowed is False
    assert "--all" in dec.reason


def test_agent_blocked_on_unrelated_top_level_peer():
    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {"Id": B, "Archived": False, "ParentAgentId": None},
    }
    dec = pguard.check_permit_call(
        B,
        "tool-req-99",
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _lbl: [],
    )
    assert dec.allowed is False
    assert "not the verified parent/lead owner" in dec.reason


def test_agent_allowed_on_owned_child_tool_approval():
    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "tool-req-99", "kind": "tool", "tool": "Bash"}],
        },
    }
    dec = pguard.check_permit_call(
        B,
        "tool-req-99",
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _lbl: [],
    )
    assert dec.allowed is True
    assert dec.proof == f"parent:{A}"


def test_agent_blocked_when_kind_missing_or_pending_absent_or_malformed():
    # Stripped CLI-shape {id, tool} without `kind` must fail closed (R4 MEDIUM 1).
    records_no_kind = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "tool-req-99", "tool": "Bash"}],
        },
    }
    dec_no_kind = pguard.check_permit_call(
        B, "tool-req-99", sender=A, inspect=_make_inspector(records_no_kind), ls_label=lambda _: [],
    )
    assert dec_no_kind.allowed is False
    assert "kind='tool'" in dec_no_kind.reason

    # Missing pending permission (e.g., list_pending_permissions returned []) must fail closed.
    records_empty = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {"Id": B, "Archived": False, "ParentAgentId": A, "PendingPermissions": []},
    }
    dec_empty = pguard.check_permit_call(
        B, "tool-req-99", sender=A, inspect=_make_inspector(records_empty), ls_label=lambda _: [],
    )
    assert dec_empty.allowed is False
    assert "not found" in dec_empty.reason

    # `_merge_raw_pending_permissions` fails closed (raises ValueError) on malformed shapes.
    base_rec = {"Id": B, "PendingPermissions": []}
    for bad in (
        "not-a-list",
        ["not-a-dict"],
        [{"request": {"id": "r1", "kind": "tool"}}],  # missing agentId
        [{"agentId": B, "request": "not-a-dict"}],  # non-dict request
        [{"agentId": B, "request": {"kind": "tool"}}],  # missing id
    ):
        with pytest.raises(ValueError):
            pguard._merge_raw_pending_permissions(base_rec, bad)  # type: ignore[arg-type]

    # Spoofable binary-override env var was removed (R4 HIGH 1).
    assert not hasattr(pguard, "PASEO_BIN_ENV")
    assert not hasattr(pguard, "is_agent_environment")


def test_agent_blocked_fail_closed_on_remote_host_or_alternate_home():
    dec_host = pguard.check_permit_call(B, "tool-req-1", sender=A, remote_host="vps-hub")
    assert dec_host.allowed is False
    assert "remote" in dec_host.reason.lower()

    dec_home = pguard.check_permit_call(B, "tool-req-1", sender=A, paseo_home="/tmp/fake-paseo")
    assert dec_home.allowed is False
    assert "--home" in dec_home.reason


def test_agent_blocked_fail_closed_when_inspect_fails():
    def broken(_ident: str) -> dict:
        raise OSError("daemon unreachable")

    dec = pguard.check_permit_call(B, "tool-req-1", sender=A, inspect=broken)
    assert dec.allowed is False
    assert "failing closed" in dec.reason.lower()


# --- end-to-end PATH shim (libexec/agent-bin/paseo + bin/ade-paseo-guard) ---------------------------------------------

def test_shim_blocks_agent_permit_on_elicitation_short_opts_paseo_host_and_stripped_agent_id(sw):  # noqa: F811
    sw.live(**{A: False, B: False})

    # Elicitation card blocked (exit 4), real paseo never runs permit.
    p = sw.run("permit", "allow", B, "elicitation:call_195963202998480703:6", env={"PASEO_AGENT_ID": A})
    assert p.returncode == 4
    assert "elicitation" in p.stderr.lower()
    assert not any("permit" in c for c in sw.calls())

    # Global -o json / -qo json bypass blocked (HIGH 1).
    p_o = sw.run("-o", "json", "permit", "allow", B, "elicitation:call_1:6", env={"PASEO_AGENT_ID": A})
    assert p_o.returncode == 4
    p_qo = sw.run("-qo", "json", "permit", "allow", B, "--all", env={"PASEO_AGENT_ID": A})
    assert p_qo.returncode == 4
    p_mido = sw.run("permit", "-o", "json", "allow", B, "elicitation:call_1:6", env={"PASEO_AGENT_ID": A})
    assert p_mido.returncode == 4

    # PASEO_HOST env var fails closed even when target would otherwise look local (HIGH 5).
    sw.live(**{A: {"Archived": False, "ParentAgentId": None}, B: {"Archived": False, "ParentAgentId": A}})
    p_host = sw.run("permit", "allow", B, "tool-req-1", env={"PASEO_AGENT_ID": A, "PASEO_HOST": "vps-hub"})
    assert p_host.returncode == 4
    assert "remote" in p_host.stderr.lower()

    # Stripped PASEO_AGENT_ID with another agent-session marker still fails closed (MEDIUM 1).
    stripped_env = _clean_operator_env(sw.env)
    stripped_env["PASEO_WORKSPACE_ID"] = "wks_test123"
    p_strip = subprocess.run(
        [str(SHIM), "permit", "allow", B, "elicitation:call_1:6"],
        capture_output=True,
        text=True,
        env=stripped_env,
        timeout=30,
        check=False,
    )
    assert p_strip.returncode == 4
    assert "elicitation" in p_strip.stderr.lower()

    # Read-only permit ls passes through for agent.
    p_ls = sw.run("permit", "ls", "--json", env={"PASEO_AGENT_ID": A})
    assert p_ls.returncode == 0
    assert ["permit", "ls", "--json"] in sw.calls()


def test_shim_allows_owned_child_tool_permit_and_pops_override_env(sw, tmp_path):  # noqa: F811
    # Replace fake paseo with one that also records ADE_ALLOW_PEER_PERMIT so we assert it is popped (LOW 2).
    env_log = tmp_path / "env_check.json"
    fake_path = sw.bindir / "paseo"
    fake_src = fake_path.read_text()
    inject = (
        f'open({str(env_log)!r}, "w").write(json.dumps({{"allow_peer": os.environ.get("ADE_ALLOW_PEER_PERMIT")}}))\n'
    )
    fake_path.write_text(fake_src.replace('with open(os.environ["FAKE_LOG"], "a") as f:', inject + 'with open(os.environ["FAKE_LOG"], "a") as f:', 1))

    sw.live(**{A: {"Archived": False, "ParentAgentId": None}, B: {"Archived": False, "ParentAgentId": None}})
    # Exact operator override lets non-elicitation permit through AND pops ADE_ALLOW_PEER_PERMIT before execv.
    p_ovr = sw.run(
        "permit", "allow", "-o", "json", B, "tool-req-42",
        env={"PASEO_AGENT_ID": A, "ADE_ALLOW_PEER_PERMIT": f"{B}:tool-req-42"},
    )
    assert p_ovr.returncode == 0, p_ovr.stderr
    assert ["permit", "allow", "-o", "json", B, "tool-req-42"] in sw.calls()
    assert json.loads(env_log.read_text())["allow_peer"] is None

    # Stripped environment (`env -i`) through the agent PATH shim still fails closed (Cursor Security #1).
    op_env = _clean_operator_env(sw.env)
    p_op = subprocess.run(
        [str(SHIM), "permit", "allow", STRANGER, "elicitation:call_1:2"],
        capture_output=True,
        text=True,
        env=op_env,
        timeout=30,
        check=False,
    )
    assert p_op.returncode == 4
    assert "elicitation" in p_op.stderr.lower()


def test_default_inspect_preserves_pending_permission_kind_in_daemon_mode(monkeypatch):
    # Exercises production daemon inspection path enriching stripped `{id, tool}` AND omitted
    # `PendingPermissions` with `kind` from `list_pending_permissions()` (Codex P1 #1 + R4 MEDIUM 1).
    class FakeClient:
        def __init__(self, **_kwargs):
            pass

        def list_pending_permissions(self):
            return [
                {
                    "agentId": B,
                    "request": {"id": "opaque-card-9", "kind": "plan", "toolName": "custom_opaque_tool"},
                },
                {
                    "agentId": B,
                    "request": {"id": "tool-ok-1", "kind": "tool", "toolName": "Bash"},
                },
            ]

    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        # Deliberately omit PendingPermissions on B to prove list_pending_permissions() still enriches it.
        B: {"Id": B, "Archived": False, "ParentAgentId": A},
    }
    monkeypatch.setattr(pguard.sg.paseo_client, "transport_mode", lambda **_kw: "daemon")
    monkeypatch.setattr(pguard.sg.paseo_client, "PaseoClient", FakeClient)
    monkeypatch.setattr(pguard.sg, "paseo_inspect", lambda *_a, **_kw: _make_inspector(records))
    monkeypatch.setattr(pguard.sg, "paseo_ls_label", lambda *_a, **_kw: (lambda _lbl: []))

    inspect_fn, ls_label_fn = pguard.default_inspect_and_ls(env={"PASEO_AGENT_ID": A})
    dec = pguard.check_permit_call(
        B,
        "opaque-card-9",
        sender=A,
        inspect=inspect_fn,
        ls_label=ls_label_fn,
    )
    assert dec.allowed is False
    assert "plan" in dec.reason.lower()

    dec_ok = pguard.check_permit_call(
        B,
        "tool-ok-1",
        sender=A,
        inspect=inspect_fn,
        ls_label=ls_label_fn,
    )
    assert dec_ok.allowed is True
    assert dec_ok.proof == f"parent:{A}"


# --- Claude PreToolUse hook (archived_send_gate.py) -------------------------------------------------------------------

def _run_hook(env: dict[str, str], tool_name: str, tool_input: dict) -> dict | None:
    proc = subprocess.run(
        [sys.executable, str(HOOK)],
        input=json.dumps({"tool_name": tool_name, "tool_input": tool_input}),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def _daemon_hook_env(daemon_url: str, tmp_path: Path, sender: str = A) -> dict[str, str]:
    """Hermetic hook env pointing `ADE_PASEO_URL` at a local AF_UNIX FakeUnixPaseoDaemon (no PATH mutation, no TCP)."""
    env = dict(os.environ)
    for k in (
        "PASEO_HOST",
        "ADE_PASEO_TRANSPORT",
        "ADE_ALLOW_PEER_PERMIT",
        "ADE_ALLOW_ARCHIVED_SEND",
        "ADE_ALLOW_REPLACED_SEND",
    ):
        env.pop(k, None)
    env["PASEO_AGENT_ID"] = sender
    env["ADE_PASEO_URL"] = daemon_url
    env["PASEO_HOME"] = str(tmp_path / "paseo-home")
    env["ADE_SELF_SESSION_STATE"] = str(tmp_path / "state")
    return env


def test_hook_denies_mcp_respond_to_permission_elicitation_and_peer(tmp_path):
    agents = [
        {"id": A, "status": "idle", "labels": {}},
        {"id": B, "status": "idle", "labels": {}},
    ]
    perms = [
        {"agentId": B, "request": {"id": "tool-req-9", "kind": "tool", "toolName": "Bash"}},
    ]
    with FakeUnixPaseoDaemon(tmp_path / "paseo.sock", agents=agents, permissions=perms) as daemon:
        hook_env = _daemon_hook_env(daemon.url, tmp_path)

        out = _run_hook(
            hook_env,
            "mcp__paseo__respond_to_permission",
            {
                "agentId": B,
                "requestId": "elicitation:call_195963202998480703:6",
                "response": {"behavior": "allow", "updatedInput": {"answers": {"q1": "opt1"}}},
            },
        )
        assert out is not None
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "elicitation" in out["hookSpecificOutput"]["permissionDecisionReason"].lower()

        out_peer = _run_hook(
            hook_env,
            "mcp__paseo__respond_to_permission",
            {"agentId": B, "requestId": "tool-req-9", "response": {"behavior": "allow"}},
        )
        assert out_peer is not None
        assert out_peer["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "not the verified parent/lead owner" in out_peer["hookSpecificOutput"]["permissionDecisionReason"]


def test_hook_denies_bash_wrappers_subshells_env_and_allows_owned_child_with_redirections(tmp_path):
    agents = [
        {"id": A, "status": "idle", "labels": {}},
        {"id": B, "status": "idle", "labels": {"paseo.parent-agent-id": A}},
    ]
    perms = [
        {"agentId": B, "request": {"id": "tool-req-55", "kind": "tool", "toolName": "Bash"}},
        {"agentId": B, "request": {"id": "opaque-plan-7", "kind": "plan", "toolName": "custom"}},
    ]
    with FakeUnixPaseoDaemon(tmp_path / "paseo.sock", agents=agents, permissions=perms) as daemon:
        hook_env = _daemon_hook_env(daemon.url, tmp_path)

        # All wrapper / shell-keyword / bash -c / eval / xargs / watch / parallel / interpreter /
        # respond_to_permission (without "permit") / -o / --input / inline PASEO_HOST / PASEO_HOME /
        # unclosed-quote / non-tool opaque card forms blocked.
        blocked_cmds = [
            f"paseo permit allow {B} elicitation:call_9:1",
            f"paseo permit allow {B} opaque-plan-7",
            f"paseo -o json permit allow {B} elicitation:call_9:1",
            f"paseo -qo json permit allow {B} --all",
            f"command paseo permit allow {B} elicitation:call_9:1",
            f"exec paseo permit allow {B} elicitation:call_9:1",
            f"timeout 30 paseo permit allow {B} elicitation:call_9:1",
            f"gtimeout 30 paseo permit allow {B} elicitation:call_9:1",
            f"nohup rtk paseo permit allow {B} elicitation:call_9:1",
            f"if true; then paseo permit allow {B} elicitation:call_9:1; fi",
            f"2>/dev/null paseo permit allow {B} elicitation:call_9:1",
            f'bash -c "paseo permit allow {B} elicitation:call_9:1"',
            f'bash -euo pipefail -c "paseo permit allow {B} elicitation:call_9:1"',
            f'bash -c -- "paseo permit allow {B} elicitation:call_9:1"',
            f'eval "paseo permit allow {B} elicitation:call_9:1"',
            f"xargs -I{{}} paseo permit allow {B} elicitation:call_9:1",
            f"watch 'paseo permit allow {B} elicitation:call_9:1'",
            f"watch --interval 1 paseo permit allow {B} elicitation:call_9:1",
            f"parallel 'paseo permit allow {{}} elicitation:call_9:1' ::: {B}",
            f"parallel paseo permit allow {B} {{}} ::: elicitation:call_9:1",
            f'python3 -c \'import subprocess; subprocess.run(["paseo", "permit", "allow", "{B}", "elicitation:call_9:1"])\'',
            f'python3 -c \'import ade_paseo_client as pc; pc.PaseoClient().call_tool("respond_to_permission", {{"agentId": "{B}"}})\'',
            f'node -e \'exec("paseo permit allow {B} elicitation:call_9:1")\'',
            f'node -e \'rpc("respond_to_permission", "{B}")\'',
            f'env -S "paseo permit allow {B} elicitation:call_9:1"',
            f"env -S \"bash -c 'paseo permit allow {B} elicitation:call_9:1'\"",
            f"sh -lc 'paseo permit allow {B} --all'",
            f"paseo permit allow {B} tool-req-55 --input '{{\"answers\":{{\"q1\":\"yes\"}}}}'",
            f"PASEO_HOST=vps-hub paseo permit allow {B} tool-req-55",
            f"PASEO_HOME=/tmp/fake paseo permit allow {B} tool-req-55",
            f"env -u PASEO_AGENT_ID paseo permit allow {B} tool-req-55",
            f'paseo permit allow {B} "unclosed-quote',
        ]
        for cmd in blocked_cmds:
            out = _run_hook(hook_env, "Bash", {"command": cmd})
            assert out is not None, f"expected deny for: {cmd}"
            assert out["hookSpecificOutput"]["permissionDecision"] == "deny", f"expected deny for: {cmd}"

        # Non-tool opaque card also denied via MCP even for owned child (end-to-end kind preservation).
        out_plan_mcp = _run_hook(
            hook_env,
            "mcp__paseo__respond_to_permission",
            {"agentId": B, "requestId": "opaque-plan-7", "response": {"behavior": "allow"}},
        )
        assert out_plan_mcp is not None
        assert out_plan_mcp["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert "plan" in out_plan_mcp["hookSpecificOutput"]["permissionDecisionReason"].lower()

        # Owned child verified kind='tool' approval allowed through hook (MCP, Bash, and Bash with redirections).
        assert _run_hook(
            hook_env,
            "mcp__paseo__respond_to_permission",
            {"agentId": B, "requestId": "tool-req-55", "response": {"behavior": "allow"}},
        ) is None
        assert _run_hook(hook_env, "Bash", {"command": f"paseo permit allow {B} tool-req-55"}) is None
        assert _run_hook(hook_env, "Bash", {"command": f"paseo permit allow -o json {B} tool-req-55 2>&1"}) is None
        assert _run_hook(hook_env, "Bash", {"command": f"paseo permit allow {B} tool-req-55 > /tmp/out.json"}) is None


# --- Hardening regression tests ---------------------------------------------------------------------------------------

def test_loads_strict_json_enforces_size_depth_constants_dupes_and_surrogates(monkeypatch):
    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "tool-req-99", "kind": "tool", "tool": "Bash"}],
        },
    }

    # Exact UTF-8 1 MiB cap: ASCII over cap and multibyte under char cap but over UTF-8 byte cap.
    ascii_over = '{"a":"' + ("x" * pguard.MAX_INPUT_JSON_BYTES) + '"}'
    utf8_over = '{"a":"' + ("\u00e9" * (pguard.MAX_INPUT_JSON_BYTES // 2 + 1)) + '"}'
    for bad_raw in (ascii_over, utf8_over):
        with pytest.raises(ValueError):
            pguard._loads_strict_json(bad_raw)
        dec = pguard.check_permit_call(
            B, "tool-req-99", input_json=bad_raw, sender=A, inspect=_make_inspector(records), ls_label=lambda _: [],
        )
        assert dec.allowed is False
        assert "malformed --input" in dec.reason.lower()

    # Non-standard constants, float overflow, huge integer, and duplicate keys (including escaped keys).
    bad_inputs = [
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"a": -1e999}',
        '{"a": ' + ("9" * (pguard.MAX_JSON_INT_DIGITS + 1)) + '}',
        '{"answers": {}, "answers": {"q1": "yes"}}',
        '{"\\u0061nswers": {}, "answers": {"q1": "yes"}}',
        '{"updatedInput": {}, "updatedInput": {"answers": {"q1": "yes"}}}',
        '{"a": "\\ud800"}',
        '{"\\ud800": 1}',
        '{"a": ["\\udc00"]}',
        '"\\ud800"',
        '"\\udc00"',
        "\ud800",
        "[" * (pguard.MAX_JSON_DEPTH + 1) + "]" * (pguard.MAX_JSON_DEPTH + 1),
        '{"a": [' + ",".join(["{}"] * pguard.MAX_WALK_NODES) + "]}",
    ]
    for bad_raw in bad_inputs:
        with pytest.raises(ValueError):
            pguard._loads_strict_json(bad_raw)
        dec = pguard.check_permit_call(
            B, "tool-req-99", input_json=bad_raw, sender=A, inspect=_make_inspector(records), ls_label=lambda _: [],
        )
        assert dec.allowed is False, f"expected refusal for input_json={bad_raw[:60]!r}"

    # Non-string input_json fails closed in check_permit_call.
    dec_nonstr = pguard.check_permit_call(
        B, "tool-req-99", input_json=123, sender=A, inspect=_make_inspector(records), ls_label=lambda _: [],
    )
    assert dec_nonstr.allowed is False
    assert "malformed --input" in dec_nonstr.reason.lower()

    # Valid boundary depth (64), brackets/escaped quotes inside strings, and valid UTF-16 surrogate pair pass.
    assert pguard._loads_strict_json("[" * pguard.MAX_JSON_DEPTH + "]" * pguard.MAX_JSON_DEPTH) is not None
    assert pguard._loads_strict_json('{"a": "' + ("[\\\"" * 40) + '\\\\"}')["a"].endswith("\\")
    assert pguard._loads_strict_json('"\\ud83d\\ude00"') == "\U0001f600"

    # Decoder RecursionError fails closed cleanly in both helper and check_permit_call.
    def _boom(*_a, **_kw):
        raise RecursionError("simulated stack overflow")

    monkeypatch.setattr(pguard.json, "loads", _boom)
    dec_rec = pguard.check_permit_call(
        B, "tool-req-99", input_json='{"ok": true}', sender=A, inspect=_make_inspector(records), ls_label=lambda _: [],
    )
    assert dec_rec.allowed is False
    assert "malformed --input" in dec_rec.reason.lower()


def test_input_json_cannot_shadow_response_answers_and_non_dict_response_rejected():
    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "tool-req-99", "kind": "tool", "tool": "Bash"}],
        },
    }
    dec_shadow = pguard.check_permit_call(
        B,
        "tool-req-99",
        response={"updatedInput": {"answers": {"q1": "yes"}}},
        input_json="{}",
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _: [],
    )
    assert dec_shadow.allowed is False
    assert "answers" in dec_shadow.reason.lower()

    for bad_resp in ("allow", ["answers"], 42, True):
        dec_bad = pguard.check_permit_call(
            B,
            "tool-req-99",
            response=bad_resp,
            sender=A,
            inspect=_make_inspector(records),
            ls_label=lambda _: [],
        )
        assert dec_bad.allowed is False


def test_iterative_walkers_handle_deep_cyclic_dag_and_bad_elicitation_inputs():
    # Deeply nested response and pending_request fail closed without RecursionError.
    deep_resp: dict = {"command": "ls"}
    for _ in range(pguard.MAX_JSON_DEPTH + 10):
        deep_resp = {"updatedInput": deep_resp}
    assert "depth" in pguard._dict_has_question_payload(deep_resp).lower()
    assert pguard.is_elicitation_request("tool-req-1", response=deep_resp)

    deep_pending: dict = {"kind": "tool", "tool": "Bash"}
    for _ in range(pguard.MAX_JSON_DEPTH + 10):
        deep_pending = {"request": deep_pending}
    assert "depth" in pguard._pending_item_is_elicitation(deep_pending).lower()
    assert pguard.is_elicitation_request("tool-req-1", pending_request=deep_pending)

    # Cyclic dicts fail closed safely.
    cyc_resp: dict = {}
    cyc_resp["updatedInput"] = cyc_resp
    assert "cyclic" in pguard._dict_has_question_payload(cyc_resp).lower()

    cyc_pending: dict = {"kind": "tool"}
    cyc_pending["request"] = cyc_pending
    assert "cyclic" in pguard._pending_item_is_elicitation(cyc_pending).lower()

    # Non-cyclic shared diamond is allowed (active-ancestor tracking, not global visited).
    shared = {"command": "ls"}
    assert pguard._dict_has_question_payload({"input": shared, "updatedInput": shared}) == ""

    # Exponential DAG hits MAX_WALK_NODES and fails closed.
    dag: dict = {}
    for _ in range(15):
        dag = {"input": dag, "updatedInput": dag}
    assert "node count" in pguard._dict_has_question_payload(dag).lower()

    # Bad keys, non-dict metadata, conflicting kind/Kind, and non-string metadata fail closed.
    assert pguard._dict_has_question_payload({"\u200banswers": {"q1": "y"}})
    assert pguard._dict_has_question_payload({123: "v"})
    assert pguard._dict_has_question_payload("not-a-dict")
    assert pguard._pending_item_is_elicitation("not-a-dict")
    assert pguard._pending_item_is_elicitation({"kind": "tool", "Kind": "plan"})
    assert pguard._pending_item_is_elicitation({"kind": 123})
    assert pguard._pending_item_is_elicitation({"kind": "tool", "tool": ["ask_question"]})
    assert pguard._pending_item_is_elicitation({"kind": "tool", "request": "bad"})
    assert pguard._pending_item_is_elicitation({"kind": "tool\u200b", "tool": "Bash"})

    # is_elicitation_request rejects non-str, whitespace-only, control/bidi/surrogate/Zl/Zp/homoglyph whitespace.
    for bad_req in (
        123,
        "   ",
        "req\x00id",
        "req\x1b[31mid",
        "req\u202eid",
        "req\ud800id",
        "req\u2028id",
        "req\u2029id",
        "req\u00a0id",
        "\u3000",
        "\u2800",
        "\u200b",
        "\ufeffreq",
    ):
        assert pguard.is_elicitation_request(bad_req), f"expected fail-closed for {bad_req!r}"


def test_parse_permit_argv_and_check_permit_call_input_and_sanitization_guards(monkeypatch):
    # Non-list, non-str, and NUL-bearing argv fail closed via parse_error.
    for bad_argv in ("permit allow a b", ["permit", "allow", 123, "r"], ["permit", "allow", "a\x00b", "r"]):
        cmd = pguard.parse_permit_argv(bad_argv)
        assert cmd.verb is not None
        assert cmd.parse_error
        dec = pguard.check_permit_call(cmd.target, cmd.request_id, sender=A, parse_error=cmd.parse_error)
        assert dec.allowed is False

    # Unrecognized option with ANSI/bidi/URL secrets is sanitized in parse_error and reason.
    evil_opt = "--x\x1b]0;pwn\x07\x1b[31m\u202ehttps://user:sec@host.invalid:8443/p?tok=abc#frag"
    cmd_evil = pguard.parse_permit_argv(["permit", "allow", evil_opt, B, "req-1"])
    assert "\x1b" not in cmd_evil.parse_error
    assert "\u202e" not in cmd_evil.parse_error
    assert "sec@" not in cmd_evil.parse_error
    assert "tok=abc" not in cmd_evil.parse_error
    assert "#frag" not in cmd_evil.parse_error

    # Control/bidi/surrogates/non-str in target, request_id, sender, allow_peer_override fail closed cleanly.
    for bad_id in (123, "a\x00b", "a\x1b[31mb", "a\u202eb", "a\ud800b", "a\u2028b", "a\u2029b", "\u200b", "\u00a0"):
        assert pguard.check_permit_call(bad_id, "r1", sender=A).allowed is False
        assert pguard.check_permit_call(B, bad_id, sender=A).allowed is False
        assert pguard.check_permit_call(B, "r1", sender=bad_id, require_agent_caller=False).allowed is False
        assert pguard.check_permit_call(B, "r1", sender=A, allow_peer_override=bad_id).allowed is False

    # Sanitization of remote_host, paseo_home, parse_error, and exception messages.
    dec_host = pguard.check_permit_call(
        B, "r1", sender=A,
        remote_host="\x1b]0;t\x07\x1b[31m\u202ehttps://alice:pw@vps.invalid:9000/api?k=s3cr3t#frag",
    )
    assert dec_host.allowed is False
    for leak in ("\x1b", "\u202e", "alice:pw@", "k=s3cr3t", "#frag"):
        assert leak not in dec_host.reason

    dec_bare_host = pguard.check_permit_call(B, "r1", sender=A, remote_host="alice:pw@vps.invalid?tok=xyz#f")
    assert dec_bare_host.allowed is False
    for leak in ("alice:pw@", "tok=xyz", "#f"):
        assert leak not in dec_bare_host.reason

    dec_home = pguard.check_permit_call(
        B, "r1", sender=A,
        paseo_home="\x1b[31m\u202ealt-home\x07 https://u:p@h.invalid/?t=1#f",
    )
    assert dec_home.allowed is False
    for leak in ("\x1b", "\u202e", "\x07", "u:p@", "t=1", "#f"):
        assert leak not in dec_home.reason

    dec_pe = pguard.check_permit_call(
        B, "r1", sender=A,
        parse_error="\x1b[31m\u202ebad https://u:p@h.invalid/?t=1#f",
    )
    assert dec_pe.allowed is False
    for leak in ("\x1b", "\u202e", "u:p@", "t=1", "#f"):
        assert leak not in dec_pe.reason

    # Catch (OSError, ValueError, TypeError, OverflowError, RecursionError) from inspect and owner_proof.
    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "tool-req-99", "kind": "tool", "tool": "Bash"}],
        },
    }
    for exc_cls in (OSError, ValueError, TypeError, OverflowError, RecursionError):
        def _bad_inspect(_ident, _e=exc_cls):
            raise _e("\x1b[31mboom https://u:p@h.invalid/?tok=z#f")

        dec_i = pguard.check_permit_call(B, "tool-req-99", sender=A, inspect=_bad_inspect, ls_label=lambda _: [])
        assert dec_i.allowed is False
        for leak in ("\x1b", "u:p@", "tok=z", "#f"):
            assert leak not in dec_i.reason

        def _bad_owner(*_a, _e=exc_cls, **_kw):
            raise _e("\x1b[31mowner https://u:p@h.invalid/?tok=z#f")

        monkeypatch.setattr(pguard.sg, "owner_proof", _bad_owner)
        dec_o = pguard.check_permit_call(
            B, "tool-req-99", sender=A, inspect=_make_inspector(records), ls_label=lambda _: [],
        )
        assert dec_o.allowed is False
        for leak in ("\x1b", "u:p@", "tok=z", "#f"):
            assert leak not in dec_o.reason

    # Non-list / non-dict PendingPermissions fail closed even when allow_peer_override is set.
    for bad_pp in (123, "bad", {}, False, ["not-a-dict"]):
        bad_records = {
            A: {"Id": A, "Archived": False, "ParentAgentId": None},
            B: {"Id": B, "Archived": False, "ParentAgentId": A, "PendingPermissions": bad_pp},
        }
        dec_pp = pguard.check_permit_call(
            B, "tool-req-99", sender=A,
            inspect=_make_inspector(bad_records), ls_label=lambda _: [],
            allow_peer_override=f"{B}:tool-req-99",
        )
        assert dec_pp.allowed is False


def test_merge_raw_pending_permissions_and_default_inspect_validation(monkeypatch):
    # bool / non-dict records, bad Id, and truthy/falsy non-list PendingPermissions raise ValueError.
    for bad_rec in (True, False, None, 123, "rec", [], {"PendingPermissions": []}):
        with pytest.raises(ValueError):
            pguard._merge_raw_pending_permissions(bad_rec, [])

    for bad_pp in (123, "bad", {}, False, 0, True):
        with pytest.raises(ValueError):
            pguard._merge_raw_pending_permissions({"Id": B, "PendingPermissions": bad_pp}, [])

    # Control/bidi/surrogate chars in agentId / req id rejected.
    with pytest.raises(ValueError):
        pguard._merge_raw_pending_permissions(
            {"Id": B, "PendingPermissions": []},
            [{"agentId": B + "\x1b", "request": {"id": "r1", "kind": "tool"}}],
        )
    with pytest.raises(ValueError):
        pguard._merge_raw_pending_permissions(
            {"Id": B, "PendingPermissions": []},
            [{"agentId": B, "request": {"id": "r1\u202e", "kind": "tool"}}],
        )

    # Non-tool kind on existing record is preserved if raw list reports kind="tool".
    merged = pguard._merge_raw_pending_permissions(
        {"Id": B, "PendingPermissions": [{"id": "r1", "kind": "plan"}]},
        [{"agentId": B, "request": {"id": "r1", "kind": "tool"}}],
    )
    assert merged["PendingPermissions"][0]["kind"] == "plan"

    # default_inspect_and_ls validates `paseo` binary arg in both cli and daemon modes.
    for mode in ("cli", "daemon"):
        monkeypatch.setattr(pguard.sg.paseo_client, "transport_mode", lambda _m=mode, **_kw: _m)
        for bad_bin in ("", " paseo", "paseo ", "paseo\x00", "paseo\x1b[31m", "paseo\u202e", "paseo\ud800", 123):
            with pytest.raises(ValueError):
                pguard.default_inspect_and_ls(paseo=bad_bin, env={})

    # Daemon kind_preserving_inspect rejects bool / non-dict records from base_inspect.
    monkeypatch.setattr(pguard.sg.paseo_client, "transport_mode", lambda **_kw: "daemon")
    monkeypatch.setattr(pguard.sg, "paseo_inspect", lambda *_a, **_kw: (lambda _ident: True))
    monkeypatch.setattr(pguard.sg, "paseo_ls_label", lambda *_a, **_kw: (lambda _lbl: []))
    inspect_fn, ls_fn = pguard.default_inspect_and_ls(env={"PASEO_AGENT_ID": A})
    with pytest.raises(ValueError):
        inspect_fn(B)
    dec = pguard.check_permit_call(B, "tool-req-1", sender=A, inspect=inspect_fn, ls_label=ls_fn)
    assert dec.allowed is False


def test_duplicate_pending_permission_id_fails_closed():
    parent = {"Id": A, "Archived": False, "ParentAgentId": None}
    child = {"Id": B, "Archived": False, "ParentAgentId": A, "PendingPermissions": []}
    dup_items = [
        {"agentId": B, "request": {"id": "req-1", "kind": "question", "tool": "AskUserQuestion"}},
        {"agentId": B, "request": {"id": "req-1", "kind": "tool", "tool": "Bash"}},
    ]
    with pytest.raises(ValueError, match="duplicate pending permission id in list_pending_permissions"):
        pguard._merge_raw_pending_permissions(child, dup_items)

    # Reverse order and id/requestId alias collision also fail closed.
    with pytest.raises(ValueError, match="duplicate pending permission id in list_pending_permissions"):
        pguard._merge_raw_pending_permissions(child, list(reversed(dup_items)))
    with pytest.raises(ValueError, match="duplicate pending permission id in list_pending_permissions"):
        pguard._merge_raw_pending_permissions(
            child,
            [
                {"agentId": B, "request": {"id": "req-1", "kind": "question", "tool": "AskUserQuestion"}},
                {"agentId": B, "request": {"requestId": "req-1", "kind": "tool", "tool": "Bash"}},
            ],
        )

    # check_permit_call fails closed when inspect uses _merge_raw_pending_permissions on duplicate req_id.
    def dup_inspect(ident: str) -> dict:
        if ident == A:
            return parent
        return pguard._merge_raw_pending_permissions(child, dup_items)

    dec = pguard.check_permit_call(B, "req-1", sender=A, inspect=dup_inspect, ls_label=lambda _: [])
    assert dec.allowed is False
    assert "duplicate pending permission id" in dec.reason.lower()

    # Same request id on a different agentId is ignored and does not collide.
    merged = pguard._merge_raw_pending_permissions(
        child,
        [
            {"agentId": A, "request": {"id": "req-1", "kind": "question", "tool": "AskUserQuestion"}},
            {"agentId": B, "request": {"id": "req-1", "kind": "tool", "tool": "Bash"}},
        ],
    )
    assert merged["PendingPermissions"] == [{"id": "req-1", "kind": "tool", "tool": "Bash"}]


def test_loads_strict_json_rejects_bool_and_invalid_limit_params():
    for param in ("max_bytes", "max_depth", "max_nodes"):
        for bad_val in (True, False, 0, -1, 1.5, "10", None):
            with pytest.raises(ValueError, match=f"{param} must be a positive int"):
                pguard._loads_strict_json("{}", **{param: bad_val})


def test_sanitize_for_reason_strips_dcs_trailing_paren_and_non_rfc_slash_passwords():
    assert pguard._sanitize_for_reason("a\x1bP1;2qdata\x1b\\b") == "ab"
    assert pguard._sanitize_for_reason("a\x1b^priv\x1b\\b") == "ab"
    assert pguard._sanitize_for_reason("a\x1b_apc\x07b") == "ab"
    assert pguard._sanitize_for_reason("a\x1bXsos") == "a"
    assert pguard._sanitize_for_reason("(https://u:pw@ex.com/p?t=1#f)") == "(https://ex.com/p)"
    assert pguard._sanitize_for_reason("https://u:p/w@ex.com/p?t=1#f") == "https://ex.com/p"
    assert pguard._sanitize_for_reason("https://u:123/a/b@ex.com/p?t=1#f") == "https://ex.com/p"
    assert pguard._sanitize_for_reason("https://u:123/@ex.com/p?t=1#f") == "https://ex.com/p"
    assert pguard._sanitize_for_reason("https://u:123/@localhost/p?t=1#f") == "https://localhost/p"
    assert pguard._sanitize_for_reason("https://u:123/@127.0.0.1:8080/p?t=1#f") == "https://127.0.0.1:8080/p"
    assert pguard._sanitize_for_reason("https://u:123/@[::1]:8080/p?t=1#f") == "https://[::1]:8080/p"
    assert pguard._sanitize_for_reason("https://u:123/a/b@intranet/p?t=1#f") == "https://intranet/p"
    assert pguard._sanitize_for_reason("https://u:123/w@alice:pw@bad[::1/p?t=1#f") == "https://bad[::1/p"
    assert pguard._sanitize_for_reason("https://u:p/w@ex.com/@alice/r?t=1#f") == "https://ex.com/@alice/r"
    assert pguard._sanitize_for_reason("https://host:8080/@alice/r") == "https://host:8080/@alice/r"
    assert pguard._sanitize_for_reason("https://host:8080/@alice/r?t=1#f") == "https://host:8080/@alice/r"
    assert (
        pguard._sanitize_for_reason("https://example.com:8080/@example.org/x?t=1#f")
        == "https://example.com:8080/@example.org/x"
    )
    assert (
        pguard._sanitize_for_reason("https://api.example.com:8080/users/alice@example.org")
        == "https://api.example.com:8080/users/alice@example.org"
    )


def test_dict_has_question_payload_descends_into_lists_and_tuples():
    assert "answers" in pguard._dict_has_question_payload({"updatedInput": [{"answers": {"q": "yes"}}]}).lower()
    assert "answers" in pguard._dict_has_question_payload({"updatedInput": ({"answers": {"q": "yes"}},)}).lower()
    assert "selectedactionid" in pguard._dict_has_question_payload({"updatedInput": [[{"selectedActionId": "ok"}]]}).lower()
    assert (
        "answers"
        in pguard._dict_has_question_payload({"updatedInput": [{"updatedInput": [{"answers": {"q": "yes"}}]}]}).lower()
    )
    assert pguard._dict_has_question_payload({"updatedInput": [None, "ok", {"command": "ls"}]}) == ""

    shared_list = [{"command": "ls"}]
    assert pguard._dict_has_question_payload({"input": shared_list, "updatedInput": shared_list}) == ""

    cyc_list: list = []
    cyc_list.append(cyc_list)
    assert "cyclic" in pguard._dict_has_question_payload({"updatedInput": cyc_list}).lower()

    deep_list: list = [{"command": "ls"}]
    for _ in range(pguard.MAX_JSON_DEPTH + 5):
        deep_list = [deep_list]
    assert "depth" in pguard._dict_has_question_payload({"updatedInput": deep_list}).lower()

    wide_list = [{}] * (pguard.MAX_WALK_NODES + 1)
    assert "node count" in pguard._dict_has_question_payload({"updatedInput": wide_list}).lower()

    records = {
        A: {"Id": A, "Archived": False, "ParentAgentId": None},
        B: {
            "Id": B,
            "Archived": False,
            "ParentAgentId": A,
            "PendingPermissions": [{"id": "tool-req-99", "kind": "tool", "tool": "Bash"}],
        },
    }
    dec = pguard.check_permit_call(
        B,
        "tool-req-99",
        response={"updatedInput": [{"answers": {"q": "yes"}}]},
        sender=A,
        inspect=_make_inspector(records),
        ls_label=lambda _: [],
    )
    assert dec.allowed is False
    assert "answers" in dec.reason.lower()
