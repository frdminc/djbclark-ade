"""libexec/agent-bin/paseo + bin/ade-paseo-guard: the archived-send guard in the send path itself (ls-06, 2026-11-14), and the
ADE_ALLOW_REPLACED_SEND override. Offline: a fake `paseo` that records every call, a throwaway succession ledger."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))
import ade_send_guard as guard  # noqa: E402
from test_archived_send_guard import chain3, inspector, world  # noqa: E402,F401  (the fixture is reused as is)
from test_ade_lead_succession import A, B, C, D, STRANGER, write_link  # noqa: E402

AGENT_BIN = ROOT / "libexec" / "agent-bin"
SHIM = AGENT_BIN / "paseo"
HELPER = ROOT / "bin" / "ade-paseo-guard"

# The real paseo, as far as the shim can tell: it logs every call (argv and stdin) and answers `agent inspect` from FAKE_AGENTS.
FAKE = """#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
rec = {"argv": a, "real_env": os.environ.get("ADE_REAL_PASEO"), "depth": os.environ.get("ADE_PASEO_SHIM_DEPTH"),
       "hops": os.environ.get("ADE_PASEO_SHIM_HOPS"), "pid": os.environ.get("ADE_PASEO_SHIM_PID"),
       "hops_pid": os.environ.get("ADE_PASEO_SHIM_HOPS_PID"), "me": os.getpid(), "total": os.environ.get("ADE_PASEO_SHIM_TOTAL"),
       "total_t": os.environ.get("ADE_PASEO_SHIM_TOTAL_T"), "origin": os.environ.get("PASEO_SEND_ORIGIN")}
if "--stdin" in a:
    rec["stdin"] = sys.stdin.read()
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(rec) + "\\n")
if a[:2] == ["daemon", "status"]:  # the capability probe of bin/ade_send_origin.py
    print(json.dumps({"daemonVersion": "0.21.1", "features": {"systemMessageOrigin": os.environ.get("FAKE_ORIGIN_FEATURE") == "1"}}))
    sys.exit(0)
if "send" in a and os.environ.get("PASEO_SEND_ORIGIN") and os.environ.get("FAKE_ORIGIN_REJECT") == "1":  # a daemon rolled back under a warm cache
    sys.stderr.write("Update the Paseo host to send messages with a system origin (--origin)\\n")
    sys.exit(1)
if "send" in a and os.environ.get("FAKE_SELF_KILL"):  # the real paseo killed by a signal
    import signal
    os.kill(os.getpid(), signal.SIGTERM)
agents = json.load(open(os.environ["FAKE_AGENTS"]))
if a[:2] == ["agent", "inspect"]:
    hit = [k for k in agents if k == a[2]] or [k for k in agents if k.startswith(a[2])]  # an exact id, else a unique prefix
    if len(hit) == 1:
        v = agents[hit[0]]
        print(json.dumps({"Id": hit[0], "ParentAgentId": None, **(v if isinstance(v, dict) else {"Archived": v})}))
        sys.exit(0)
    sys.stderr.write("Agent not found: %s\\n" % a[2:3])
    sys.exit(1)
if a[:1] == ["ls"] and "--label" in a:  # the server-side label filter: FAKE_LABELS maps "K=V" to agent ids
    if os.environ.get("FAKE_LS_FAIL"):
        sys.stderr.write("daemon down\\n")
        sys.exit(1)
    labels = json.load(open(os.environ["FAKE_LABELS"])) if os.environ.get("FAKE_LABELS") else {}
    print(json.dumps([{"id": i, "status": "closed"} for i in labels.get(a[a.index("--label") + 1], [])]))
    sys.exit(0)
print("real paseo ran: " + " ".join(a))
sys.exit(int(os.environ.get("FAKE_RC", "0")))
"""
# a `paseo` that counts how often the PATH resolves to it, then runs the shim: it is first on PATH in the recursion test
TRACE = """#!/bin/sh
echo "$@" >> "$TRACE_LOG"
exec "$SHIM_UNDER_TEST" "$@"
"""


@pytest.fixture
def sw(world, tmp_path):  # noqa: F811
    """`world` with the richer fake installed and the shim directory first on PATH."""
    (world.bindir / "paseo").write_text(FAKE)
    world.log = tmp_path / "fake.log"
    world.override_log = tmp_path / "state" / "overrides.jsonl"
    world.env = {**world.env, "PATH": f"{AGENT_BIN}:{world.bindir}:{os.environ['PATH']}", "FAKE_LOG": str(world.log),
                 "ADE_SEND_GUARD_LOG": str(world.override_log), "ADE_PYTHON": sys.executable,
                 "ADE_NO_TEMP_STEER": "1", "ADE_SEND_ORIGIN_OFF": "", "ADE_STATE_DIR": str(tmp_path / "ade-state"),
                 "FAKE_ORIGIN_FEATURE": "1"}
    for k in (guard.ALLOW_ENV, guard.ALLOW_REPLACED_ENV, guard.SENDER_ENV, "FAKE_LABELS", "FAKE_LS_FAIL", "PASEO_SEND_ORIGIN",
              "ADE_REAL_PASEO", "BASH_ENV", "ENV"):  # a startup file may rewrite PATH
        world.env.pop(k, None)
    world.live()

    def run(*args, env=None, input=None, shim=SHIM, timeout=60):
        return subprocess.run([str(shim), *args], capture_output=True, text=True, env={**world.env, **(env or {})}, input=input,
                              timeout=timeout, check=False)

    def calls():  # every recorded argv, in order
        return [json.loads(x)["argv"] for x in world.log.read_text().splitlines()] if world.log.exists() else []

    def sends():  # the recorded `send` calls only
        return [c for c in calls() if "send" in c and c[:2] != ["agent", "inspect"]]
    world.run, world.calls, world.sends = run, calls, sends
    return world


# --- a non-send is untouched ------------------------------------------------------------------------------------------

def test_a_non_send_passes_through_untouched_with_argv_stdin_and_exit_code(sw):
    sw.live(**{A: True})
    p = sw.run("ls", "-a", "-g", "--json", "--stdin", env={"FAKE_RC": "7"}, input="piped text")
    assert p.returncode == 7 and p.stdout == "real paseo ran: ls -a -g --json --stdin\n"
    rec = [json.loads(x) for x in sw.log.read_text().splitlines()]
    assert [(r["argv"], r["stdin"]) for r in rec] == [(["ls", "-a", "-g", "--json", "--stdin"], "piped text")]
    assert rec[0]["real_env"] is None  # ls-07: the real path is named to the helper alone, never to a paseo that may start a daemon


def test_a_non_send_never_probes_and_needs_no_python(sw):
    sw.live(**{A: True})
    p = sw.run("agent", "inspect", A, "--json", env={"ADE_PYTHON": "/nonexistent/python"})  # a probe by the caller itself
    assert p.returncode == 0 and sw.calls() == [["agent", "inspect", A, "--json"]]  # no extra inspect, no fail-open note
    assert "unguarded" not in p.stderr


def test_a_word_send_that_is_not_the_verb_passes_after_judging_nothing(sw):
    sw.live(**{A: True})
    p = sw.run("logs", A, "--filter", "send")
    assert p.returncode == 0 and sw.calls() == [["logs", A, "--filter", "send"]]


# --- the decision, in the send path ----------------------------------------------------------------------------------

def test_a_live_target_passes_unchanged(sw):
    sw.live(**{A: False})
    argv = ["send", "--json", "--no-wait", "--", A, "hello there"]
    p = sw.run(*argv, env={"ADE_LOCAL_HOST": "vps-hub", "ADE_LOCAL_SERVER_ID": "srv_VPS"})
    assert p.returncode == 0 and sw.sends() == [argv]
    assert p.stderr == f"ade-paseo-guard: target {A} found on vps-hub (srv_VPS)\n"


def test_an_unknown_target_passes_and_the_real_paseo_reports_it(sw):
    p = sw.run("send", STRANGER, "hi", env={"ADE_LOCAL_HOST": "vps-hub", "ADE_LOCAL_SERVER_ID": "srv_VPS"})
    assert sw.sends() == [["send", STRANGER, "hi"]] and p.returncode == 0 and p.stderr == ""


def test_a_replaced_target_is_redirected_and_the_real_paseo_receives_the_successor(sw):
    chain3(sw)
    sw.live(**{A: True, B: True, C: True, D: False})
    p = sw.run("send", "--json", "--no-wait", "--prompt", f"ack {A}", "--", A, "-x")
    assert p.returncode == 0
    assert sw.sends() == [["send", "--json", "--no-wait", "--prompt", f"ack {A}", "--", D, "-x"]]  # only the target word changed
    assert f"{A} was replaced by {D}; sending to {D}" in p.stderr


@pytest.mark.parametrize("flags", [("--behavior", "steer"), ("--behavior=interrupt",)])
def test_control_is_refused_on_a_redirect_without_reloading(sw, flags):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False})
    result = sw.run("send", "--json", A, *flags, "--prompt", "hold")
    assert result.returncode == guard.EXIT_REFUSED
    assert B in result.stderr and "bin/ade-revive" in result.stderr
    assert not sw.sends()
    assert not any("reload" in argv for argv in sw.calls())


def test_redirect_ignores_behavior_shaped_prompt_values(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False})
    result = sw.run("send", "--behavior", "queue", A, "--prompt", "--behavior=interrupt")
    assert result.returncode == 0
    assert sw.sends() == [["send", "--behavior", "queue", B, "--prompt", "--behavior=interrupt"]]


def test_a_resurrected_ex_lead_is_redirected_too(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    p = sw.run("agent", "send", A, "hi")
    assert sw.sends() == [["agent", "send", B, "hi"]] and p.returncode == 0


def test_an_archived_target_is_refused_with_exit_4_and_nothing_is_sent(sw):
    sw.live(**{A: True})
    p = sw.run("send", "--no-wait", A, "hi")
    assert p.returncode == 4 and sw.sends() == []
    assert "archived" in p.stderr and guard.ALLOW_ENV in p.stderr and "nothing was sent" in p.stderr
    assert "your own archived worker" in p.stderr and "2026-11-21" in p.stderr


def test_an_archived_successor_and_a_cyclic_ledger_are_refused(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: True})
    assert sw.run("send", A, "hi").returncode == 4
    write_link(sw.state, sw.home, B, A)
    sw.live(**{A: False, B: False})
    assert sw.run("send", A, "hi").returncode == 4 and sw.sends() == []


def test_a_message_that_holds_another_id_never_counts_as_a_target(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False})  # A is archived and replaced
    for argv in (["send", "--no-wait", "--", B, "--prompt", f"ack {A}"], ["send", B, f"LEAD {B} took over from {A}"],
                 ["send", "--prompt", f"ack {A}", B]):
        sw.log.unlink(missing_ok=True)
        p = sw.run(*argv)
        assert p.returncode == 0 and sw.sends() == [argv] and "replaced" not in p.stderr
        assert ["agent", "inspect", A, "--json"] not in sw.calls()  # the message's id is not even looked up


def test_the_other_daemon_options_pass_through_unjudged(sw):
    sw.live(**{A: True})
    # --home (isolated local test home) still passes through unjudged.
    for argv in (["send", "--home", "/x/.paseo", A, "hi"], ["--home=/x", "agent", "send", A, "hi"]):
        sw.log.unlink(missing_ok=True)
        p = sw.run(*argv)
        assert p.returncode == 0 and sw.calls() == [argv], argv  # no inspect call, argv as given
    # --host (remote daemon) IS now inspected on the remote daemon and refused when Archived (CRITICAL-3 / ls-02).
    for argv in (["send", "--host", "other:6767", "--", A, "hi"], ["send", "--host=other", A, "hi"],
                 ["--host", "other:6767", "send", A, "hi"]):
        sw.log.unlink(missing_ok=True)
        p = sw.run(*argv)
        assert p.returncode == 4 and sw.sends() == [], argv


def test_a_global_option_before_the_verb_is_parsed_like_the_hook(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False, C: True})
    for pre in (["--json"], ["-o", "json"], ["--format", "json", "-q"], ["--no-headers", "--no-color"]):
        sw.log.unlink(missing_ok=True)
        assert sw.run(*pre, "send", A, "hi").returncode == 0
        assert sw.sends() == [[*pre, "send", B, "hi"]]
        sw.log.unlink(missing_ok=True)
        assert sw.run(*pre, "agent", "send", C, "hi").returncode == 4 and sw.sends() == []


def test_a_send_without_a_target_passes(sw):
    p = sw.run("send")
    assert p.returncode == 0 and sw.calls() == [["send"]]


def test_the_guard_reuses_the_hooks_parser_not_a_copy():
    text = HELPER.read_text()
    assert "gate.locate_send" in text and "GLOBAL_VALUE_FLAGS" not in text and "\nVALUE_FLAGS" not in text and "\nOTHER_DAEMON" not in text


# --- the overrides ---------------------------------------------------------------------------------------------------

def test_the_operator_archived_override_resumes_an_archived_agent_naming_it(sw):
    sw.live(**{A: True})
    p = sw.run("send", A, "hi", env={guard.ALLOW_ENV: A})
    assert p.returncode == 0 and sw.sends() == [["send", A, "hi"]]
    sw.log.unlink()
    assert sw.run("send", A, "hi", env={guard.ALLOW_ENV: "1"}).returncode == 4  # `1` names nobody


def test_a_lead_resumes_its_own_archived_worker_by_a_plain_send_and_it_is_logged(sw):
    sw.live(**{A: True, B: False})  # the sender B is a live agent
    sw.label({f"ade.lead={B}": [A]})
    p = sw.run("send", "--no-wait", A, "continue", env={guard.SENDER_ENV: B})
    assert p.returncode == 0 and sw.sends() == [["send", "--no-wait", A, "continue"]]
    line = json.loads(sw.override_log.read_text())
    assert (line["override"], line["sender"], line["target"], line["proof"]) == ("owner", B, A, f"label:ade.lead={B}")


def test_another_agents_or_no_sender_archived_worker_is_refused_at_the_shim(sw):
    sw.live(**{A: True})
    sw.label({f"ade.lead={B}": [A]})
    for env in ({guard.SENDER_ENV: C}, {}):
        p = sw.run("send", A, "hi", env=env)
        assert p.returncode == 4 and sw.sends() == [] and not sw.override_log.exists()


def test_the_shim_fails_closed_for_ownership_when_the_label_listing_fails(sw):
    sw.live(**{A: True})
    sw.label({f"ade.lead={B}": [A]})
    p = sw.run("send", A, "hi", env={guard.SENDER_ENV: B, "FAKE_LS_FAIL": "1"})
    assert p.returncode == 4 and sw.sends() == []


def test_an_owned_worker_a_handoff_replaced_is_redirected_by_the_shim_not_resumed(sw):
    write_link(sw.state, sw.home, A, D)
    sw.live(**{A: True, D: False})
    sw.label({f"ade.lead={B}": [A]})
    p = sw.run("send", A, "hi", env={guard.SENDER_ENV: B})
    assert p.returncode == 0 and sw.sends() == [["send", D, "hi"]] and not sw.override_log.exists()


def test_the_replaced_override_sends_to_a_live_replaced_agent_and_logs_one_line(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    p = sw.run("send", "--no-wait", "--", A, "secret message text", env={guard.ALLOW_REPLACED_ENV: A})
    assert p.returncode == 0 and sw.sends() == [["send", "--no-wait", "--", A, "secret message text"]] and "replaced by" not in p.stderr
    line = json.loads(sw.override_log.read_text())
    assert line["target"] == A and line["successor"] == B and line["argv0"] == "ade-paseo-guard"
    assert isinstance(line["pid"], int) and line["ts"].endswith("Z") and line["override"] == guard.ALLOW_REPLACED_ENV
    assert "secret message text" not in sw.override_log.read_text() and len(sw.override_log.read_text().splitlines()) == 1
    assert stat.S_IMODE(sw.override_log.stat().st_mode) == 0o600 and stat.S_IMODE(sw.override_log.parent.stat().st_mode) == 0o700


@pytest.mark.parametrize("value", ["1", "true", B, "11111111", "11111111-0000-4000-8000-00000000000", " ", "x" + "1" * 8])
def test_a_wrong_replaced_override_changes_nothing(sw, value):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    p = sw.run("send", A, "hi", env={guard.ALLOW_REPLACED_ENV: value})
    assert sw.sends() == [["send", B, "hi"]] and "replaced by" in p.stderr and not sw.override_log.exists()


def test_the_replaced_override_needs_the_target_to_be_live(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False})  # replaced AND archived: a send would un-archive it
    p = sw.run("send", A, "hi", env={guard.ALLOW_REPLACED_ENV: A})
    assert sw.sends() == [["send", B, "hi"]] and not sw.override_log.exists() and p.returncode == 0


def test_the_replaced_override_never_covers_a_cycle(sw):
    write_link(sw.state, sw.home, A, B)
    write_link(sw.state, sw.home, B, A)
    sw.live(**{A: False, B: False})
    p = sw.run("send", A, "hi", env={guard.ALLOW_REPLACED_ENV: A})
    assert p.returncode == 4 and sw.sends() == [] and not sw.override_log.exists()


def test_the_replaced_override_does_not_open_an_archived_successor(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: True})
    assert sw.run("send", A, "hi", env={guard.ALLOW_REPLACED_ENV: A}).returncode == 4  # refused as before: no live holder


def test_the_replaced_override_does_not_resume_an_archived_agent_nothing_replaced(sw):
    sw.live(**{A: True})
    assert sw.run("send", A, "hi", env={guard.ALLOW_REPLACED_ENV: A}).returncode == 4  # only ADE_ALLOW_ARCHIVED_SEND does that


def test_a_log_that_cannot_be_written_never_blocks_the_send(sw, tmp_path):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    blocker = tmp_path / "plain-file"
    blocker.write_text("x")
    p = sw.run("send", A, "hi", env={guard.ALLOW_REPLACED_ENV: A, "ADE_SEND_GUARD_LOG": str(blocker / "sub" / "log.jsonl")})
    assert p.returncode == 0 and sw.sends() == [["send", A, "hi"]]


def test_the_log_defaults_to_the_state_directory_of_the_home(sw, tmp_path):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    env = {guard.ALLOW_REPLACED_ENV: A, "HOME": str(tmp_path / "home")}
    sw.env.pop("ADE_SEND_GUARD_LOG")
    assert sw.run("send", A, "hi", env=env).returncode == 0
    assert (tmp_path / "home" / ".local/state/djbclark-ade/send-guard-overrides.jsonl").read_text().count("\n") == 1


def test_an_in_repo_sender_reads_the_override_from_its_environment(sw, monkeypatch):
    """completion-notice judges its target through `guard()`: with the variable in its environment it sends to the replaced agent."""
    loader = importlib.machinery.SourceFileLoader("completion_notice_ls06", str(ROOT / "bin" / "completion-notice"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    for k in ("ADE_SELF_SESSION_STATE", "PASEO_HOME", "PATH", "FAKE_LOG", "FAKE_AGENTS", "ADE_SEND_GUARD_LOG"):
        monkeypatch.setenv(k, sw.env[k])
    fake = str(sw.bindir / "paseo")
    assert mod.guard_target(A, fake) == (B, None)  # without the override: redirected
    monkeypatch.setenv(guard.ALLOW_REPLACED_ENV, A)
    assert mod.guard_target(A, fake) == (A, None)  # with it: sent as asked
    assert json.loads(sw.override_log.read_text())["target"] == A
    monkeypatch.setenv(guard.ALLOW_REPLACED_ENV, B)
    assert mod.guard_target(A, fake) == (B, None)


# --- the decision function itself --------------------------------------------------------------------------------------

def test_decide_ignores_the_replaced_override_unless_live_and_exact(world):
    write_link(world.state, world.home, A, B)
    kw = {"state_dir": world.state, "home": world.home}
    d = guard.decide(A, inspector({A: False, B: False}), allow_replaced=A, **kw)
    assert (d.action, d.target, d.replaced_by) == (guard.PASS, A, B)
    assert guard.decide(A, inspector({A: False, B: False}), allow_replaced=B, **kw).action == guard.REDIRECT
    assert guard.decide(A, inspector({A: False, B: False}), allow_replaced=True, **kw).action == guard.REDIRECT
    assert guard.decide(A, inspector({A: True, B: False}), allow_replaced=A, **kw).action == guard.REDIRECT
    assert guard.decide(A, lambda i: {"Id": i}, allow_replaced=A, **kw).action == guard.REDIRECT  # no Archived field: not proven live
    assert guard.decide(A, inspector({A: True, B: False}), allow_replaced=A, allow_archived=A, **kw).action == guard.REDIRECT


# --- the shim script -------------------------------------------------------------------------------------------------

def test_the_shim_skips_its_own_directory_even_through_a_symlink(sw, tmp_path):
    alias = tmp_path / "alias-bin"
    alias.symlink_to(AGENT_BIN)
    sw.live(**{A: False})
    p = sw.run("send", A, "hi", env={"PATH": f"{alias}:{AGENT_BIN}:{sw.bindir}:/usr/bin:/bin"})  # two spellings of the shim, then the real one
    assert p.returncode == 0 and sw.sends() == [["send", A, "hi"]]


def test_the_shim_honours_ADE_REAL_PASEO(sw, tmp_path):
    other = tmp_path / "other" / "paseo"
    other.parent.mkdir()
    other.write_text(FAKE.replace("real paseo ran", "other paseo ran"))
    other.chmod(0o755)
    sw.live(**{A: False})
    # the named one wins over the one on PATH (`world.bindir` is on it); and is used when nothing on PATH is a paseo
    p = sw.run("ls", env={"ADE_REAL_PASEO": str(other)})
    assert p.returncode == 0 and p.stdout == "other paseo ran: ls\n"
    p = sw.run("ls", env={"PATH": f"{AGENT_BIN}:/usr/bin:/bin", "ADE_REAL_PASEO": str(other)})
    assert p.returncode == 0 and p.stdout == "other paseo ran: ls\n"
    broken = sw.run("ls", env={"PATH": f"{AGENT_BIN}:/usr/bin:/bin"})
    assert broken.returncode == 127 and "no real paseo" in broken.stderr
    both = sw.run("send", A, "hi", env={"ADE_REAL_PASEO": str(other)})
    assert both.returncode == 0 and "other paseo ran: send" in both.stdout and len(sw.sends()) == 1


def test_the_helper_finds_the_real_paseo_without_the_shims_export(sw):
    sw.live(**{A: True})
    p = subprocess.run([sys.executable, str(HELPER), "send", A, "hi"], capture_output=True, text=True, env=sw.env, timeout=60,
                       check=False)  # run by hand: PATH still starts with the shim directory, which it must skip
    assert p.returncode == 4 and sw.sends() == []


def test_a_missing_helper_fails_open(sw, tmp_path):
    lone = tmp_path / "copy" / "libexec" / "agent-bin"
    lone.mkdir(parents=True)
    shutil.copy(SHIM, lone / "paseo")
    sw.live(**{A: True})  # would be refused if the guard ran
    p = sw.run("send", A, "hi", shim=lone / "paseo", env={"PATH": f"{lone}:{sw.bindir}:/usr/bin:/bin"})
    assert p.returncode == 0 and sw.sends() == [["send", A, "hi"]] and "unguarded" in p.stderr


def test_a_missing_python_fails_open(sw):
    sw.live(**{A: True})
    p = sw.run("send", A, "hi", env={"ADE_PYTHON": "/nonexistent/python3"})
    assert p.returncode == 0 and sw.sends() == [["send", A, "hi"]] and "unguarded" in p.stderr


def test_an_error_inside_the_guard_fails_closed(sw, tmp_path):
    """Phase 2D (§XII.E.3): a guard exception on `send` fails closed (exit 4, nothing sent) instead of running unguarded."""
    copy = tmp_path / "checkout"
    for rel in ("libexec/agent-bin/paseo", "bin/ade-paseo-guard", "claude/hooks/archived_send_gate.py"):
        (copy / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, copy / rel)
    (copy / "bin" / "ade_send_guard.py").write_text("def guard(*a, **k):\n    raise RuntimeError('boom')\n"
                                                    "REFUSE = REDIRECT = 'x'\n")
    sw.live(**{A: True})
    p = sw.run("send", A, "hi", shim=copy / "libexec/agent-bin/paseo", env={"PATH": f"{copy}/libexec/agent-bin:{sw.bindir}:/usr/bin:/bin"})
    assert p.returncode == 4 and sw.sends() == []
    assert "RuntimeError: boom; failing closed" in p.stderr and "Traceback" not in p.stderr


def test_the_probe_never_re_enters_the_shim(sw, tmp_path):
    """`paseo` resolves to a tracer that logs each time PATH reaches it and then runs the shim: one send is one hit. A probe by bare
    name (`paseo agent inspect`) would reach the tracer again."""
    tracer = tmp_path / "tracer"
    tracer.mkdir()
    (tracer / "paseo").write_text(TRACE)
    (tracer / "paseo").chmod(0o755)
    trace = tmp_path / "trace.log"
    sw.live(**{A: False})
    env = {"PATH": f"{tracer}:{AGENT_BIN}:{sw.bindir}:{os.environ['PATH']}", "TRACE_LOG": str(trace), "SHIM_UNDER_TEST": str(SHIM),
           "ADE_REAL_PASEO": str(sw.bindir / "paseo")}
    p = sw.run("send", A, "hi", env=env, shim=tracer / "paseo")
    assert p.returncode == 0 and trace.read_text().count("\n") == 1  # only the caller's own call
    assert ["agent", "inspect", A, "--json"] in sw.calls() and sw.sends() == [["send", A, "hi"]]


def test_the_shim_is_executable_shell_and_the_helper_python():
    assert os.access(SHIM, os.X_OK) and os.access(HELPER, os.X_OK)
    assert SHIM.read_text().startswith("#!/bin/sh\n") and HELPER.read_text().startswith("#!/usr/bin/env python3")


# --- the motivating case -----------------------------------------------------------------------------------------------

PROGRAM = """
import json, subprocess, sys
r = subprocess.run(["paseo", "send", "--json", "--no-wait", "--", sys.argv[1], "from a python program"], capture_output=True, text=True)
print(json.dumps({"rc": r.returncode, "out": r.stdout, "err": r.stderr}))
"""


def python_send(sw, target, env=None):
    p = subprocess.run([sys.executable, "-c", PROGRAM, target], capture_output=True, text=True, env={**sw.env, **(env or {})}, timeout=60,
                       check=False)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


def test_a_send_from_a_python_program_is_guarded_end_to_end(sw):
    """The reported failure: a send to a replaced ex-lead made from `subprocess.run(["paseo", "send", ...])` went through the
    hook, which never saw it. With the shim directory first on PATH it is redirected, refused, or passes."""
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False, C: True})
    r = python_send(sw, A)  # replaced (and archived): goes to B
    assert r["rc"] == 0 and sw.sends() == [["send", "--json", "--no-wait", "--", B, "from a python program"]]
    sw.log.unlink()
    r = python_send(sw, C)  # archived, nothing replaced it
    assert r["rc"] == 4 and sw.sends() == [] and "archived" in r["err"]
    r = python_send(sw, B)  # live
    assert r["rc"] == 0 and sw.sends() == [["send", "--json", "--no-wait", "--", B, "from a python program"]]


def test_the_same_python_program_is_not_guarded_without_the_shim_on_path(sw):
    """The limit, stated as a test: the guard exists only where PATH resolves `paseo` through libexec/agent-bin."""
    sw.live(**{C: True})
    env = {"PATH": f"{sw.bindir}:{os.environ['PATH']}"}
    r = python_send(sw, C, env=env)
    assert r["rc"] == 0 and len(sw.sends()) == 1


def test_a_python_program_can_carry_the_override_in_its_environment(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    r = python_send(sw, A, env={guard.ALLOW_REPLACED_ENV: A})
    assert r["rc"] == 0 and sw.sends() == [["send", "--json", "--no-wait", "--", A, "from a python program"]]


def test_guard_returns_the_decision_even_when_the_log_cannot_be_written(sw, tmp_path, monkeypatch):
    """At the shim a raising log would fail open to the same send, so the unit is checked on its own: no exception, a PASS."""
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    blocker = tmp_path / "plain-file"
    blocker.write_text("x")
    for k in ("ADE_SELF_SESSION_STATE", "PASEO_HOME", "FAKE_LOG", "FAKE_AGENTS"):
        monkeypatch.setenv(k, sw.env[k])
    d = guard.guard(A, paseo=str(sw.bindir / "paseo"), env={guard.ALLOW_REPLACED_ENV: A}, log_path=blocker / "sub" / "log.jsonl")
    assert (d.action, d.target, d.replaced_by) == (guard.PASS, A, B)
    guard.log_override(d, blocker / "sub" / "log.jsonl")  # and the writer itself swallows the failure


# === repair round 1 (adversary review of #696) ==========================================================================

def checkout_copy(tmp_path, name):
    """A second checkout's agent-bin: a copy of the shim whose `../../bin` is this checkout's helper."""
    top = tmp_path / name
    (top / "libexec" / "agent-bin").mkdir(parents=True)
    shutil.copy(SHIM, top / "libexec" / "agent-bin" / "paseo")
    (top / "bin").symlink_to(ROOT / "bin")
    return top / "libexec" / "agent-bin"


def load_helper():
    loader = importlib.machinery.SourceFileLoader("ade_paseo_guard_under_test", str(HELPER))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


# M1: global options after the verb and after `agent` -------------------------------------------------------------------

SEND_FORMS = [  # (argv template with {t} as the target word)
    ["send", "-o", "json", "{t}", "hi"], ["send", "--format", "json", "{t}", "hi"], ["send", "-qo", "json", "{t}", "hi"],
    ["send", "-ojson", "{t}", "hi"], ["send", "--format=json", "{t}", "hi"], ["agent", "send", "-o", "json", "{t}", "hi"],
    ["agent", "--json", "send", "{t}", "hi"], ["agent", "-o", "json", "send", "{t}", "hi"], ["agent", "-q", "send", "{t}"],
    ["-qo", "json", "send", "{t}", "hi"], ["--json", "agent", "-qo", "json", "send", "--", "{t}", "hi"], ["send", "{t}", "--json", "hi"],
    ["send", "--no-wait", "--prompt", "ack", "-o", "json", "{t}"],
]


@pytest.mark.parametrize("form", SEND_FORMS, ids=lambda f: " ".join(f))
def test_options_after_the_verb_and_after_agent_do_not_hide_the_target(sw, form):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False, C: True})
    fill = lambda t: [t if w == "{t}" else w for w in form]  # noqa: E731
    assert sw.run(*fill(C)).returncode == 4 and sw.sends() == []  # archived, nothing replaced it
    p = sw.run(*fill(A))  # replaced: only the target word moves
    assert p.returncode == 0 and sw.sends() == [fill(B)]


# M2: two shim copies, a wrapper loop -------------------------------------------------------------------------------------

def test_two_shim_copies_on_one_path_do_not_call_each_other(sw, tmp_path):
    other = checkout_copy(tmp_path, "checkout-b")
    sw.live(**{A: True, B: False})
    for path in (f"{AGENT_BIN}:{other}:{sw.bindir}:/usr/bin:/bin", f"{other}:{AGENT_BIN}:{sw.bindir}:/usr/bin:/bin"):
        sw.log.unlink(missing_ok=True)
        p = sw.run("ls", env={"PATH": path}, timeout=20)
        assert p.returncode == 0 and p.stdout == "real paseo ran: ls\n", path
        sw.log.unlink(missing_ok=True)
        p = sw.run("send", A, "hi", env={"PATH": path}, timeout=20)  # the guard still runs, once
        assert p.returncode == 4 and sw.sends() == []
        p = sw.run("send", B, "hi", env={"PATH": path}, timeout=20)
        assert p.returncode == 0 and sw.sends() == [["send", B, "hi"]]


def test_a_symlink_to_the_shim_is_no_real_paseo_either(sw, tmp_path):
    link = tmp_path / "links"
    link.mkdir()
    (link / "paseo").symlink_to(SHIM)
    p = sw.run("ls", env={"PATH": f"{link}:{AGENT_BIN}:{sw.bindir}:/usr/bin:/bin"}, timeout=20)
    assert p.returncode == 0 and p.stdout == "real paseo ran: ls\n"


def test_the_helper_skips_every_shim_copy_when_it_looks_for_the_real_paseo(sw, tmp_path):
    other = checkout_copy(tmp_path, "checkout-b")
    mod = load_helper()
    assert mod.real_paseo({"PATH": f"{AGENT_BIN}:{other}:{sw.bindir}"}) == f"{sw.bindir}/paseo"
    assert mod.real_paseo({"PATH": f"{AGENT_BIN}:{other}"}) is None
    assert mod.real_paseo({"PATH": f"{sw.bindir}", "ADE_REAL_PASEO": str(other / "paseo")}) == f"{sw.bindir}/paseo"  # a shim is not named real
    assert mod.is_shim(SHIM) and not mod.is_shim(sw.bindir / "paseo") and not mod.is_shim(tmp_path / "missing")
    assert mod.real_paseo({"PATH": str(sw.bindir), "ADE_REAL_PASEO": str(tmp_path)}) == f"{sw.bindir}/paseo"  # a directory is not named real (r2 C1)


def test_a_wrapper_that_runs_a_shim_again_stops_at_the_reentry_cap(sw, tmp_path):
    wrapper = tmp_path / "wrapper" / "paseo"
    wrapper.parent.mkdir()
    wrapper.write_text(f'#!/bin/sh\nexec "{SHIM}" "$@"\n')
    wrapper.chmod(0o755)
    p = sw.run("ls", env={"ADE_REAL_PASEO": str(wrapper)}, timeout=30)
    assert p.returncode == 127 and "re-entered 9 times" in p.stderr and sw.calls() == []
    p = sw.run("ls", env={"ADE_PASEO_SHIM_DEPTH": "not-a-number", "ADE_PASEO_SHIM_PID": str(os.getpid())}, timeout=30)  # junk counts as zero
    assert p.returncode == 0 and p.stdout == "real paseo ran: ls\n"


@pytest.mark.parametrize("body", [
    '( "{shim}" "$@"; : )',  # a subshell between two shims: the pid chain is broken, the hop counter ends it (ls-07 r1 A1)
    "sh -c '\"{shim}\" \"$@\"; :' sh \"$@\"",
    '"{shim}" "$@" | cat',
])
def test_a_wrapper_that_forks_before_the_next_shim_still_stops(sw, tmp_path, body):
    wrapper = tmp_path / "wrapper" / "paseo"
    wrapper.parent.mkdir()
    wrapper.write_text("#!/bin/sh\n" + body.format(shim=SHIM) + "\n")
    wrapper.chmod(0o755)
    p = sw.run("ls", env={"ADE_REAL_PASEO": str(wrapper)}, timeout=60)
    assert "re-entered" in p.stderr and sw.calls() == []  # the wrapper's own `: ` or `| cat` swallows the exit code


def last_depth(sw):
    return json.loads(sw.log.read_text().splitlines()[-1])["depth"]


def last_rec(sw):
    return json.loads(sw.log.read_text().splitlines()[-1])


def dead_pid():
    p = subprocess.Popen(["true"])
    p.wait()
    return str(p.pid)


def test_the_hop_cap_is_exactly_32(sw):
    """ls-08 B2: kills `-gt 32` -> `-ge 32` and -> `-gt 64`. The inherited count counts while its shim's pid lives (this test)."""
    live = {"ADE_PASEO_SHIM_HOPS_PID": str(os.getpid())}
    p = sw.run("ls", env={**live, "ADE_PASEO_SHIM_HOPS": "31"}, timeout=30)
    assert p.returncode == 0 and last_rec(sw)["hops"] == "32"
    p = sw.run("ls", env={**live, "ADE_PASEO_SHIM_HOPS": "32"}, timeout=30)
    assert p.returncode == 127 and "33 hops" in p.stderr and len(sw.calls()) == 1


@pytest.mark.parametrize("args", [("daemon", "restart"), ("-o", "json", "daemon", "start"), ("--host", "h", "daemon", "status"), ("ls",)])
def test_a_hop_count_from_an_exited_shim_counts_from_zero(sw, args):
    """ls-08 716b1 (lead review B1, Codex P2): a daemon started through the shim outlives it and hands its environment to every
    agent; the shim that set HOPS is gone, so no restart generation can grow the count to the cap."""
    p = sw.run(*args, env={"ADE_PASEO_SHIM_HOPS": "32", "ADE_PASEO_SHIM_HOPS_PID": dead_pid()}, timeout=30)
    assert p.returncode == 0 and last_rec(sw)["hops"] == "1"


@pytest.mark.parametrize("pid", ["", "junk", "0", "-1"])
def test_a_dead_hops_pid_is_silent_and_a_missing_or_junk_one_counts_from_zero(sw, pid):
    p = sw.run("ls", env={"ADE_PASEO_SHIM_HOPS": "32", "ADE_PASEO_SHIM_HOPS_PID": pid}, timeout=30)
    assert p.returncode == 0 and last_rec(sw)["hops"] == "1"


def test_a_dead_hops_pid_prints_nothing(sw):
    """716b1 r4 B3: kills dropping the `2> /dev/null` of the `kill -0` (a dead pid would print `kill: No such process`)."""
    p = sw.run("ls", env={"ADE_PASEO_SHIM_HOPS": "5", "ADE_PASEO_SHIM_HOPS_PID": dead_pid()}, timeout=30)
    assert p.returncode == 0 and p.stderr == ""


@pytest.mark.parametrize("body", ['"{shim}" "$@" &', '( "{shim}" "$@" & )'])
def test_a_wrapper_that_starts_the_next_shim_in_the_background_ends_at_the_total_cap(sw, tmp_path, body):
    """716b1 r4 B1: no live ancestor is left, so only the never-reset total (cap 256) ends it. The test starts at 255."""
    wrapper = tmp_path / "wrapper" / "paseo"
    wrapper.parent.mkdir()
    wrapper.write_text("#!/bin/sh\n" + body.format(shim=SHIM) + "\n")
    wrapper.chmod(0o755)
    p = sw.run("ls", env={"ADE_REAL_PASEO": str(wrapper), "ADE_PASEO_SHIM_TOTAL": "254", "ADE_PASEO_SHIM_TOTAL_T": now()}, timeout=60)
    # run() returns when the whole chain has closed the pipes: shim 1 (255) runs the wrapper, shim 2 (256) too, shim 3 (257) stops
    assert "257 times in total" in p.stderr and sw.calls() == []


@pytest.mark.parametrize("junk", ["08", "-5", "junk", ""])
def test_a_junk_total_counts_from_zero_like_the_other_counters(sw, junk):
    """716b1 r5 B3: kills dropping `to_count` on TOTAL (`-5` would stretch the cap, `08` would abort the sh arithmetic)."""
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": junk, "ADE_PASEO_SHIM_TOTAL_T": now()}, timeout=30)
    want = "9" if junk == "08" else "1"  # `08` is eight
    assert p.returncode == 0 and json.loads(sw.log.read_text().splitlines()[-1])["total"] == want


def now(delta=0):
    return str(int(time.time()) + delta)


def test_the_total_cap_is_exactly_256(sw):
    t = now()
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "255", "ADE_PASEO_SHIM_TOTAL_T": t}, timeout=30)
    assert p.returncode == 0 and last_rec(sw)["total"] == "256" and last_rec(sw)["total_t"] == t  # the window opens once and is kept
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256", "ADE_PASEO_SHIM_TOTAL_T": t}, timeout=30)
    assert p.returncode == 127 and "257 times in total" in p.stderr


@pytest.mark.parametrize("age", [0, 5, 590])
def test_a_count_inside_its_window_is_kept(sw, age):
    """ls-08 716 F2b: kills `-le 600` -> `-le 60` and a window that is never kept."""
    t = now(-age)
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256", "ADE_PASEO_SHIM_TOTAL_T": t}, timeout=30)
    assert p.returncode == 127 and "257 times in total" in p.stderr and sw.calls() == []


@pytest.mark.parametrize("age", [650, 100000, 1700000000])
def test_a_count_older_than_its_window_counts_from_zero(sw, age):
    """ls-08 716 F2b: a daemon that a shim started hands its count to agents hours later; 256 restarts must not end every call.
    Kills `-le 600` -> `-le 6000` and a count that is never reset."""
    before = int(time.time())
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256", "ADE_PASEO_SHIM_TOTAL_T": str(before - age)}, timeout=30)
    r = last_rec(sw)
    assert p.returncode == 0 and p.stderr == "" and r["total"] == "1" and before <= int(r["total_t"]) <= int(time.time())


@pytest.mark.parametrize("t", ["", "junk", "0", "000", "-5", "1.5", "123456789012", "99999999999999999999"])
def test_a_missing_or_junk_window_start_counts_from_zero(sw, t):
    """ls-08 716 F2b (lead): empty, non-numeric or absurd start times are never `trusted forever`. Kills dropping `to_epoch`."""
    before = int(time.time())
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256", "ADE_PASEO_SHIM_TOTAL_T": t}, timeout=30)
    r = last_rec(sw)
    assert p.returncode == 0 and p.stderr == "" and r["total"] == "1" and before <= int(r["total_t"]) <= int(time.time())  # and no sh error


def test_a_window_start_with_leading_zeros_is_a_decimal_number(sw):
    """Kills dropping the zero strip of `to_epoch`: `$((now - 01794...))` would abort the sh arithmetic."""
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256", "ADE_PASEO_SHIM_TOTAL_T": "0" + now()}, timeout=30)
    assert p.returncode == 127 and "257 times in total" in p.stderr


def test_a_count_with_no_window_start_counts_from_zero(sw):
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256"}, timeout=30)
    assert p.returncode == 0 and last_rec(sw)["total"] == "1"


@pytest.mark.parametrize("ahead", [2, 1000, 10**9])
def test_a_window_start_in_the_future_is_a_fresh_window(sw, ahead):
    """ls-08 716 F2b (lead): clock skew. A start time ahead of the clock opens a new window at the real time, never one that
    stays trusted. Kills dropping `-le "$now_s"`."""
    before = int(time.time())
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256", "ADE_PASEO_SHIM_TOTAL_T": now(ahead)}, timeout=30)
    r = last_rec(sw)
    assert p.returncode == 0 and r["total"] == "1" and before <= int(r["total_t"]) <= int(time.time())


def test_with_no_clock_the_count_is_trusted_as_it_is(sw):
    """No working `date`: the loop cap wins, as it did before the window."""
    (sw.bindir / "date").write_text("#!/bin/sh\nexit 1\n")
    (sw.bindir / "date").chmod(0o755)
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "256"}, timeout=30)
    assert p.returncode == 127 and "257 times in total" in p.stderr
    p = sw.run("ls", env={"ADE_PASEO_SHIM_TOTAL": "5", "ADE_PASEO_SHIM_TOTAL_T": "7"}, timeout=30)
    assert p.returncode == 0 and last_rec(sw)["total"] == "6"


def test_the_shim_reads_its_argv_literally_no_redirects(sw):
    """ls-08 r1 A2: the shell removed the redirects before the shim ran, so `>` and `2` are message words, and `2` is the agent."""
    p = sw.run("send", "--", "2", ">", "x", A, timeout=30)
    assert p.returncode == 0 and sw.calls()[0][:3] == ["agent", "inspect", "2"]


def test_the_shim_names_itself_as_the_setter_of_the_hop_count(sw):
    sw.run("ls", timeout=30)
    r = last_rec(sw)
    assert r["hops_pid"] == str(r["me"]) and r["pid"] == str(r["me"])  # the real paseo is exec'd: the same pid


@pytest.mark.parametrize("args", [("ls",), ("daemon", "status"), ("-o", "json", "daemon", "start")])
@pytest.mark.parametrize("body", ['( "{shim}" "$@"; : )', '"{shim}" "$@" | cat'])
def test_a_forking_wrapper_ends_on_every_command_including_daemon(sw, tmp_path, args, body):
    """ls-08 716b1: the case 583465c8 left open (a forking wrapper on a `daemon` command looped without bound). The wrapper
    counts its own runs and aborts at 60, so a broken cap fails the test instead of filling the process table."""
    wrapper = tmp_path / "wrapper" / "paseo"
    wrapper.parent.mkdir()
    count = tmp_path / "wrapper-runs"
    wrapper.write_text("#!/bin/sh\necho x >> '" + str(count) + "'\n[ \"$(wc -l < '" + str(count) + "')\" -gt 60 ] && exit 99\n" + body.format(shim=SHIM) + "\n")
    wrapper.chmod(0o755)
    p = sw.run(*args, env={"ADE_REAL_PASEO": str(wrapper)}, timeout=90)
    runs = len(count.read_text().splitlines())
    assert "re-entered" in p.stderr and sw.calls() == [] and runs <= 40


def test_a_command_without_daemon_keeps_the_counters_for_the_real_paseo(sw):
    sw.run("ls", timeout=30)
    r = last_rec(sw)
    assert r["hops"] == "1" and r["depth"] == "1" and r["pid"]  # a real paseo that is itself a wrapper still meets the cap


def test_a_counter_left_by_a_daemon_parent_is_not_a_loop(sw):
    """ls-06 r2 B1 / ls-07: `paseo daemon start` through the shim passes ADE_PASEO_SHIM_DEPTH to the daemon and every agent it
    spawns. The counter is valid only when ADE_PASEO_SHIM_PID is this shim's pid or its parent's (an exec chain)."""
    p = sw.run("ls", env={"ADE_PASEO_SHIM_DEPTH": "8", "ADE_PASEO_SHIM_PID": "99999999", "ADE_PASEO_SHIM_HOPS": "3"}, timeout=30)
    assert p.returncode == 0 and last_depth(sw) == "1"  # a stale value from another process: counted from zero (hops stay inherited)
    p = sw.run("ls", env={"ADE_PASEO_SHIM_DEPTH": "8"}, timeout=30)  # no pid at all
    assert p.returncode == 0 and last_depth(sw) == "1"
    p = sw.run("ls", env={"ADE_PASEO_SHIM_DEPTH": "8", "ADE_PASEO_SHIM_PID": str(os.getpid())}, timeout=30)  # a chain: this test is the parent
    assert p.returncode == 127 and "re-entered 9 times" in p.stderr


def test_a_counter_with_leading_zeros_is_a_decimal_number(sw):
    """`08` used to abort the sh arithmetic ("value too great for base", rc 1, paseo not run)."""
    env = {"ADE_PASEO_SHIM_PID": str(os.getpid())}
    p = sw.run("ls", env={**env, "ADE_PASEO_SHIM_DEPTH": "07"}, timeout=30)
    assert p.returncode == 0 and last_depth(sw) == "8"
    p = sw.run("ls", env={**env, "ADE_PASEO_SHIM_DEPTH": "08"}, timeout=30)
    assert p.returncode == 127 and "re-entered 9 times" in p.stderr
    p = sw.run("ls", env={**env, "ADE_PASEO_SHIM_DEPTH": "99999999999999999999"}, timeout=30)  # an absurdly long counter counts as zero
    assert p.returncode == 0 and last_depth(sw) == "1"


def test_the_real_paseo_path_reaches_no_real_paseo_not_even_on_a_send(sw):
    """ls-07 r1 A2: the helper receives ADE_REAL_PASEO, the real paseo never does (it may start a daemon that hands it to agents)."""
    sw.live(**{A: False})
    assert sw.run("send", A, "hi").returncode == 0
    recs = [json.loads(x) for x in sw.log.read_text().splitlines()]
    assert all(r["real_env"] is None for r in recs)  # every call, the capability probe too, runs without it
    assert [r["argv"][0] for r in recs if r["argv"][:2] != ["daemon", "status"]] == ["agent", "send"]  # the inspect probe and the send


def test_a_copy_of_the_shim_named_as_real_paseo_is_skipped_not_run(sw, tmp_path):
    """Kills "drop `! is_shim \"$ADE_REAL_PASEO\"`" (ls-06 r2 C3): the copy would be run, one exec deeper (depth 2)."""
    other = checkout_copy(tmp_path, "checkout-c")
    p = sw.run("ls", env={"ADE_REAL_PASEO": str(other / "paseo")}, timeout=30)
    assert p.returncode == 0 and last_depth(sw) == "1"


# M3: BASH_ENV, which the fixture drops, is put back on purpose ------------------------------------------------------------

BASH_SEND = "paseo send --no-wait -- {t} hi"


def bash_env_world(sw, tmp_path):
    """The operator's situation: a BASH_ENV startup file that puts a directory with another `paseo` ahead of PATH."""
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    (decoy / "paseo").write_text('#!/bin/sh\necho "decoy paseo ran: $*"\n')
    (decoy / "paseo").chmod(0o755)
    rc = tmp_path / "bashrc"
    rc.write_text(f'PATH="{decoy}:$PATH"\nexport PATH\n')
    return rc


def test_a_bash_child_whose_startup_file_rewrites_path_is_not_guarded_which_the_docs_say(sw, tmp_path):
    """The limit of the PR's claim, as a test: with BASH_ENV putting another paseo first, `bash -c 'paseo send X'` reaches it."""
    rc = bash_env_world(sw, tmp_path)
    sw.live(**{A: True})
    env = {**sw.env, "PATH": f"{AGENT_BIN}:{sw.bindir}:{os.environ['PATH']}", "BASH_ENV": str(rc)}
    p = subprocess.run(["bash", "-c", BASH_SEND.format(t=A)], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p.returncode == 0 and "decoy paseo ran" in p.stdout and sw.calls() == []  # unguarded
    # the same bash without the startup file, and a Python child with it, are guarded
    for argv, e in ((["bash", "-c", BASH_SEND.format(t=A)], {k: v for k, v in env.items() if k != "BASH_ENV"}),
                    ([sys.executable, "-c", f'import subprocess; raise SystemExit(subprocess.run(["paseo","send","--",{A!r},"hi"]).returncode)'], env)):
        p = subprocess.run(argv, capture_output=True, text=True, env=e, timeout=30, check=False)
        assert p.returncode == 4 and sw.sends() == [], argv


def test_calling_the_shim_by_its_path_is_guarded_even_when_the_startup_file_reorders_path(sw, tmp_path):
    """The workaround the docs give: `<checkout>/libexec/agent-bin/paseo send ...` needs no PATH. Here the startup file puts the real
    paseo (as ~/.local/bin/paseo is on the operator's Mac) first: the shim, run by its path, still judges and then runs it."""
    rc = tmp_path / "bashrc"
    rc.write_text(f'PATH="{sw.bindir}:$PATH"\nexport PATH\n')
    sw.live(**{A: True})
    env = {**sw.env, "BASH_ENV": str(rc)}
    p = subprocess.run(["bash", "-c", f'"{SHIM}" send --no-wait -- {A} hi'], capture_output=True, text=True, env=env, timeout=30, check=False)
    assert p.returncode == 4 and sw.sends() == []


# L1: a daemon selector after the target --------------------------------------------------------------------------------------

def test_a_daemon_selector_after_the_target_is_not_judged_and_the_word_is_not_rewritten(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False})
    # --home after the target is unjudged.
    sw.log.unlink(missing_ok=True)
    argv_home = ["send", A, "hi", "--home=/x"]
    assert sw.run(*argv_home).returncode == 0 and sw.calls() == [argv_home]
    # --host anywhere in option position is inspected on the remote daemon and refused when Archived (CRITICAL-3 / ls-02),
    # never rewritten using local handoff records.
    for argv in (["send", A, "--host", "vps:6767", "hi"], ["agent", "--host", "x", "send", A, "hi"]):
        sw.log.unlink(missing_ok=True)
        assert sw.run(*argv).returncode == 4 and sw.sends() == [], argv
    sw.log.unlink(missing_ok=True)
    assert sw.run("send", "--", A, "--host", "x").returncode == 0 and sw.sends() == [["send", "--", B, "--host", "x"]]  # after `--` it is text


# L2: a redirect to the caller itself -----------------------------------------------------------------------------------------

def test_a_redirect_to_the_caller_itself_is_refused(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False})
    p = sw.run("send", A, "goodbye", env={"PASEO_AGENT_ID": B})
    assert p.returncode == 4 and sw.sends() == [] and "the caller itself" in p.stderr
    p = sw.run("send", A, "hi", env={"PASEO_AGENT_ID": C})  # someone else: redirected as before
    assert p.returncode == 0 and sw.sends() == [["send", B, "hi"]]
    sw.log.unlink()
    assert sw.run("send", B, "hi", env={"PASEO_AGENT_ID": B}).returncode == 0  # a send to a live target is no redirect


def test_the_shim_redirects_an_acknowledged_predecessor_and_refuses_the_successor_messaging_it(sw):
    from test_archived_send_guard import stamp
    write_link(sw.state, sw.home, A, B, status="acknowledged", acknowledged_at=stamp())
    sw.live(**{A: False, B: False})
    p = sw.run("send", A, "done: x", env={"PASEO_AGENT_ID": C})
    assert p.returncode == 0 and sw.sends() == [["send", B, "done: x"]]
    sw.log.unlink()
    p = sw.run("send", A, "question", env={"PASEO_AGENT_ID": B})
    assert p.returncode == 4 and sw.sends() == [] and "the caller itself" in p.stderr


# L4/L5: the override log -------------------------------------------------------------------------------------------------

def test_a_use_logged_at_the_shim_says_it_was_sent_and_several_uses_append(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    for _ in range(2):
        assert sw.run("send", A, "hi", env={guard.ALLOW_REPLACED_ENV: A}).returncode == 0
    lines = [json.loads(x) for x in sw.override_log.read_text().splitlines()]
    assert len(lines) == 2 and {x["source"] for x in lines} == {"send"}
    assert all(x["ppid"] == os.getpid() for x in lines)  # the caller: this test process


def test_a_log_path_that_is_a_symlink_or_a_fifo_is_never_written_through_or_waited_on(tmp_path):
    d = guard.Decision(guard.PASS, A, "x", replaced_by=B)
    target = tmp_path / "victim"
    target.write_text("keep\n")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    guard.log_override(d, link)
    assert target.read_text() == "keep\n"
    fifo = tmp_path / "fifo.jsonl"
    os.mkfifo(fifo)
    proc = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import ade_send_guard as g; "
                           "g.log_override(g.Decision('pass', 'a', '', replaced_by='b'), sys.argv[2])", str(ROOT / "bin"), str(fifo)],
                          capture_output=True, text=True, timeout=20, check=False)  # a blocking open would time out
    assert proc.returncode == 0


def test_a_fifo_with_a_reader_is_not_written(tmp_path):
    """ls-06 r2 C2: the open succeeds (a reader is there), so only the fstat regular-file check keeps the line out."""
    fifo = tmp_path / "f.jsonl"
    os.mkfifo(fifo)
    rfd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        guard.log_override(guard.Decision(guard.PASS, A, "x", replaced_by=B), fifo)
        try:
            data = os.read(rfd, 4096)
        except BlockingIOError:
            data = b""
        assert data == b""
    finally:
        os.close(rfd)


# L6 and the surviving mutants of the review (L9) --------------------------------------------------------------------------------

def test_ADE_REAL_PASEO_naming_a_directory_or_the_shim_is_ignored(sw, tmp_path):
    sw.live(**{A: False})
    for bad in (str(tmp_path), str(SHIM), str(tmp_path / "missing")):
        sw.log.unlink(missing_ok=True)  # a non-send is decided by the shim alone, a send by the helper too: both fall back to PATH
        p = sw.run("ls", env={"ADE_REAL_PASEO": bad}, timeout=20)
        assert p.returncode == 0 and p.stdout == "real paseo ran: ls\n", bad
        sw.log.unlink(missing_ok=True)
        p = sw.run("send", A, "hi", env={"ADE_REAL_PASEO": bad}, timeout=20)
        assert p.returncode == 0 and sw.sends() == [["send", A, "hi"]], bad


def test_a_directory_named_paseo_earlier_on_path_is_no_candidate(sw, tmp_path):
    (tmp_path / "dirs" / "paseo").mkdir(parents=True)
    p = sw.run("ls", env={"PATH": f"{tmp_path / 'dirs'}:{AGENT_BIN}:{sw.bindir}:/usr/bin:/bin"}, timeout=20)
    assert p.returncode == 0 and p.stdout == "real paseo ran: ls\n"


def test_a_prefix_target_needs_the_full_id_as_the_override(sw):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: False, B: False})
    pre = A[:8]
    assert sw.run("send", pre, "hi", env={guard.ALLOW_REPLACED_ENV: pre}).returncode == 0
    assert sw.sends() == [["send", B, "hi"]]  # a prefix is no override, even for a prefix target
    sw.log.unlink()
    assert sw.run("send", pre, "hi", env={guard.ALLOW_REPLACED_ENV: A}).returncode == 0
    assert sw.sends() == [["send", pre, "hi"]]  # the full id covers a send that names the agent by prefix


def test_the_shim_found_through_a_symlink_still_finds_its_helper(sw, tmp_path):
    absolute = tmp_path / "abs" / "paseo"
    absolute.parent.mkdir()
    absolute.symlink_to(SHIM)
    relative = tmp_path / "rel" / "bin" / "paseo"
    relative.parent.mkdir(parents=True)
    relative.symlink_to(os.path.relpath(SHIM, relative.parent))
    sw.live(**{A: True})
    for link in (absolute, relative):
        p = sw.run("send", A, "hi", shim=link, env={"PATH": f"{link.parent}:{sw.bindir}:/usr/bin:/bin"}, timeout=20)
        assert p.returncode == 4 and "unguarded" not in p.stderr, link


def test_python_environment_variables_do_not_reach_the_helper(sw, tmp_path):
    evil = tmp_path / "evil"
    evil.mkdir()
    marker = tmp_path / "marker"
    (evil / "shlex.py").write_text(f"open({str(marker)!r}, 'w').write('x')\n")
    sw.live(**{A: True})
    p = sw.run("send", A, "hi", env={"PYTHONPATH": str(evil)}, timeout=30)
    assert p.returncode == 4 and not marker.exists()


def test_the_shim_itself_reads_no_startup_file(sw, tmp_path):
    """It runs under /bin/sh: a BASH_ENV (the operator's ~/.bashrc) must not rewrite the PATH the shim walks (found while repairing M3)."""
    marker = tmp_path / "sourced"
    rc = tmp_path / "rc"
    rc.write_text(f"echo x > {marker}\n")
    p = sw.run("ls", env={"BASH_ENV": str(rc), "ENV": str(rc)}, timeout=30)
    assert p.returncode == 0 and not marker.exists()


def test_the_helper_never_puts_a_non_id_redirect_target_into_paseos_argv(sw, monkeypatch):
    """D (adversary review of PR 1331 round 2): whatever redirect the guard decides, only a full agent id reaches `paseo send`."""
    mod = load_helper()
    seen = []
    monkeypatch.setattr(guard, "guard", lambda target, **k: guard.Decision(guard.REDIRECT, "--host=evil.example", "enrolled"))
    monkeypatch.setattr(os, "execv", lambda real, argv: seen.append(argv))
    rc = mod.run(["send", A, "hi"], env={"PATH": str(sw.bindir), "ADE_REAL_PASEO": f"{sw.bindir}/paseo"})
    assert rc == mod.EXIT_REFUSED and seen == []
    monkeypatch.setattr(guard, "guard", lambda target, **k: guard.Decision(guard.REDIRECT, B, "enrolled"))
    mod.run(["send", A, "hi"], env={"PATH": str(sw.bindir), "ADE_REAL_PASEO": f"{sw.bindir}/paseo"})
    assert seen and seen[0][-2:] == [B, "hi"]


# --- Fork 15+ system send origin (docs/uparrow-smoke.md, 2026-12-18) -------------------------------------------------------

@pytest.fixture(scope="module")
def approved_shim(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("origin-policy")
    agent_bin = checkout_copy(tmp_path, "checkout")
    top = agent_bin.parents[1]
    (top / "bin").unlink()
    ignore_cache = shutil.ignore_patterns("__pycache__")
    shutil.copytree(ROOT / "bin", top / "bin", ignore=ignore_cache)
    shutil.copytree(ROOT / "claude" / "hooks", top / "claude" / "hooks", ignore=ignore_cache)
    config = top / "config" / "ade.toml"
    config.parent.mkdir()
    host = socket.gethostname().split(".", 1)[0].lower()
    config.write_text(f"[messaging]\nsystem_origin_hosts = {json.dumps([host])}")
    return agent_bin / "paseo"


@pytest.fixture
def origin_sw(sw, approved_shim):
    run = sw.run
    sw.env.pop("PASEO_HOST", None)

    def run_with_policy(*args, approved=True, **kwargs):
        return run(*args, shim=approved_shim if approved else SHIM, **kwargs)

    sw.run = run_with_policy
    return sw


def _send_origin_seen(sw):
    """The PASEO_SEND_ORIGIN each recorded real `send` call ran with."""
    recs = [json.loads(x) for x in sw.log.read_text().splitlines()]
    return [r["origin"] for r in recs if "send" in r["argv"] and r["argv"][:2] != ["agent", "inspect"]]


def test_a_sourceless_send_gets_the_ade_cli_origin_when_the_daemon_takes_one(origin_sw):
    origin_sw.live(**{A: False})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello")
    assert p.returncode == 0
    assert _send_origin_seen(origin_sw) == ["ade:cli"]


def test_a_daemon_with_the_feature_and_legacy_override_stays_unmarked_when_unapproved(origin_sw):
    origin_sw.live(**{A: False})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", approved=False, env={"ADE_SYSTEM_ORIGIN": "on"})
    assert p.returncode == 0
    assert _send_origin_seen(origin_sw) == [None]
    assert ["daemon", "status", "--json"] not in origin_sw.calls()


def test_an_old_daemon_leaves_a_sourceless_send_exactly_as_it_was(origin_sw):
    origin_sw.live(**{A: False})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={"FAKE_ORIGIN_FEATURE": "0"})
    assert p.returncode == 0
    assert _send_origin_seen(origin_sw) == [None]


def test_a_send_from_an_agent_or_with_its_own_origin_is_not_relabelled(origin_sw):
    origin_sw.live(**{A: False})
    origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={guard.SENDER_ENV: B})
    origin_sw.run("send", "--origin", "mine", "--json", "--no-wait", "--", A, "hello")
    origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={"PASEO_SEND_ORIGIN": "ade:chosen"})
    assert _send_origin_seen(origin_sw) == [None, None, "ade:chosen"]


@pytest.mark.parametrize("allowed", ["on", "off"])
@pytest.mark.parametrize("flags, preset", [
    ([], "ade:caller"),
    (["--origin", "ade:explicit"], None),
    (["--origin=ade:explicit"], "ade:caller"),
])
def test_caller_supplied_origins_require_client_approval(origin_sw, allowed, flags, preset):
    env = {}
    if preset:
        env["PASEO_SEND_ORIGIN"] = preset
    p = origin_sw.run("send", *flags, "--json", "--no-wait", "--", A, "--origin=literal-prompt", approved=allowed == "on", env=env)
    assert p.returncode == 0, p.stderr
    approved = allowed == "on"
    assert origin_sw.sends() == [["send", *(flags if approved else []), "--json", "--no-wait", "--", A, "--origin=literal-prompt"]]
    assert _send_origin_seen(origin_sw) == [preset if approved else None]
    assert p.stderr.count("target host is not approved for system origins") == (0 if approved else 1)


@pytest.mark.parametrize("flags", [["--origin", "ade:early"], ["--origin=ade:early"]])
def test_origin_before_send_is_stripped_if_the_host_is_unapproved(origin_sw, flags):
    p = origin_sw.run(*flags, "send", "--", A, "hello", approved=False)
    assert p.returncode == 0, p.stderr
    assert origin_sw.sends() == [["send", "--", A, "hello"]]
    assert p.stderr.count("target host is not approved for system origins") == 1


def test_system_origin_check_exception_strips_explicit_and_environment_origins(origin_sw, monkeypatch, capsys):
    import ade_send_origin

    def broken_check(*args):
        raise RuntimeError("config check failed")

    seen = []
    mod = load_helper()
    monkeypatch.setattr(guard, "guard", lambda target, **kw: guard.Decision(guard.PASS, target, "live"))
    monkeypatch.setattr(ade_send_origin, "clients_compatible", broken_check)
    monkeypatch.setattr(os, "execve", lambda real, argv, env: seen.append((argv, env)))
    mod.run(["--origin", "ade:explicit", "send", "--", A, "hello"],
            env={**origin_sw.env, "PASEO_SEND_ORIGIN": "ade:caller"})
    [(argv, env)] = seen
    assert argv[1:] == ["send", "--", A, "hello"]
    assert "PASEO_SEND_ORIGIN" not in env
    assert capsys.readouterr().err.count("system origin check failed") == 1


def test_an_origin_shaped_prompt_operand_is_preserved(origin_sw):
    p = origin_sw.run("send", "--prompt", "--origin=literal-prompt", "--", A, approved=False)
    assert p.returncode == 0, p.stderr
    assert origin_sw.sends() == [["send", "--prompt", "--origin=literal-prompt", "--", A]]


def test_a_non_send_never_probes_the_daemon_for_an_origin(origin_sw):
    origin_sw.live(**{A: False})
    origin_sw.run("ls", "--json")
    assert origin_sw.calls() == [["ls", "--json"]]


def test_a_marked_send_that_the_daemon_refuses_is_sent_again_unmarked_and_the_cache_is_dropped(origin_sw):
    origin_sw.live(**{A: False})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={"FAKE_ORIGIN_REJECT": "1"})
    assert p.returncode == 0, p.stderr
    assert _send_origin_seen(origin_sw) == ["ade:cli", None]  # marked, refused ("with a system origin"), then unmarked
    assert "Update the Paseo host" not in p.stderr and "sending again without one" in p.stderr
    state = Path(origin_sw.env["ADE_STATE_DIR"]) / "send-origin" / "capability.json"
    assert not state.exists()


def test_another_failure_of_a_marked_send_is_passed_through_not_retried(origin_sw):
    origin_sw.live(**{A: False})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={"FAKE_RC": "7"})
    assert p.returncode == 7
    assert _send_origin_seen(origin_sw) == ["ade:cli"]


def test_a_send_that_resumes_an_archived_agent_is_never_marked(origin_sw):
    origin_sw.live(**{A: True})  # archived
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={guard.ALLOW_ENV: A})
    assert p.returncode == 0, p.stderr
    assert _send_origin_seen(origin_sw) == [None]


def test_a_preset_origin_is_retried_unmarked_too(origin_sw):
    """Round 2 L1: every migrated sender carries PASEO_SEND_ORIGIN already; a rolled-back daemon must not cost it a send."""
    origin_sw.live(**{A: False})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={"PASEO_SEND_ORIGIN": "ade:tool", "FAKE_ORIGIN_REJECT": "1"})
    assert p.returncode == 0, p.stderr
    assert _send_origin_seen(origin_sw) == ["ade:tool", None]


def test_an_archived_resume_drops_a_preset_origin(origin_sw):
    """Round 2 L2: a system origin never un-archives, so a preset one must not ride along on a resume."""
    origin_sw.live(**{A: True})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={guard.ALLOW_ENV: A, "PASEO_SEND_ORIGIN": "ade:tool"})
    assert p.returncode == 0, p.stderr
    assert _send_origin_seen(origin_sw) == [None]
    assert "dropping PASEO_SEND_ORIGIN" in p.stderr


def test_a_marked_send_killed_by_a_signal_exits_as_a_shell_shows_it(origin_sw):
    origin_sw.live(**{A: False})
    p = origin_sw.run("send", "--json", "--no-wait", "--", A, "hello", env={"FAKE_SELF_KILL": "1"})
    assert p.returncode == 143  # 128 + SIGTERM, not a negative code wrapped to 241


def test_a_prompt_read_from_a_stream_is_never_marked(origin_sw):
    origin_sw.live(**{A: False})
    origin_sw.run("send", "--json", "--no-wait", "--prompt-file", "/dev/null", "--", A)
    assert _send_origin_seen(origin_sw) == [None]


def _load_shim_module():
    loader = importlib.machinery.SourceFileLoader('ade_paseo_guard_r2', str(HELPER))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def test_run_marked_forwards_a_signal_to_the_child_and_maps_its_exit(tmp_path):
    import signal
    import threading

    child = tmp_path / "child"
    child.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(60)\n")
    child.chmod(0o755)
    t = threading.Timer(0.7, lambda: os.kill(os.getpid(), signal.SIGTERM))
    t.start()
    try:
        rc, err = _load_shim_module().run_marked(str(child), [], dict(os.environ))
    finally:
        t.cancel()
    assert rc == 128 + signal.SIGTERM and err == ""
