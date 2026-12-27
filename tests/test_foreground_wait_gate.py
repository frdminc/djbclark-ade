import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "claude/hooks/bash_habits_gate.py"
sys.path.insert(0, str(GATE.parent))
from bash_habits_gate import foreground_wait_reason  # noqa: E402


@pytest.mark.parametrize("cmd", [
    "for i in $(seq 1 20); do gh run view 1; sleep 45; done",
    "while true; do cat x; sleep 30; done",
    "sleep 600",
    "sleep 40; ls; sleep 40",
    "gh run watch 5 --interval 120",
    "cd r && deadline run --budget 45m -- gh-pr-wait 5",
    "paseo wait abc",
    "tail -f log",
    "ade-wake-when -- true && sleep 600",
    "rtk paseo wait abc",
    "rtk proxy sleep 600",
    "stdbuf -oL sleep 600",
    "gh -R o/r event listen",
    "gh -R o/r run watch 1 --interval 120",
    "sleep infinity",
    'sleep "600"',
    'while true; do x; sleep "45"; done',
    "tail '-f' log",
    "gh pr checks 5 --watch=true --interval 60",
    "gh-pr-checks 5 --watch --interval 60",
    "nice -n 10 sleep 600",
    "env -i sleep 600",
    'sleep "infinity"',
    "sleep '600s'",
    "paseo 'wait' abc",
    "env -u FOO sleep 600",
    "env --chdir=/tmp sleep 600",
    "env -C/tmp paseo wait abc",
    "env --chdir /tmp sleep 600",
    "setsid -w sleep 600",
    "deadline run --budget 1h -- sleep 600",
    "watch -n 5 date",
    "bash -c 'for i in 1 2; do sleep 50; done'",
])
def test_foreground_waits_are_denied(cmd):
    assert foreground_wait_reason(cmd)


@pytest.mark.parametrize("cmd", [
    "sleep 30; cat log",
    "for i in 1 2 3; do curl -s x && break; sleep 2; done",
    "gh run view 5 --json status",
    "gh-pr-wait cleanup",
    "echo 'for i in 1; do sleep 90; done'",
    "cat > s.sh <<'E'\nwhile true; do sleep 90; done\nE",
    "~/src/djbclark-ade/bin/ade-wake-when -- bash -c 'while true; do sleep 90; done'",
    "nohup ./wait.sh >log 2>&1 &",
    "tail -5 log",
    "gh pr checks 5 --watch=false",
    'gh pr checks 5 --watch="false" --interval 60',
])
def test_non_waiting_commands_pass(cmd):
    assert foreground_wait_reason(cmd) is None


def _hook(mode, **tool_input):
    return subprocess.run([sys.executable, str(GATE), mode], capture_output=True, text=True,
                          input=json.dumps({"tool_name": "Bash", "tool_input": tool_input}),
                          env={**os.environ, "BASH_HABITS_GATE_OFF": "", "BASH_HABITS_WAIT_OFF": ""})


def test_hook_modes_deny_and_run_in_background_passes():
    assert _hook("--pi", command="sleep 600").returncode == 2
    assert _hook("--codex", command="sleep 600").returncode == 2
    assert "deny" in _hook("--claude", command="sleep 600").stdout
    assert _hook("--claude", command="sleep 600", run_in_background=True).stdout == ""
    # Pi runs the wait rule only: another rule's offence passes.
    assert _hook("--pi", command="grep -r x .").returncode == 0


def test_wake_when_returns_at_once_and_messages_the_caller(tmp_path):
    sent = tmp_path / "sent"
    paseo = tmp_path / "paseo"
    paseo.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {sent}.tmp && mv {sent}.tmp {sent}\n")
    paseo.chmod(0o755)
    env = {**os.environ, "PASEO_AGENT_ID": "agent-1", "PASEO_CLI": str(paseo), "XDG_STATE_HOME": str(tmp_path)}
    start = time.monotonic()
    done = subprocess.run([sys.executable, str(ROOT / "bin/ade-wake-when"), "--", "sh", "-c", "sleep 3; exit 7"],
                          capture_output=True, text=True, env=env, check=True)
    assert time.monotonic() - start < 2.5 and "log" in done.stdout
    deadline = time.monotonic() + 30
    while not sent.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    text = sent.read_text()
    assert "agent-1" in text and "rc=7" in text and "--behavior\nqueue" in text


def test_claude_sub_agent_keeps_its_bounded_foreground_wait():
    payload = {"tool_name": "Bash", "agent_id": "a1", "tool_input": {"command": "while kill -0 1; do sleep 10; done"}}
    r = subprocess.run([sys.executable, str(GATE), "--claude"], input=json.dumps(payload), capture_output=True, text=True,
                       env={**os.environ, "BASH_HABITS_GATE_OFF": "", "BASH_HABITS_WAIT_OFF": ""})
    assert r.returncode == 0 and r.stdout == ""


@pytest.mark.parametrize("budget", ["nan", "inf", "-1", "0"])
def test_wake_when_refuses_an_unbounded_budget(budget):
    r = subprocess.run([sys.executable, str(ROOT / "bin/ade-wake-when"), "--budget", budget, "--", "true"],
                       capture_output=True, text=True, env={**os.environ, "PASEO_AGENT_ID": "x"})
    assert r.returncode == 2


def test_quoted_watch_false_passes_the_whole_hook():
    for mode in ("--claude", "--codex", "--pi"):
        r = _hook(mode, command='gh pr checks 5 --watch="false"')
        assert (r.returncode, r.stdout) == (0, ""), mode
