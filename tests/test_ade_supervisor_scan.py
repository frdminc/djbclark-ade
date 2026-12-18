"""bin/ade-supervisor-scan (2026-11-18): one notice per newly stuck Pi agent, and no repeat while it stays stuck.

The scan runs its sibling bin/ade-pi-stuck (faked here by a script that prints a fixture) and `paseo` (a fake that
records its argv and answers `agent inspect` from a file). A temporary HOME and state dir isolate the run, so nothing
touches the real supervisor state, launchd, Paseo or the network. Every fake is written through `_script`, which joins
lines with a real newline: no shell text is ever assembled by escaping inside a Python literal.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCAN = REPO / "bin" / "ade-supervisor-scan"
LEAD = "11111111-2222-3333-4444-555555555555"      # the test's own lead id, never a real session
NL = chr(10)


def _script(path: Path, *lines: str) -> None:
    path.write_text(NL.join(lines) + NL)
    path.chmod(0o755)


def _harness(tmp_path: Path, feed: list[dict], paseo_rc: int = 5, extra: dict | None = None):
    """A sandbox with a copy of the scan, the fixture behind it and a recording `paseo`."""
    home = tmp_path / "home"
    state = home / ".local" / "state" / "djbclark-ade" / "supervisor"
    state.mkdir(parents=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shutil.copy2(SCAN, bin_dir / "ade-supervisor-scan")
    for module in (REPO / "bin").glob("*.py"):      # ade_send_guard.py and its imports, as an install has them
        (bin_dir / module.name).symlink_to(module)
    (bin_dir / "feed.json").write_text(json.dumps(dict({"stuck": feed}, **(extra or {}))))
    _script(bin_dir / "ade-pi-stuck", "#!/bin/sh", "cat " + str(bin_dir / "feed.json"))
    sent = tmp_path / "sent.log"
    _paseo(bin_dir, tmp_path, sent, rc=paseo_rc)
    # Always stub hermes-ping: a real one on PATH would message the operator for real from a test.
    pinged = tmp_path / "hermes.log"
    _script(bin_dir / "hermes-ping", "#!/bin/sh", 'echo "$*" >> ' + str(pinged))
    return bin_dir, home, state, sent


def _paseo(bin_dir: Path, tmp_path: Path, sent: Path, rc: int = 5, archived: bool = False) -> None:
    """A fake `paseo`: `send` logs and exits with `rc`; `agent inspect` answers from a file (live unless `archived`)."""
    inspect = tmp_path / "inspect.json"
    inspect.write_text(json.dumps({"Archived": archived, "Id": LEAD, "Status": "idle"}))
    _script(bin_dir / "paseo", "#!/bin/sh", 'case "$1" in',
            '  send) echo "$*" >> ' + str(sent) + "; printf '%s\\n' '" + json.dumps({"status": "queued"}) + "'; exit " + str(rc) + ";;",
            "  agent) cat " + str(inspect) + ";;",
            "esac", "exit 0")


def _run(bin_dir: Path, home: Path, lead: str | None = LEAD) -> int:
    """Run the copy under the test's own HOME and state dir: the caller's ADE_SUPERVISOR_* never leak in."""
    state = home / ".local" / "state" / "djbclark-ade" / "supervisor"
    env = dict(os.environ, HOME=str(home), PATH=f"{bin_dir}:{os.environ['PATH']}", ADE_PASEO_TRANSPORT="cli")
    env.pop("ADE_PASEO_URL", None)
    env.pop("ADE_SUPERVISOR_LEAD", None)
    env.pop("ADE_SUPERVISOR_UNREAD_THRESHOLD", None)
    env.pop("BASH_ENV", None)                       # bash would source ~/.bashrc, which puts the REAL paseo and
    env.pop("ENV", None)                            # hermes-ping ahead of the test's fakes (tests/test_ade_paseo_guard.py)
    env["ADE_SUPERVISOR_STATE_DIR"] = str(state)
    if lead is not None:
        env["ADE_SUPERVISOR_LEAD"] = lead
    return subprocess.run([str(bin_dir / "ade-supervisor-scan")], env=env, capture_output=True, text=True).returncode


def _calls(sent: Path, verb: str) -> list[str]:
    return [line for line in sent.read_text().splitlines() if line.startswith(verb + " ")] if sent.exists() else []


def _messages(sent: Path) -> list[str]:
    """The `paseo send` calls only: the scan also inspects the lead before sending."""
    return _calls(sent, "send")


def _key(agent: str, account: str = "openai", lead: str = LEAD) -> str:
    """A dedupe key is namespaced by the recipient it was told to."""
    return f"{lead}|{agent}|{account}"


def _agent(ident: str, account: str = "openai", status: str = "running") -> dict:
    return {"id": ident, "name": ident, "account": account, "model": f"{account}/gpt-6.1-sol", "status": status,
            "stuck": True, "headroom_percent": 0.0, "quota_stale": False,
            "alternative": "pi/opencode-go-t-e/deepseek-v4-pro"}


def test_one_message_names_every_newly_stuck_agent(tmp_path: Path) -> None:
    bin_dir, home, _, sent = _harness(tmp_path, [_agent("a1"), _agent("b2", "anthropic")])
    assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1
    assert LEAD in messages[0]
    assert "2 new finding(s)" in messages[0] and "id=a1" in messages[0] and "id=b2" in messages[0]


def test_a_stuck_agent_is_noticed_once_not_every_run(tmp_path: Path) -> None:
    bin_dir, home, _, sent = _harness(tmp_path, [_agent("a1")])
    for _ in range(4):                                   # 4 runs at StartInterval 300 = 20 minutes
        assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 1


def test_cleared_agent_leaves_the_state_and_is_noticed_again_later(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1"), _agent("b2")])
    assert _run(bin_dir, home) == 0
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [_agent("a1")]}))            # b2 recovered
    assert _run(bin_dir, home) == 0
    assert json.loads((state / "notified").read_text()) == [_key("a1")]
    assert len(_messages(sent)) == 1                                     # the shrink alone says nothing
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [_agent("a1"), _agent("b2")]}))  # b2 stuck again
    assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 2 and "id=b2" in messages[1] and "id=a1" not in messages[1]


def test_closed_and_archived_agents_are_ignored(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1", status="closed"), _agent("b2", status="archived")])
    assert _run(bin_dir, home) == 0
    assert _messages(sent) == [] and json.loads((state / "notified").read_text()) == []


def test_a_pi_agent_in_error_is_noticed_with_its_pi_alternative(tmp_path: Path) -> None:
    """The scan used to drop every `error` entry: a Pi agent a 402 left in error (queue item 82) was never told."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("p1", "xai-oauth", status="error")])
    assert _run(bin_dir, home) == 0
    msgs = _messages(sent)
    assert len(msgs) == 1 and "p1" in msgs[0] and "(in error)" in msgs[0] and "pi/opencode-go-t-e/deepseek-v4-pro" in msgs[0]
    assert json.loads((state / "notified").read_text()) == [_key("p1", "xai-oauth")]


def test_an_errored_codex_agent_is_noticed_without_a_pi_alternative(tmp_path: Path) -> None:
    """A Codex or Claude agent in error is told as a notice; the message never offers it a Pi/DeepSeek alternative,
    even if a stale or hostile feed carries one, and it is noticed once, not every run."""
    entry = {"id": "k1", "name": "forks", "account": "codex", "model": "codex/gpt-6-astra", "family": "codex",
             "status": "error", "stuck": True, "headroom_percent": None, "quota_stale": None,
             "alternative": "pi/opencode-go-t-e/deepseek-v4-pro"}               # a stale feed: the scan must not relay it
    bin_dir, home, state, sent = _harness(tmp_path, [entry])
    assert _run(bin_dir, home) == 0 and _run(bin_dir, home) == 0
    msgs = _messages(sent)
    assert len(msgs) == 1 and "k1" in msgs[0] and "codex agent in error" in msgs[0]
    assert "no Pi alternative" in msgs[0] and "pi/" not in msgs[0] and "deepseek" not in msgs[0]
    assert json.loads((state / "notified").read_text()) == [_key("k1", "codex")]


def test_an_undelivered_send_keeps_the_notice_for_the_next_run(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")], paseo_rc=2)   # 2 = not delivered
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 1
    assert not (state / "notified").exists() or json.loads((state / "notified").read_text()) == []
    _paseo(bin_dir, tmp_path, sent, rc=5)
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 2 and json.loads((state / "notified").read_text()) == [_key("a1")]


def test_an_unset_lead_is_logged_and_sends_nothing(tmp_path: Path) -> None:
    """The lead id is never baked into the script: the environment or the state file supplies it."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home, lead=None) == 0
    assert _messages(sent) == []
    assert "no lead (neither ADE_SUPERVISOR_LEAD nor" in (state / "supervisor.log").read_text()


def test_the_lead_can_come_from_the_state_file(tmp_path: Path) -> None:
    """A lead handoff rewrites one file; the plist and its inventory row carry no agent id at all."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    (state / "lead").write_text(LEAD + NL)
    assert _run(bin_dir, home, lead=None) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and LEAD in messages[0]


def test_a_broken_scan_alerts_the_lead_once(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [])
    _script(bin_dir / "ade-pi-stuck", "#!/bin/sh", "exit 7")
    for _ in range(3):
        assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and "exit 7" in messages[0]
    assert f"{LEAD}|scan|broken" in json.loads((state / "notified").read_text())
    _script(bin_dir / "ade-pi-stuck", "#!/bin/sh", "cat " + str(bin_dir / "feed.json"))
    assert _run(bin_dir, home) == 0
    assert "scan|broken" not in json.loads((state / "notified").read_text())


def test_non_json_output_alerts_the_lead_once(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [])
    _script(bin_dir / "ade-pi-stuck", "#!/bin/sh", "echo not json at all")
    for _ in range(2):
        assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and "no usable JSON" in messages[0]


def test_json_that_is_not_an_object_alerts_instead_of_vanishing(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [])
    _script(bin_dir / "ade-pi-stuck", "#!/bin/sh", "echo []")
    assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and "no usable JSON" in messages[0]


def test_a_transient_failure_does_not_reannounce_known_agents(tmp_path: Path) -> None:
    """The broken-scan alert keeps the keys already told: a stuck agent is not re-announced after a blip."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home) == 0
    _script(bin_dir / "ade-pi-stuck", "#!/bin/sh", "exit 7")
    assert _run(bin_dir, home) == 0                                     # the outage alert
    _script(bin_dir / "ade-pi-stuck", "#!/bin/sh", "cat " + str(bin_dir / "feed.json"))
    assert _run(bin_dir, home) == 0                                     # a1 is still stuck
    messages = _messages(sent)
    assert len(messages) == 2 and "id=a1" not in messages[1]
    assert json.loads((state / "notified").read_text()) == [_key("a1")]


def test_an_archived_lead_is_not_messaged_and_the_operator_is_pinged_once(tmp_path: Path) -> None:
    """A send to an archived agent un-archives it, so the scan refuses; the operator hears about it once."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    _paseo(bin_dir, tmp_path, sent, archived=True)
    _script(bin_dir / "hermes-ping", "#!/bin/sh", 'echo "$*" >> ' + str(tmp_path / "hermes.log"))
    for _ in range(2):
        assert _run(bin_dir, home) == 0
    assert _messages(sent) == []
    assert len((tmp_path / "hermes.log").read_text().splitlines()) == 1
    assert not (state / "notified").exists()          # nothing was told, so the notice is still pending


def test_a_paseo_outage_escalates_after_the_guard_fails_open(tmp_path: Path) -> None:
    """The guard fails open when Paseo cannot answer (a documented choice, as in ade-progress): the send then fails
    and the operator is pinged once, rather than the notice vanishing."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    _script(bin_dir / "paseo", "#!/bin/sh",
            'case "$1" in', '  send) echo "$*" >> ' + str(sent) + "; exit 2;;", "  *) exit 4;;", "esac")
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 1                                     # attempted, and it failed
    assert len((tmp_path / "hermes.log").read_text().splitlines()) == 1
    assert (state / ".lead-unreachable.send-failed").exists()


def test_a_failed_escalation_is_retried_next_run(tmp_path: Path) -> None:
    """The unreachable marker is written only after hermes-ping succeeds, so a failed ping is retried."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    _paseo(bin_dir, tmp_path, sent, archived=True)
    calls = tmp_path / "ping.calls"
    _script(bin_dir / "hermes-ping", "#!/bin/sh", "echo x >> " + str(calls), "exit 1")
    assert _run(bin_dir, home) == 0
    assert _run(bin_dir, home) == 0
    assert len(calls.read_text().splitlines()) == 2          # retried, because it never reached the operator
    assert not (state / ".lead-unreachable.refused").exists()


def test_a_replaced_lead_redirects_the_notice_to_its_successor(tmp_path: Path) -> None:
    """After a lead self-handoff ade_send_guard answers "redirect" (exit 3): the notice follows the successor."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    (bin_dir / "ade_send_guard.py").unlink()          # stands in for the guard's redirect decision
    _script(bin_dir / "ade_send_guard.py", "#!/usr/bin/env python3", "import json",
            'print(json.dumps({"action": "redirect", "target": "SUCCESSOR-ID", "reason": "replaced by a handoff"}))',
            "raise SystemExit(3)")
    (state / "lead").write_text(LEAD + NL)               # the lead comes from the file, so the redirect rewrites it
    assert _run(bin_dir, home, lead=None) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and "-- SUCCESSOR-ID " in messages[0]     # `--` before the id, as ade-net-resume does
    assert json.loads((state / "notified").read_text()) == [_key("a1", lead="SUCCESSOR-ID")]
    assert "following the handoff to SUCCESSOR-ID" in (state / "supervisor.log").read_text()
    assert (state / "lead").read_text().strip() == "SUCCESSOR-ID"      # the handoff is followed, not logged forever
    assert _run(bin_dir, home, lead=None) == 0                        # the next run reads the new lead ...
    assert len(_messages(sent)) == 1                                  # ... and it has already heard everything


def test_a_lead_value_that_is_not_an_id_is_ignored(tmp_path: Path) -> None:
    """A lead value that could be read as a `paseo send` option never reaches the command."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home, lead="--dangerous") == 0
    assert _messages(sent) == []
    assert "is not an agent id" in (state / "supervisor.log").read_text()


def test_a_thin_account_is_reported_before_it_hits_zero(tmp_path: Path) -> None:
    extra = {"low": ["anthropic"], "accounts": {"anthropic": {"headroom": 4.0, "usable": True, "stale": False}}}
    bin_dir, home, state, sent = _harness(tmp_path, [], extra=extra)
    assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and "anthropic is thin (4.0% headroom)" in messages[0]
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 1                     # told once, not every 300 s


def test_a_failed_quota_read_alerts_the_lead_once(tmp_path: Path) -> None:
    """ade-pi-stuck still reports the known-empty agents; the unread rest is its own once-per-outage alert."""
    extra = {"quota_error": "aiuse exited 1"}
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")], extra=extra)
    for _ in range(2):
        assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1
    assert "quota unread" in messages[0] and "id=a1" in messages[0]
    assert f"{LEAD}|scan|quota-unread" in json.loads((state / "notified").read_text())


def test_a_guard_redirect_with_an_unusable_successor_is_refused(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    (bin_dir / "ade_send_guard.py").unlink()
    _script(bin_dir / "ade_send_guard.py", "#!/usr/bin/env python3", "import json",
            'print(json.dumps({"action": "redirect", "target": "--not-an-id", "reason": "replaced"}))',
            "raise SystemExit(3)")
    assert _run(bin_dir, home) == 0
    assert _messages(sent) == []
    log = (state / "supervisor.log").read_text()
    assert 'replacement lead id "--not-an-id" is unusable' in log   # %r would have cut the line short here
    assert len((tmp_path / "hermes.log").read_text().splitlines()) == 1
    assert not (state / "lead").exists()


def test_a_quota_unread_run_keeps_the_thin_accounts_it_already_told(tmp_path: Path) -> None:
    """Nothing can be read during an outage, so a thin account told before it is not announced again after it."""
    extra = {"low": ["anthropic"], "accounts": {"anthropic": {"headroom": 4.0, "usable": True, "stale": False}}}
    bin_dir, home, state, sent = _harness(tmp_path, [], extra=extra)
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 1
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [], "quota_error": "aiuse exited 1"}))
    assert _run(bin_dir, home) == 0
    (bin_dir / "feed.json").write_text(json.dumps(
        {"stuck": [], "low": ["anthropic"], "accounts": {"anthropic": {"headroom": 4.0, "usable": True, "stale": False}}}))
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 2                                     # the outage notice only, no repeat of thin|anthropic
    assert "anthropic is thin" not in _messages(sent)[-1]


def test_only_a_delivery_clears_the_escalation_marker(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    _paseo(bin_dir, tmp_path, sent, rc=2)                                # the send fails
    assert _run(bin_dir, home) == 0
    assert (state / ".lead-unreachable.send-failed").exists()
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": []}))        # nothing to send: no proof either
    _paseo(bin_dir, tmp_path, sent, rc=5)
    assert _run(bin_dir, home) == 0
    assert (state / ".lead-unreachable.send-failed").exists()


def test_each_cause_gets_its_own_escalation(tmp_path: Path) -> None:
    """One marker per cause: a bad lead during the same outage is still reported, not swallowed by the first."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home, lead=None) == 0                                 # no lead at all
    assert _run(bin_dir, home, lead="--nope") == 0                             # a lead that is not an id
    assert _run(bin_dir, home, lead="not an id") == 0
    pings = (tmp_path / "hermes.log").read_text().splitlines()
    assert len(pings) == 2                                                     # one per distinct cause
    assert (state / ".lead-unreachable.no-lead").exists()
    assert (state / ".lead-unreachable.bad-lead").exists()


def test_an_unreadable_stuck_list_alerts_instead_of_dying(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [])
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": None}))
    assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and "cannot read" in messages[0]
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": ["not-a-dict"]}))
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 1                     # the same alert key: told once


def test_an_unreadable_stuck_list_does_not_reannounce_after_recovery(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home) == 0                                      # a1 told
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": None}))      # unreadable run
    assert _run(bin_dir, home) == 0
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [_agent("a1")]}))   # a1 is still stuck
    assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 2 and "id=a1" not in messages[1]
    assert json.loads((state / "notified").read_text()) == [_key("a1")]


def test_a_redirect_that_fails_is_retried_to_the_successor(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")], paseo_rc=2)   # the send fails
    (bin_dir / "ade_send_guard.py").unlink()
    _script(bin_dir / "ade_send_guard.py", "#!/usr/bin/env python3", "import json",
            'print(json.dumps({"action": "redirect", "target": "SUCCESSOR-ID", "reason": "replaced"}))',
            "raise SystemExit(3)")
    assert _run(bin_dir, home) == 0
    assert not (state / "notified").exists()                   # nothing was delivered, so nothing is deduped
    _paseo(bin_dir, tmp_path, sent, rc=5)
    assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 2 and "-- SUCCESSOR-ID " in messages[1]
    assert json.loads((state / "notified").read_text()) == [_key("a1", lead="SUCCESSOR-ID")]


def test_an_env_lead_that_keeps_naming_a_replaced_lead_is_told_once(tmp_path: Path) -> None:
    """ADE_SUPERVISOR_LEAD still names the old lead: the notice follows the handoff, once, not every 300 s."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    (bin_dir / "ade_send_guard.py").unlink()
    _script(bin_dir / "ade_send_guard.py", "#!/usr/bin/env python3", "import json",
            'print(json.dumps({"action": "redirect", "target": "SUCCESSOR-ID", "reason": "replaced"}))',
            "raise SystemExit(3)")
    for _ in range(3):
        assert _run(bin_dir, home) == 0
    messages = _messages(sent)
    assert len(messages) == 1 and "-- SUCCESSOR-ID " in messages[0]
    assert not (state / "lead").exists()                        # the environment owns the value: nothing rewritten
    log = (state / "supervisor.log").read_text()
    assert log.count("still names") == 1                        # the handoff is reported once, not 288 times a day
    assert log.count("following the handoff") == 1


def test_quiet_runs_do_not_repeat_redirect_or_still_names_lines(tmp_path: Path) -> None:
    """With ADE_SUPERVISOR_LEAD naming a replaced lead, quiet runs log the redirect once and never spam (Carried 79)."""
    bin_dir, home, state, sent = _harness(tmp_path, [])
    (bin_dir / "ade_send_guard.py").unlink()
    _script(bin_dir / "ade_send_guard.py", "#!/usr/bin/env python3", "import json",
            'print(json.dumps({"action": "redirect", "target": "SUCCESSOR-ID", "reason": "replaced"}))',
            "raise SystemExit(3)")
    for _ in range(4):
        assert _run(bin_dir, home) == 0
    assert _messages(sent) == []
    log = (state / "supervisor.log").read_text()
    assert log.count("following the handoff") == 1              # written on first resolution, not every 300 s
    assert log.count("still names") == 0                        # deferred until a notice is actually delivered

    # When a finding later arrives and delivers to the successor, "still names" is logged once.
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [_agent("a1")]}))
    assert _run(bin_dir, home) == 0
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [_agent("a1"), _agent("a2", "anthropic")]}))
    assert _run(bin_dir, home) == 0
    log = (state / "supervisor.log").read_text()
    assert log.count("following the handoff") == 1
    assert log.count("still names") == 1
    assert len(_messages(sent)) == 2


def test_redirect_still_names_hint_waits_for_successful_delivery(tmp_path: Path) -> None:
    """A failed send does not suppress the ADE_SUPERVISOR_LEAD 'still names' hint; it logs once delivery succeeds."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")], paseo_rc=2)
    (bin_dir / "ade_send_guard.py").unlink()
    _script(bin_dir / "ade_send_guard.py", "#!/usr/bin/env python3", "import json",
            'print(json.dumps({"action": "redirect", "target": "SUCCESSOR-ID", "reason": "replaced"}))',
            "raise SystemExit(3)")
    assert _run(bin_dir, home) == 0
    log = (state / "supervisor.log").read_text()
    assert log.count("following the handoff") == 1
    assert log.count("still names") == 0

    _paseo(bin_dir, tmp_path, sent, rc=5)
    assert _run(bin_dir, home) == 0
    log = (state / "supervisor.log").read_text()
    assert log.count("following the handoff") == 1
    assert log.count("still names") == 1


def test_a_refused_lead_and_a_failed_send_are_separate_causes(tmp_path: Path) -> None:
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    _paseo(bin_dir, tmp_path, sent, archived=True)                  # the guard refuses
    assert _run(bin_dir, home) == 0
    _paseo(bin_dir, tmp_path, sent, rc=2)                           # now the send itself fails
    assert _run(bin_dir, home) == 0
    pings = (tmp_path / "hermes.log").read_text().splitlines()
    assert len(pings) == 2                                          # one per cause, same outage
    assert (state / ".lead-unreachable.refused").exists()
    assert (state / ".lead-unreachable.send-failed").exists()


def _plan_lines(state: Path) -> list[str]:
    return [line for line in (state / "supervisor.log").read_text().splitlines() if "re-handoff plan" in line]


def test_a_stuck_agent_is_planned_for_rehandoff_but_not_moved_by_default(tmp_path: Path) -> None:
    """The default scan logs the re-handoff it would do and never archives or relaunches (Carried 70, dry run)."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home) == 0
    plan = _plan_lines(state)
    assert len(plan) == 1 and "dry-run" in plan[0]
    assert "would-rehandoff" in plan[0] and "a1" in plan[0]
    assert not any("agent archive" in line for line in sent.read_text().splitlines())


def test_live_mode_refuses_to_move_anyone_until_the_executor_is_built(tmp_path: Path) -> None:
    """ADE_SUPERVISOR_REHANDOFF=live calls the executor, which is not built yet and must move nothing."""
    bin_dir, home, state, sent = _harness(tmp_path, [_agent("a1")])
    (bin_dir / "ade-supervisor-rehandoff").write_text(
        "#!/bin/sh\necho \"ade-supervisor-rehandoff: live re-handoff is not built; left where they are\"\nexit 1\n")
    (bin_dir / "ade-supervisor-rehandoff").chmod(0o755)
    env_home = home
    import os, subprocess
    env = dict(os.environ, HOME=str(env_home), PATH=f"{bin_dir}:{os.environ['PATH']}",
               ADE_SUPERVISOR_STATE_DIR=str(state), ADE_SUPERVISOR_LEAD=LEAD,
               ADE_SUPERVISOR_REHANDOFF="live", ADE_PASEO_TRANSPORT="cli")
    env.pop("ADE_PASEO_URL", None)
    env.pop("BASH_ENV", None)                       # see _run: bash must not source ~/.bashrc and reach the real paseo
    env.pop("ENV", None)
    assert subprocess.run([str(bin_dir / "ade-supervisor-scan")], env=env, capture_output=True, text=True).returncode == 0
    log = (state / "supervisor.log").read_text()
    assert "re-handoff executor failed" in log
    assert not any("agent archive" in line for line in sent.read_text().splitlines())


def test_an_empty_plan_is_never_logged(tmp_path: Path) -> None:
    """Nothing stuck: no plan line on the first run or the hundredth (it was 288 lines a day)."""
    bin_dir, home, state, _ = _harness(tmp_path, [])
    for _ in range(3):
        assert _run(bin_dir, home) == 0
    assert _plan_lines(state) == []
    assert not (state / "last-plan").exists()


def test_the_plan_is_logged_only_when_it_changes(tmp_path: Path) -> None:
    """The same plan on the next run adds no line; a changed plan and a cleared plan each add one."""
    bin_dir, home, state, _ = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home) == 0 and _run(bin_dir, home) == 0
    assert len(_plan_lines(state)) == 1
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [_agent("a1"), _agent("b2", "anthropic")]}))
    assert _run(bin_dir, home) == 0
    assert len(_plan_lines(state)) == 2 and "b2" in _plan_lines(state)[-1]
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": []}))
    assert _run(bin_dir, home) == 0 and _run(bin_dir, home) == 0
    assert len(_plan_lines(state)) == 3 and '"plan": []' in _plan_lines(state)[-1]      # the clear is news, once


def test_the_plan_file_is_written_atomically_and_leaves_nothing_behind(tmp_path: Path) -> None:
    """Temp alongside, then os.replace: no half-written plan, and no temp or plan file survives the run."""
    bin_dir, home, state, _ = _harness(tmp_path, [_agent("a1")])
    assert _run(bin_dir, home) == 0
    assert "os.replace" in SCAN.read_text()
    assert sorted(p.name for p in state.iterdir() if ".plan" in p.name or p.name.startswith(".notified.")) == []


def test_the_plan_names_only_pi_agents_and_carries_their_family(tmp_path: Path) -> None:
    """An errored Codex agent is told as a notice but is never in the re-handoff plan, so a future executor that
    acts on "the plan names it" cannot touch a non-Pi agent; every plan entry carries `family`."""
    codex = {"id": "k1", "name": "forks", "account": "codex", "model": "codex/gpt-6-astra", "family": "codex",
             "status": "error", "stuck": True, "headroom_percent": None, "quota_stale": None, "alternative": None}
    pi = dict(_agent("p1"), family="pi")
    bin_dir, home, state, sent = _harness(tmp_path, [codex, pi])
    assert _run(bin_dir, home) == 0
    assert len(_messages(sent)) == 1 and "k1" in _messages(sent)[0]          # the notice names both
    plan = json.loads(_plan_lines(state)[0].split("(dry-run) ", 1)[1])["plan"]
    assert [e["id"] for e in plan] == ["p1"] and plan[0]["family"] == "pi"
    assert "k1" not in (state / "supervisor.log").read_text().split("re-handoff plan", 1)[1].split("\n", 1)[0]


def test_live_rehandoff_executor_drives_cross_agent_handoff_and_skips_non_pi(tmp_path: Path) -> None:
    """bin/ade-supervisor-rehandoff requires PASEO_AGENT_ID, validates strict UUIDs (blocking option injection),
    acts only on family=='pi' would-rehandoff entries, cleans up temp checkpoints, and returns non-zero on failure."""
    import importlib.machinery
    import importlib.util
    import subprocess

    spec = importlib.util.spec_from_loader(
        "rehandoff",
        importlib.machinery.SourceFileLoader("rehandoff", str(REPO / "bin" / "ade-supervisor-rehandoff")),
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)

    pi_uuid = "11111111-1111-4111-8111-111111111111"
    caller_env = {"PASEO_AGENT_ID": "99999999-9999-4999-8999-999999999999"}
    calls: list[list[str]] = []
    seen_checkpoints: list[Path] = []

    def fake_run(argv, capture_output, text):
        calls.append(argv)
        cp = Path(argv[argv.index("--checkpoint") + 1])
        seen_checkpoints.append(cp)
        assert cp.exists() and (cp.stat().st_mode & 0o777) == 0o600
        return subprocess.CompletedProcess(argv, 0, "", "")

    plan = tmp_path / "rehandoff-plan.json"
    plan.write_text(json.dumps({
        "mode": "live",
        "plan": [
            {"id": pi_uuid, "family": "pi", "account": "openai", "alternative": "pi/opencode-go/x", "action": "would-rehandoff"},
            {"id": "22222222-2222-4222-8222-222222222222", "family": "codex", "account": "codex", "alternative": "x", "action": "would-rehandoff"},
            {"id": "33333333-3333-4333-8333-333333333333", "account": "openai", "alternative": "x", "action": "would-rehandoff"},
            {"id": "44444444-4444-4444-8444-444444444444", "family": "pi", "account": "anthropic", "action": "no-healthy-alternative"},
        ],
    }), encoding="utf-8")

    # Unset PASEO_AGENT_ID fails closed before invoking runner
    assert mod.rehandoff(plan, runner=fake_run, env={}) == 1
    assert calls == []

    # With caller identity, only strict-UUID family=='pi' would-rehandoff entry runs
    assert mod.rehandoff(plan, runner=fake_run, env=caller_env) == 0
    assert len(calls) == 1
    argv = calls[0]
    assert argv[1:3] == ["handoff", "--checkpoint"]
    assert f"--predecessor={pi_uuid}" in argv
    assert not seen_checkpoints[0].exists()

    # Option-injection id ('--help') is refused without invoking runner
    bad_plan = tmp_path / "bad-plan.json"
    bad_plan.write_text(json.dumps({
        "mode": "live",
        "plan": [{"id": "--help", "family": "pi", "account": "openai", "alternative": "x", "action": "would-rehandoff"}],
    }), encoding="utf-8")
    calls.clear()
    assert mod.rehandoff(bad_plan, runner=fake_run, env=caller_env) == 1
    assert calls == []

    def failing_run(argv, capture_output, text):
        return subprocess.CompletedProcess(argv, 1, "", "blocked")

    assert mod.rehandoff(plan, runner=failing_run, env=caller_env) == 1


def test_transient_unread_mapped_suppresses_flapping_and_alerts_after_threshold(tmp_path: Path) -> None:
    """1-2 transient partial-snapshot omissions of a mapped account do not spam the lead; 3 consecutive
    omissions alert once with an accurate message, and recovery resets the counter."""
    bin_dir, home, state, sent = _harness(tmp_path, [], extra={"unread_mapped": ["opencode-go-djbclark"]})
    # Runs 1 and 2: transiently unread (< 3), logged quietly, zero messages sent.
    assert _run(bin_dir, home) == 0
    assert _run(bin_dir, home) == 0
    assert _messages(sent) == []
    assert json.loads((state / "unread-counts").read_text()) == {"opencode-go-djbclark": 2}
    assert "transiently unread (2/3 scans)" in (state / "supervisor.log").read_text()

    # Recovery on run 3 resets the counter cleanly without alerting.
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [], "unread_mapped": []}))
    assert _run(bin_dir, home) == 0
    assert _messages(sent) == []
    assert json.loads((state / "unread-counts").read_text()) == {}

    # Three consecutive omissions trigger exactly one alert; a fourth run dedupes.
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [], "unread_mapped": ["opencode-go-djbclark"]}))
    for _ in range(4):
        assert _run(bin_dir, home) == 0
    msgs = _messages(sent)
    assert len(msgs) == 1
    assert "mapped account opencode-go-djbclark missing from aiuse for 3 consecutive scans" in msgs[0]
    assert "no quota mapping" not in msgs[0]
    assert f"{LEAD}|unread-mapped|opencode-go-djbclark" in json.loads((state / "notified").read_text())
    assert json.loads((state / "unread-counts").read_text()) == {"opencode-go-djbclark": 4}


def test_quota_error_preserves_unread_counts_without_incrementing(tmp_path: Path) -> None:
    """A full quota_error outage must not increment or wipe per-account unread counts."""
    bin_dir, home, state, sent = _harness(tmp_path, [], extra={"unread_mapped": ["opencode-go-djbclark"]})
    assert _run(bin_dir, home) == 0
    assert json.loads((state / "unread-counts").read_text()) == {"opencode-go-djbclark": 1}
    (bin_dir / "feed.json").write_text(json.dumps({"stuck": [], "quota_error": "aiuse exited 1"}))
    assert _run(bin_dir, home) == 0
    assert json.loads((state / "unread-counts").read_text()) == {"opencode-go-djbclark": 1}
    assert len(_messages(sent)) == 1 and "quota unread" in _messages(sent)[0]

