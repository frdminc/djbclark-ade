"""bin/ade_no_report.py: launch receipts and the NO-REPORT watcher (issue #1287, docs/no-report-detector.md).

Every test builds its own state and reports directories under tmp_path, a fake clock, a scripted probe and a recording sender: nothing
reaches a real Paseo daemon, a real lead or ~/.local/state.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_no_report as nr  # noqa: E402

LEAD = "f6ace2b4-c233-48f4-bf6d-c666685191f9"
WORKER = "35f8c57d-8a9d-46ee-8e03-b2f1f3a21bd9"
T0 = 1_800_000_000.0


def snap(status="idle", *, archived=False, perms=0, ended=True, updated="2026-12-04T22:38:22.000Z"):
    return nr.Snapshot(status=status, archived=archived, pending_permissions=perms, turn_ended=ended, updated_at=updated)


class FakeProbe:
    """snapshot() returns `current` (a Snapshot, None or an Exception to raise); `hook` runs before each answer."""

    def __init__(self, current):
        self.current = current
        self.calls = 0
        self.hook = None

    def snapshot(self, agent_id):
        self.calls += 1
        if self.hook:
            self.hook(self.calls)
        if isinstance(self.current, Exception):
            raise self.current
        return self.current


class Sender:
    def __init__(self, outcome="sent"):
        self.outcome = outcome
        self.sent: list[tuple[str, str]] = []

    def __call__(self, lead, text):
        self.sent.append((lead, text))
        return self.outcome


class World:
    def __init__(self, tmp_path: Path, *, stub=True):
        self.state = tmp_path / "state"
        self.reports = tmp_path / "reports" / LEAD
        self.reports.mkdir(parents=True)
        self.report = self.reports / "slice-report.md"
        self.done = Path(str(self.report) + ".done")
        if stub:
            fd = os.open(self.report, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(nr.STUB_TEXT)
        self.clock = T0
        self.probe = FakeProbe(snap())
        self.sender = Sender()
        self.receipt = nr.write_receipt(agent_id=WORKER, lead=LEAD, cwd=str(tmp_path), report=str(self.report), done=str(self.done),
                                        slice_name="slice", workspace_id="wks_x", stub=nr.stub_identity(str(self.report)),
                                        state_dir=self.state, now=T0)

    def cfg(self, **over):
        c = nr.Config(state_dir=self.state, now=lambda: self.clock, probe=self.probe, sender=self.sender, **over)
        return c

    def scan(self, advance=0.0, **over):
        self.clock += advance
        return nr.scan(self.cfg(**over))

    def rec(self):
        return json.loads(self.receipt.read_text())


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


# ---------------------------------------------------------------- the observed case

def test_observed_no_report_turn_marks_and_notifies_once(w):
    before = w.report.read_bytes()
    assert w.scan() == {WORKER: "grace-started"}
    assert w.scan(30) == {WORKER: "grace-waiting"} and not w.done.exists() and not w.sender.sent
    assert w.scan(61) == {WORKER: nr.NOTIFIED}
    assert w.done.read_text().startswith("NO-REPORT: worker " + WORKER)
    assert w.report.read_bytes() == before                      # the stub is kept exactly as it was
    assert len(w.sender.sent) == 1 and w.sender.sent[0][0] == LEAD
    text = w.sender.sent[0][1]
    assert "NO-REPORT" in text and WORKER in text and str(w.report) in text and "Nothing was retried or archived" in text
    assert w.rec()["state"] == nr.NOTIFIED and w.rec()["notice"] == "sent"


def test_duplicate_scans_and_events_send_nothing_more(w):
    w.scan()
    w.scan(100)
    for _ in range(3):
        assert w.scan(500) == {WORKER: nr.NOTIFIED}
    assert len(w.sender.sent) == 1


def test_a_turn_that_ended_before_the_watcher_attached_is_replayed_from_the_receipt(w):
    # the receipt was written at T0, the watcher first looks an hour later: the settled worker is judged as of now
    assert w.scan(3600) == {WORKER: "grace-started"}
    assert w.scan(95) == {WORKER: nr.NOTIFIED}
    assert len(w.sender.sent) == 1


def test_a_restart_between_scans_keeps_the_grace_clock(w):
    w.scan()
    w.clock += 50
    # a brand new Config and probe object stand in for a restarted watcher
    c = nr.Config(state_dir=w.state, now=lambda: w.clock, probe=FakeProbe(snap()), sender=w.sender)
    assert nr.scan(c) == {WORKER: "grace-waiting"}
    w.clock += 50
    c = nr.Config(state_dir=w.state, now=lambda: w.clock, probe=FakeProbe(snap()), sender=w.sender)
    assert nr.scan(c) == {WORKER: nr.NOTIFIED}


# ---------------------------------------------------------------- the worker did report

def test_a_normal_report_is_never_flagged(w):
    w.report.write_text("STATUS: done\nthe deliverable\nDONE\n")
    w.done.write_text("")
    assert w.scan() == {WORKER: nr.REPORTED}
    assert not w.sender.sent and w.done.read_text() == ""
    assert w.probe.calls == 0                                   # settled by the files alone


def test_a_report_written_in_place_or_replaced_counts(tmp_path):
    for how in ("in-place", "replaced"):
        w = World(tmp_path / how)
        if how == "in-place":
            w.report.write_text("STATUS: working\nprogress\n")
        else:
            tmp = w.report.with_name("tmp")
            tmp.write_text("STATUS: working\n")                 # same text, a different file: the worker's own Write
            os.replace(tmp, w.report)
        assert w.scan() == {WORKER: nr.REPORTED}, how
        assert not w.sender.sent and not w.done.exists()


def test_a_marker_the_worker_touched_alone_counts_as_reported(w):
    w.done.write_text("")
    assert w.scan() == {WORKER: nr.REPORTED} and not w.sender.sent


def test_a_delayed_report_during_the_grace_period_wins(w):
    w.scan()
    w.report.write_text("STATUS: working\nstill going\n")
    assert w.scan(100) == {WORKER: nr.REPORTED}
    assert not w.sender.sent and not w.done.exists()


def test_a_report_that_lands_during_the_final_recheck_wins(w):
    w.scan()
    w.clock += 100
    w.probe.hook = lambda n: w.report.write_text("STATUS: working\nlate\n") if n == 2 else None   # between probe 1 and the recheck's probe
    c = w.cfg()
    assert nr.scan(c) == {WORKER: nr.REPORTED}
    assert not w.sender.sent and not w.done.exists() and "late" in w.report.read_text()


def test_a_report_that_lands_while_the_marker_is_written_empties_our_marker(w, monkeypatch):
    w.scan()
    real = nr._create_marker

    def create_then_worker_writes(rec, text):
        ok = real(rec, text)
        w.report.write_text("STATUS: working\nraced\n")
        return ok
    monkeypatch.setattr(nr, "_create_marker", create_then_worker_writes)
    assert w.scan(100) == {WORKER: nr.RACED}
    assert not w.done.exists() and not w.sender.sent            # our untouched marker is removed: no `.done` beside a half-written report
    assert w.rec()["state"] == nr.RACED


def test_a_raced_marker_the_worker_already_touched_is_emptied_not_removed(w, monkeypatch):
    w.scan()
    real = nr._create_marker

    def create_then_worker_touches(rec, text):
        ident = real(rec, text)
        w.report.write_text("STATUS: working\nraced\n")
        os.utime(w.done, ns=(1, 1))                              # the worker's own `touch` moved the mtime
        return ident
    monkeypatch.setattr(nr, "_create_marker", create_then_worker_touches)
    assert w.scan(100) == {WORKER: nr.RACED} and w.done.exists() and w.done.read_text() == ""


def test_a_marker_the_worker_created_first_is_never_overwritten(w, monkeypatch):
    w.scan()

    def worker_touches_first(rec, text):
        w.done.write_text("worker's own marker")
        return real(rec, text)
    real = nr._create_marker
    monkeypatch.setattr(nr, "_create_marker", worker_touches_first)
    assert w.scan(100) == {WORKER: nr.REPORTED}
    assert w.done.read_text() == "worker's own marker" and not w.sender.sent


# ---------------------------------------------------------------- the worker is still going

@pytest.mark.parametrize("probe", [snap("running", ended=True), snap("running", ended=False), snap("idle", perms=1),
                                   snap("idle", ended=False), snap("closed"), snap("error"), snap("initializing")])
def test_a_running_paused_waiting_or_unstarted_worker_is_never_flagged(w, probe):
    w.probe.current = probe
    for step in (0, 200, 4000):
        assert w.scan(step)[WORKER] in ("busy",)
    assert not w.sender.sent and not w.done.exists() and w.rec()["idle_since"] is None


def test_the_grace_clock_restarts_when_the_worker_ran_again(w):
    w.scan()
    w.probe.current = snap("running")
    assert w.scan(60) == {WORKER: "busy"}
    w.probe.current = snap()
    assert w.scan(10) == {WORKER: "grace-started"}              # the clock began again
    assert w.scan(80) == {WORKER: "grace-waiting"}
    assert w.scan(20) == {WORKER: nr.NOTIFIED}


def test_a_changed_updated_at_restarts_the_grace_clock(w):
    w.scan()
    w.probe.current = snap(updated="2026-12-04T22:50:00.000Z")
    assert w.scan(100) == {WORKER: "grace-started"} and not w.sender.sent


def test_the_recheck_that_finds_the_worker_busy_again_says_nothing(w):
    w.scan()
    w.clock += 100
    w.probe.hook = lambda n: setattr(w.probe, "current", snap("running")) if n == 3 else None  # call 3: the recheck
    assert nr.scan(w.cfg()) == {WORKER: "busy"} and not w.sender.sent and not w.done.exists()


def test_an_archived_worker_is_the_leads_own_decision(w):
    w.probe.current = snap(archived=True, status="closed")
    assert w.scan() == {WORKER: nr.ARCHIVED} and not w.sender.sent and not w.done.exists()


def test_an_unreadable_daemon_changes_nothing(w):
    w.scan()
    w.probe.current = nr.ProbeError("daemon down")
    c = w.cfg()
    assert nr.scan(c) == {WORKER: "probe-error"} and c.warnings
    assert w.rec()["idle_since"] is not None and not w.sender.sent


def test_an_agent_the_daemon_does_not_know_waits_for_expiry(w):
    w.probe.current = None
    assert w.scan() == {WORKER: "not-found"} and not w.sender.sent
    assert w.scan(49 * 3600) == {WORKER: nr.EXPIRED}


# ---------------------------------------------------------------- the notice

def test_a_busy_lead_gets_the_notice_later_and_only_once(w):
    w.sender.outcome = "later"
    w.scan()
    assert w.scan(100) == {WORKER: "notice-later"}
    assert w.done.read_text().startswith("NO-REPORT:") and w.rec()["state"] == nr.MARKED
    assert w.scan(60) == {WORKER: "notice-later"}                # still busy: the marker is not judged again, the notice is retried
    w.sender.outcome = "sent"
    assert w.scan(60) == {WORKER: nr.NOTIFIED}
    assert w.scan(60) == {WORKER: nr.NOTIFIED}
    assert len(w.sender.sent) == 3 and w.rec()["notice"] == "sent"     # two refused attempts that reached nobody, then the one notice
    assert w.scan(60) == {WORKER: nr.NOTIFIED} and len(w.sender.sent) == 3


def test_a_send_that_was_begun_and_never_confirmed_is_not_repeated(w):
    w.scan()
    w.scan(100)
    rec = w.rec()
    rec["state"] = nr.SENDING                                    # a crash between the send and its record
    w.receipt.write_text(json.dumps(rec))
    n = len(w.sender.sent)
    assert w.scan(60) == {WORKER: nr.NOTIFIED}
    assert len(w.sender.sent) == n and w.rec()["notice"] == "unconfirmed"


def test_a_sender_that_raises_is_retried_not_fatal(w):
    def boom(lead, text):
        raise RuntimeError("paseo exploded")
    w.sender = boom
    w.scan()
    w.clock += 100
    c = w.cfg()
    assert nr.scan(c) == {WORKER: "notice-later"} and any("paseo exploded" in x for x in c.warnings)
    assert w.rec()["state"] == nr.MARKED


def test_a_missing_marker_directory_still_notifies_and_never_stops_the_pass(tmp_path):
    w = World(tmp_path)
    ghost = tmp_path / "gone" / "x-report.md"                    # a brief-labelled report in a directory nobody made
    other = "11111111-2222-4333-8444-555555555555"
    nr.write_receipt(agent_id=other, lead=LEAD, cwd=str(tmp_path), report=str(ghost), done=str(ghost) + ".done", stub=None,
                     state_dir=w.state, now=T0)
    w.scan()
    c = w.cfg()
    w.clock += 100
    res = nr.scan(c)
    assert res == {WORKER: nr.NOTIFIED, other: nr.NOTIFIED}      # the broken one did not stop the good one, and its lead was told
    assert any("done marker not written" in x for x in c.warnings)
    assert any("could not be written" in t for _, t in w.sender.sent)
    assert not ghost.parent.exists()


def test_one_receipt_that_raises_never_stops_the_others(w):
    bad = json.loads(w.receipt.read_text())
    bad.update(agent_id="00000000-1111-4222-8333-444444444444", created_at="not-a-number")
    (w.state / "receipts" / (bad["agent_id"] + ".json")).write_text(json.dumps(bad))
    c = w.cfg()
    res = nr.scan(c)
    assert res == {WORKER: "grace-started"} and any("judging failed" in x for x in c.warnings)


def test_a_send_with_an_unknown_outcome_is_never_repeated(w):
    w.sender.outcome = "unknown"
    w.scan()
    assert w.scan(100) == {WORKER: nr.NOTIFIED} and w.rec()["notice"] == "unconfirmed"
    w.sender.outcome = "sent"
    w.scan(100)
    assert len(w.sender.sent) == 1


def test_a_guard_refusal_is_final_not_probed_every_run(w):
    w.sender.outcome = "refused"
    w.scan()
    assert w.scan(100) == {WORKER: nr.NOTIFIED} and w.rec()["notice"] == "refused-by-guard" and w.done.exists()
    w.scan(100)
    assert len(w.sender.sent) == 1


def test_a_report_written_while_the_notice_waits_cancels_the_notice(w):
    w.sender.outcome = "later"
    w.scan()
    w.scan(100)
    w.report.write_text("STATUS: done\nreal report\nDONE\n")
    w.sender.outcome = "sent"
    n = len(w.sender.sent)
    assert w.scan(60) == {WORKER: nr.REPORTED} and len(w.sender.sent) == n and w.rec()["notice"] == "skipped-late-report"


def test_terminal_receipts_are_pruned_after_the_limit_and_pending_ones_never(tmp_path):
    w = World(tmp_path)
    w.report.write_text("STATUS: done\nDONE\n")
    w.scan()                                                      # -> reported
    w.clock += 20 * 86400
    nr.scan(w.cfg())
    assert not w.receipt.exists()


def test_dry_run_writes_nothing(w):
    w.scan()
    w.clock += 100
    c = w.cfg(dry_run=True)
    assert nr.scan(c) == {WORKER: "would-notify"}
    assert not w.done.exists() and not w.sender.sent and w.rec()["state"] == nr.PENDING


def test_a_receipt_older_than_the_limit_expires(w):
    assert w.scan(49 * 3600) == {WORKER: nr.EXPIRED} and not w.sender.sent and not w.done.exists()


def test_a_report_path_that_never_existed_is_untouched_until_it_appears(tmp_path):
    w = World(tmp_path, stub=False)                              # a brief-labelled report nobody reserved
    assert w.rec()["stub"] is None
    w.scan()
    assert w.scan(100) == {WORKER: nr.NOTIFIED}
    w2 = World(tmp_path / "b", stub=False)
    w2.scan()
    w2.report.write_text("STATUS: working\n")
    assert w2.scan(100) == {WORKER: nr.REPORTED}


def test_only_one_scan_runs_at_a_time(w):
    w.state.mkdir(parents=True, exist_ok=True)
    with open(w.state / "watch.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        c = w.cfg()
        assert nr.scan(c) == {} and any("lock" in e for e in c.events)


# ---------------------------------------------------------------- receipts

def test_write_receipt_validates_and_is_private(tmp_path):
    p = nr.write_receipt(agent_id=WORKER, lead=LEAD, cwd="/x", report="/r/a-report.md", done="/r/a-report.md.done", stub=None,
                         state_dir=tmp_path / "s")
    assert p.stat().st_mode & 0o077 == 0
    assert (tmp_path / "s").stat().st_mode & 0o077 == 0 and (tmp_path / "s/receipts").stat().st_mode & 0o077 == 0
    for bad in ({"agent_id": "nope"}, {"lead": "main"}, {"report": "relative.md"}, {"done": "/r/x\n.done"}, {"cwd": ""},
                {"done": "/elsewhere/a-report.md.done"}, {"slice_name": "no spaces; rm"}):
        kw = dict(agent_id=WORKER, lead=LEAD, cwd="/x", report="/r/a-report.md", done="/r/a-report.md.done", stub=None, state_dir=tmp_path / "s")
        kw.update(bad)
        with pytest.raises(nr.NoReportError):
            nr.write_receipt(**kw)


def test_a_receipt_only_speaks_for_its_own_file_name(w, tmp_path):
    other = w.receipt.with_name("11111111-1111-4111-8111-111111111111.json")
    other.write_text(w.receipt.read_text())
    assert nr.load_receipt(other) is None
    c = w.cfg()
    assert WORKER in nr.scan(c) and any("malformed" in x for x in c.warnings)


def test_a_malformed_receipt_is_skipped_not_fatal(w):
    (w.state / "receipts/garbage.json").write_text("{not json")
    c = w.cfg()
    assert nr.scan(c) == {WORKER: "grace-started"} and c.warnings


def test_stub_identity_is_none_for_anything_but_the_exact_stub(tmp_path):
    f = tmp_path / "r.md"
    assert nr.stub_identity(str(f)) is None
    f.write_text("STATUS: working\nmore\n")
    assert nr.stub_identity(str(f)) is None
    f.write_text(nr.STUB_TEXT)
    ident = nr.stub_identity(str(f))
    assert ident and ident["size"] == len(nr.STUB_TEXT)
    link = tmp_path / "l.md"
    link.symlink_to(f)
    assert nr.stub_identity(str(link)) is None


# ---------------------------------------------------------------- the daemon probe

class FakeClient:
    def __init__(self, info, entries=None, exc=None, older=False):
        self.info, self.entries, self.exc, self.older = info, entries or [], exc, older

    def inspect_agent(self, agent_id, cli_shape=True):
        if self.exc:
            raise self.exc
        return self.info

    def iter_agent_timeline_pages(self, agent_id, limit=None):
        yield self.entries, "default", self.older


def entries(*types):
    return [{"item": {"type": t, "text": "x"}} for t in types]


def info(status="idle", archived=False, perms=()):
    return {"Status": status, "Archived": archived, "PendingPermissions": list(perms), "UpdatedAt": "t1"}


def test_probe_sees_the_observed_turn_as_ended():
    p = nr.DaemonProbe(client=FakeClient(info(), entries("user_message", "assistant_message", "plugin")))
    s = p.snapshot(WORKER)
    assert s.status == "idle" and s.turn_ended and s.pending_permissions == 0 and s.updated_at == "t1"


@pytest.mark.parametrize("types,ended", [(("user_message",), False), (("user_message", "plugin"), False),
                                          (("user_message", "tool_call"), False), (("user_message", "error"), True),
                                          (("user_message", "reasoning", "tool_call", "assistant_message"), False),
                                          (("user_message", "assistant_message", "user_message", "assistant_message"), False),
                                          (("assistant_message", "user_message", "assistant_message"), False), ((), False)])
def test_probe_flags_only_a_first_turn_with_an_answer_and_no_tool_call(types, ended):
    assert nr.DaemonProbe(client=FakeClient(info(), entries(*types))).snapshot(WORKER).turn_ended is ended


def test_probe_never_judges_a_history_longer_than_one_page():
    c = FakeClient(info(), entries("user_message", "assistant_message"), older=True)
    assert nr.DaemonProbe(client=c).snapshot(WORKER).turn_ended is False


def test_probe_skips_the_timeline_for_a_busy_worker_and_reports_cards():
    c = FakeClient(info("running"), entries("user_message", "assistant_message"))
    assert nr.DaemonProbe(client=c).snapshot(WORKER).turn_ended is False
    s = nr.DaemonProbe(client=FakeClient(info(perms=[{"id": "p"}]), entries("user_message", "assistant_message"))).snapshot(WORKER)
    assert s.pending_permissions == 1


def test_probe_maps_unknown_agent_and_daemon_errors():
    import ade_paseo_client as pc
    assert nr.DaemonProbe(client=FakeClient(None, exc=pc.AgentNotFoundError("gone"))).snapshot(WORKER) is None
    with pytest.raises(nr.ProbeError):
        nr.DaemonProbe(client=FakeClient(None, exc=pc.DaemonError("down"))).snapshot(WORKER)


# ---------------------------------------------------------------- the real sender's rules

def test_sender_never_interrupts_a_busy_lead_and_sends_through_the_guard(tmp_path, monkeypatch):
    import ade_subagent_stalls as st
    calls = []
    monkeypatch.setattr(st, "handed_off_to", lambda cfg, parent, warnings, run_state=None: None)
    monkeypatch.setattr(st, "parent_idle", lambda cfg, pid, warnings, run_state=None: idle["v"])
    monkeypatch.setattr(nr, "_has_open_card", lambda *a, **k: False)

    class Proc:
        returncode = 5
        stderr = ""
    monkeypatch.setattr(st, "_run_env", lambda argv, env, warnings: calls.append((argv, env)) or Proc())
    idle = {"v": False}
    warnings: list[str] = []
    send = nr.make_sender(tmp_path, paseo=Path("/bin/true"), paseo_guard=Path("/bin/true"), daemon_url=None, warnings=warnings)
    assert send(LEAD, "hello") == "later" and not calls
    idle["v"] = True
    assert send(LEAD, "hello") == "sent" and calls[0][0][-2:] == [LEAD, "hello"]
    assert "PASEO_AGENT_ID" not in (calls[0][1] or {})           # the automated send carries no launcher identity


def test_sender_leaves_a_handed_off_or_refused_lead_alone(tmp_path, monkeypatch):
    import ade_subagent_stalls as st
    sent = []
    monkeypatch.setattr(st, "parent_idle", lambda *a, **k: True)
    monkeypatch.setattr(st, "_run_env", lambda *a, **k: sent.append(1))
    monkeypatch.setattr(st, "handed_off_to", lambda cfg, parent, warnings, run_state=None: parent)       # the guard refuses
    send = nr.make_sender(tmp_path, paseo=Path("/bin/true"), paseo_guard=Path("/bin/true"), daemon_url=None, warnings=[])
    assert send(LEAD, "x") == "refused" and not sent


def test_sender_checks_the_successor_of_a_handed_off_lead_and_maps_outcomes(tmp_path, monkeypatch):
    import ade_subagent_stalls as st
    successor = "99999999-aaaa-4bbb-8ccc-333333333333"
    checked, results = [], []
    monkeypatch.setattr(st, "handed_off_to", lambda cfg, parent, warnings, run_state=None: successor)
    monkeypatch.setattr(st, "parent_idle", lambda cfg, pid, warnings, run_state=None: checked.append(pid) or True)
    monkeypatch.setattr(nr, "_has_open_card", lambda *a, **k: False)

    class Proc:
        def __init__(self, rc):
            self.returncode, self.stderr = rc, ""
    monkeypatch.setattr(st, "_run_env", lambda argv, env, warnings: results.pop(0))
    send = nr.make_sender(tmp_path, paseo=Path("/bin/true"), paseo_guard=Path("/bin/true"), daemon_url=None, warnings=[])
    for res, want in ((Proc(0), "sent"), (Proc(5), "sent"), (Proc(2), "later"), (Proc(1), "unknown"), (None, "unknown")):
        results.append(res)
        assert send(LEAD, "x") == want
    assert set(checked) == {successor}                           # the idle check is on the agent the send will reach


# ---------------------------------------------------------------- the commands

def run_cli(*args, env=None):
    return subprocess.run([sys.executable, str(ROOT / "bin/ade-no-report-watch"), *args], capture_output=True, text=True,
                          env={**os.environ, **(env or {})})


def test_list_shows_receipts_and_scan_with_none_is_quiet(w, tmp_path):
    r = run_cli("list", "--json", "--state-dir", str(w.state))
    assert r.returncode == 0 and json.loads(r.stdout)[0]["agent_id"] == WORKER
    r = run_cli("scan", "--state-dir", str(tmp_path / "empty"))
    assert r.returncode == 0 and r.stdout == ""
    assert run_cli("scan", "--grace-s", "-1", "--state-dir", str(tmp_path / "empty")).returncode == 2
    assert run_cli("scan", "--paseo", "relative/paseo", "--state-dir", str(tmp_path / "empty")).returncode == 2
    # options before the subcommand are an error, never a silently live scan; options alone mean a scan
    assert run_cli("--dry-run", "scan", "--state-dir", str(tmp_path / "empty")).returncode == 2
    assert run_cli("--grace-s", "5", "--state-dir", str(tmp_path / "empty")).returncode == 0


def test_a_corrupt_terminal_receipt_never_stops_the_prune_or_the_pass(w):
    bad = json.loads(w.receipt.read_text())
    bad.update(agent_id="00000000-1111-4222-8333-444444444444", state=nr.REPORTED, created_at="not-a-number")
    (w.state / "receipts" / (bad["agent_id"] + ".json")).write_text(json.dumps(bad))
    assert w.scan()[WORKER] == "grace-started"


def test_sender_never_sends_to_a_lead_with_an_open_card_or_unreadable_cards(tmp_path, monkeypatch):
    """cursor review: a sourceless send answers an open permission/question card with the notice text."""
    import ade_subagent_stalls as st
    ran = []
    monkeypatch.setattr(st, "handed_off_to", lambda cfg, parent, warnings, run_state=None: None)
    monkeypatch.setattr(st, "parent_idle", lambda *a, **k: True)
    monkeypatch.setattr(st, "_run_env", lambda *a, **k: ran.append(1))

    class Daemon:
        def __init__(self, info):
            self.info = info

        def inspect_agent(self, agent_id, cli_shape=True):
            if isinstance(self.info, Exception):
                raise self.info
            return self.info
    send = None
    for info, want in (({"PendingPermissions": [{"id": "p"}]}, "later"), ({"PendingPermissions": None}, "later"),
                       (RuntimeError("down"), "later"), ({"PendingPermissions": []}, "unknown")):
        monkeypatch.setattr(st, "_daemon_client", lambda cfg, info=info: Daemon(info))
        send = nr.make_sender(tmp_path, paseo=Path("/bin/true"), paseo_guard=Path("/bin/true"), daemon_url=None, warnings=[])
        assert send(LEAD, "x") == want
    assert len(ran) == 1                                          # only the card-free lead was messaged (None proc: unknown)


def test_a_late_report_removes_our_untouched_marker_and_keeps_a_touched_one_empty(tmp_path):
    for touched in (False, True):
        w = World(tmp_path / str(touched))
        w.sender.outcome = "later"
        w.scan()
        w.scan(100)
        assert w.done.read_text().startswith("NO-REPORT:")
        w.report.write_text("STATUS: done\nreal\nDONE\n")
        if touched:
            os.utime(w.done, ns=(1, 1))
        w.sender.outcome = "sent"
        n = len(w.sender.sent)
        assert w.scan(60) == {WORKER: nr.REPORTED} and len(w.sender.sent) == n and w.rec()["notice"] == "skipped-late-report"
        if touched:
            assert w.done.exists() and w.done.read_text() == ""
        else:
            assert not w.done.exists()                            # the worker's later `touch` makes an ordinary one


def test_the_texts_do_not_invent_a_stub_when_none_existed(tmp_path):
    w = World(tmp_path, stub=False)
    rec = w.rec()
    assert "STATUS: working" not in nr.notice_text(rec, T0) and "does not exist" in nr.notice_text(rec, T0)
    assert "No report file" in nr.marker_text(rec, T0)
    w2 = World(tmp_path / "b")
    assert "still reads `STATUS: working`" in nr.notice_text(w2.rec(), T0) and "stub" in nr.marker_text(w2.rec(), T0)


def test_dry_run_never_touches_a_marker_even_when_a_late_report_arrived(w):
    w.sender.outcome = "later"
    w.scan()
    w.scan(100)
    w.report.write_text("STATUS: done\nreal\nDONE\n")
    text = w.done.read_text()
    assert nr.scan(w.cfg(dry_run=True)) and w.done.read_text() == text and w.rec()["state"] == nr.MARKED


def test_a_late_report_never_truncates_a_marker_the_worker_wrote_into_in_place(w):
    w.sender.outcome = "later"
    w.scan()
    w.scan(100)
    w.report.write_text("STATUS: done\nreal\nDONE\n")
    w.done.write_text("worker's own marker")
    os.utime(w.done, ns=(1, 1))
    assert w.scan(60) == {WORKER: nr.REPORTED} and w.done.read_text() == "worker's own marker"


def test_card_check_covers_the_successor_and_fails_closed_on_the_cli_path(tmp_path, monkeypatch):
    import ade_subagent_stalls as st
    successor = "99999999-aaaa-4bbb-8ccc-333333333333"
    cards = {LEAD: {"PendingPermissions": []}, successor: {"PendingPermissions": [{"id": "p"}]}}

    class Daemon:
        def inspect_agent(self, agent_id, cli_shape=True):
            return cards[agent_id]
    ran = []
    monkeypatch.setattr(st, "handed_off_to", lambda cfg, parent, warnings, run_state=None: successor)
    monkeypatch.setattr(st, "parent_idle", lambda *a, **k: True)
    monkeypatch.setattr(st, "_run_env", lambda *a, **k: ran.append(1))
    monkeypatch.setattr(st, "_daemon_client", lambda cfg: Daemon())
    send = nr.make_sender(tmp_path, paseo=Path("/bin/true"), paseo_guard=Path("/bin/true"), daemon_url=None, warnings=[])
    assert send(LEAD, "x") == "later" and not ran                # the successor's card blocks the send

    class Proc:
        def __init__(self, rc, out):
            self.returncode, self.stdout, self.stderr = rc, out, ""
    monkeypatch.setattr(st, "_daemon_client", lambda cfg: None)
    for proc in (None, Proc(1, "{}"), Proc(0, "not json"), Proc(0, "{}"), Proc(0, '{"PendingPermissions": [{"id": 1}]}')):
        monkeypatch.setattr(st, "_run", lambda argv, warnings, proc=proc: proc)
        assert nr._has_open_card(st, st.make_config(tmp_path, paseo=Path("/bin/true")), LEAD, []) is True
    monkeypatch.setattr(st, "_run", lambda argv, warnings: Proc(0, '{"PendingPermissions": []}'))
    assert nr._has_open_card(st, st.make_config(tmp_path, paseo=Path("/bin/true")), LEAD, []) is False


def test_worker_cap_is_independent_of_report_and_consumed_once(w, monkeypatch, tmp_path):
    import pi_defaults

    blocks = tmp_path / "blocks.json"
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(blocks))
    w.report.write_text("DONE\n")
    os.utime(w.receipt, (w.clock, w.clock))
    snapshot = {"id": WORKER, "status": "error", "provider": "pi",
                "model": "anthropic/claude-sonnet-5-5",
                "lastError": '402 {"error":{"type":"billing_error","message":"Out of credits"}}'}
    assert nr.scan(w.cfg(dry_run=True), list_agents=lambda: [snapshot]) == {WORKER: nr.REPORTED}
    assert not blocks.exists()
    assert "pi_cap_handled" not in w.rec()
    before = datetime.now(timezone.utc)
    assert nr.scan(w.cfg(), list_agents=lambda: [snapshot], latch_only=True) == {}
    after = datetime.now(timezone.utc)
    assert w.rec().get("pi_cap_handled") is True
    records = json.loads(blocks.read_text())["blocked"]
    assert list(records) == ["anthropic"]
    ttl = timedelta(seconds=3600)
    assert before + ttl <= datetime.fromisoformat(records["anthropic"]["until"]) <= after + ttl
    assert not w.sender.sent
    assert not w.done.exists()

    pi_defaults.update_block("anthropic", None)
    assert nr.scan(w.cfg(), list_agents=lambda: [snapshot]) == {WORKER: nr.REPORTED}
    assert json.loads(blocks.read_text())["blocked"] == {}



@pytest.mark.parametrize("classification", [{"outcome": "no_cap"}, {"outcome": "expired_cap"}, {}])
def test_unlatched_worker_cap_leaves_receipt_unchanged(w, monkeypatch, tmp_path, classification):
    import pi_defaults

    blocks = tmp_path / "blocks.json"
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(blocks))
    monkeypatch.setattr(pi_defaults, "latch_from_snapshot", lambda *a, **k: classification)
    os.utime(w.receipt, (w.clock, w.clock))
    snapshot = {"id": WORKER, "status": "error", "provider": "pi"}
    cfg = w.cfg()

    assert nr.scan(cfg, list_agents=lambda: [snapshot], latch_only=True) == {}
    assert w.rec().get("pi_cap_handled") is None
    assert not blocks.exists()
    assert not cfg.events
    assert not cfg.warnings


def test_latch_failure_still_judges_receipt(w, monkeypatch):
    def fail(*args):
        raise ImportError("unavailable latch")

    monkeypatch.setattr(nr, "_latch_worker_cap", fail)
    cfg = w.cfg()
    assert nr.scan(cfg, list_agents=lambda: [{"id": WORKER}]) == {WORKER: "grace-started"}
    assert cfg.warnings == ["could not record confirmed Pi cap"]


def test_latch_only_does_not_open_old_receipt(w, monkeypatch):
    old = w.clock - (nr.DEFAULT_MAX_AGE_H + 1) * 3600
    os.utime(w.receipt, (old, old))

    def fail_if_loaded(path):
        pytest.fail(f"old receipt loaded: {path}")

    monkeypatch.setattr(nr, "load_receipt", fail_if_loaded)
    snapshots = [{"id": WORKER, "provider": "pi", "status": "error"}]
    assert nr.scan(w.cfg(), list_agents=lambda: snapshots, latch_only=True) == {}


# --- #1836: .done without .done.ack for > 30 minutes notifies lead once --------------------------------------------


def test_unacked_done_notifies_lead_once_after_30_minutes(w):
    w.report.write_text("STATUS: done\nfinished\nDONE\n")
    w.done.write_text("")
    # First scan observes .done -> REPORTED, zero probes, zero notices.
    assert w.scan() == {WORKER: nr.REPORTED}
    assert w.probe.calls == 0 and not w.sender.sent
    # Still under 30 minutes -> no probe, no notice.
    assert w.scan(1700) == {WORKER: nr.REPORTED}
    assert w.probe.calls == 0 and not w.sender.sent
    # Past 30 minutes (1801s) with no .done.ack -> notifies lead once.
    assert w.scan(101) == {WORKER: "unacked-done-notified"}
    assert len(w.sender.sent) == 1
    target, text = w.sender.sent[0]
    assert target == LEAD
    assert "UNACKED-DONE" in text and WORKER in text and str(w.done) in text and str(w.report) in text
    # Subsequent scans never repeat for the same .done file.
    for _ in range(3):
        assert w.scan(600) == {WORKER: nr.REPORTED}
    assert len(w.sender.sent) == 1


def test_unacked_done_skips_when_acked_archived_or_dry_run(tmp_path):
    # Acked before 30 minutes -> never notifies.
    w1 = World(tmp_path / "acked")
    w1.report.write_text("DONE\n")
    w1.done.write_text("")
    assert w1.scan() == {WORKER: nr.REPORTED}
    Path(str(w1.done) + ".ack").write_text("{}\n")
    assert w1.scan(2000) == {WORKER: nr.REPORTED}
    assert not w1.sender.sent

    # Worker archived before 30 minutes -> never notifies.
    w2 = World(tmp_path / "archived")
    w2.report.write_text("DONE\n")
    w2.done.write_text("")
    assert w2.scan() == {WORKER: nr.REPORTED}
    w2.probe.current = snap("closed", archived=True)
    assert w2.scan(2000) == {WORKER: nr.REPORTED}
    assert not w2.sender.sent

    # Dry run reports would-notify without sending.
    w3 = World(tmp_path / "dry")
    w3.report.write_text("DONE\n")
    w3.done.write_text("")
    assert w3.scan() == {WORKER: nr.REPORTED}
    assert w3.scan(2000, dry_run=True) == {WORKER: "would-notify-unacked-done"}
    assert not w3.sender.sent


def test_unacked_done_rearms_for_new_round_done_file(w):
    w.report.write_text("Round 1\nDONE\n")
    w.done.write_text("")
    assert w.scan() == {WORKER: nr.REPORTED}
    assert w.scan(1805) == {WORKER: "unacked-done-notified"}
    assert len(w.sender.sent) == 1

    # Simulate round 2 rotation + new .done with a fresh inode/mtime.
    w.done.rename(Path(str(w.done) + ".round1"))
    w.done.write_text("round 2\n")
    os.utime(w.done, ns=(2_000_000_000, 2_000_000_000))
    assert w.scan(10) == {WORKER: nr.REPORTED}
    assert w.scan(1805) == {WORKER: "unacked-done-notified"}
    assert len(w.sender.sent) == 2
