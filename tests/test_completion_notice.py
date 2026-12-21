"""bin/completion-notice: required push-on-completion message shape and paseo-send argv (no relay)."""
from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "bin" / "completion-notice"
FOOTER = ROOT / "docs" / "dispatch-footer.md"
FANOUT = ROOT / "skills" / "fan-out" / "SKILL.md"
ORCH = ROOT / "docs" / "orchestration-practices.md"
AGENTS = ROOT / "AGENTS.md"

loader = importlib.machinery.SourceFileLoader("completion_notice", str(SCRIPT))
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

SENDER = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
REQUESTER = "11111111-2222-3333-4444-555555555555"
REAL_GUARD_TARGET = mod.guard_target


@pytest.fixture(autouse=True)
def _no_live_paseo_guard(monkeypatch):
    """The archived-send guard asks the live daemon about the requester: keep every test offline unless it patches the guard."""
    monkeypatch.setattr(mod, "guard_target", lambda requester, paseo: (requester, None))
TEST_MSG_ID = "msgid12345"


def run_cli(*args: str, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=15,
        env=env,
    )


@pytest.mark.parametrize(
    "supplied_id,pending_ids,error",
    [
        (None, [TEST_MSG_ID], None),
        (None, [], "REPORT_NOT_FOUND"),
        (None, [TEST_MSG_ID, "other-round"], "REPORT_SENDER_AMBIGUOUS"),
        ("s1-agy-fastskip", [TEST_MSG_ID], "REPORT_SENDER_MISMATCH"),
        ("other-worker-report", [TEST_MSG_ID], "REPORT_SENDER_MISMATCH"),
        (TEST_MSG_ID, [TEST_MSG_ID, "other-round"], None),
    ],
)
def test_enrolled_lead_ack_resolves_only_an_omitted_id(monkeypatch, tmp_path, capsys, supplied_id, pending_ids, error):
    coord = mod._coord()
    identity = {"host": "h", "server": "s"}
    cfg = {"identity": identity, "roles": {"lead": {}}, "aliases": {REQUESTER: "lead"}}
    current = {
        "record": {"owner": {**identity, "agent": REQUESTER}, "generation": "g", "ownership_epoch": 1},
        "revision": 2,
    }

    def report(message_id, sender):
        return {"record": {"report": {"message_id": message_id, "payload": {"sender": sender}}}}

    calls = []
    other_worker = report("other-worker-report", "different-worker")

    def call(command, request, *, cfg):
        calls.append(command)
        if command == "inbox list":
            return [other_worker, *(report(message_id, SENDER) for message_id in pending_ids)]
        if command == "report status":
            return {
                TEST_MSG_ID: report(TEST_MSG_ID, SENDER),
                "other-worker-report": other_worker,
            }.get(request["message_id"])
        assert command == "inbox intake"
        assert request["message_id"] == TEST_MSG_ID

    validated = []
    monkeypatch.setenv("PASEO_AGENT_ID", REQUESTER)
    monkeypatch.setattr(coord, "config", lambda: cfg)
    monkeypatch.setattr(coord, "snapshot", lambda *args, **kwargs: current)
    monkeypatch.setattr(coord, "call", call)
    monkeypatch.setattr(coord, "_validate_report_or_fetch_assignment", lambda report, *_: validated.append(report["message_id"]))
    monkeypatch.setattr(coord, "metric", lambda *args, **kwargs: None)
    done = tmp_path / "report.done"
    args = ["--lead-ack", "--disk-only", "--worker", SENDER, "--done", str(done)]
    if supplied_id is not None:
        args.extend(["--msg-id", supplied_id])
    rc = mod.main(args)
    result = json.loads(capsys.readouterr().out)
    assert ("inbox list" in calls) == (supplied_id is None)
    if error:
        assert rc == 4
        assert result["error"] == error
        assert result["msg_id"] == supplied_id
        assert result["worker"] == SENDER
        assert "message_id" in result["hint"] and "ade-coord inbox pull" in result["hint"]
        assert "inbox intake" not in calls and not validated
        assert not done.with_suffix(".done.ack").exists()
    else:
        assert rc == 0 and result["msg_id"] == TEST_MSG_ID
        assert calls[-2:] == ["report status", "inbox intake"]
        assert validated == [TEST_MSG_ID]
        assert mod.check_ack(done, msg_id=TEST_MSG_ID) is not None


def test_legacy_lead_ack_still_requires_message_id(monkeypatch, tmp_path):
    monkeypatch.setattr(mod._coord(), "intake", lambda *args: None)
    done = tmp_path / "report.done"
    rc, result = mod.lead_ack(worker=SENDER, done=str(done), disk_only=True)
    assert rc == 2
    assert "--msg-id is required" in result["error"]
    assert not done.with_suffix(".done.ack").exists()


def test_enrolled_worker_completion_across_rounds(monkeypatch, tmp_path, capsys):
    coord = mod._coord()
    role = "lead_example"
    r1, r2 = "round-one", "round-two"
    lead = {"record": {"owner": {"host": "h", "server": "s", "agent": REQUESTER}}, "revision": 1}
    assignments = {
        r1: {"record": {"recipient_role": role, "message_id": r1, "ownership_epoch": 1}, "revision": 2}
    }
    cfg = {
        "roles": {role: {}},
        "aliases": {REQUESTER: role},
        "assignments": {
            SENDER: {"recipient_role": role, "message_id": r1, "assignment_revision": 2, "ownership_epoch": 1}
        },
        "identity": {"host": "h", "server": "s"},
        "state_dir": str(tmp_path),
    }
    reports = {}

    def call(command, request, *, cfg):
        if command == "assignment get":
            assert request["role_id"] == role
            if request["worker_id"] != SENDER:
                return None
            return assignments.get(request["message_id"])
        if command == "role assign-worker":
            assert request == {
                "snapshot": lead, "worker_id": SENDER, "message_id": r2, "new_round": True, "actor": REQUESTER
            }
            assignments[r2] = {
                "record": {"recipient_role": role, "message_id": r2, "ownership_epoch": 1}, "revision": 3
            }
            return assignments[r2]
        assert command == "report publish"
        report = request["report"]
        message_id = report["message_id"]
        assert report["producer_assignment"]["message_id"] == message_id
        if message_id in reports and reports[message_id] != request:
            raise coord.CoordinationError("IMMUTABLE")
        reports[message_id] = request
        return {"revision": 10 + len(reports)}

    fallback_sends = []

    def fake_fallback_send(argv):
        fallback_sends.append(list(argv))
        return 5, json.dumps({"status": "queued"}), ""

    monkeypatch.setattr(coord, "config", lambda *, include_registry=True: cfg if include_registry else {"assignments": {}})
    monkeypatch.setattr(coord, "snapshot", lambda *args, **kwargs: lead)
    monkeypatch.setattr(coord, "call", call)
    monkeypatch.setattr(mod, "run_send", fake_fallback_send)
    report_path = tmp_path / "worker.md"

    def send(markdown, message_id=None, *, sender=SENDER):
        report_path.write_text(markdown)
        args = [
            "--send", "--requester", REQUESTER, "--sender", sender, "--title", "Worker task",
            "--status", "DONE", "--report", str(report_path),
        ]
        if message_id is not None:
            args += ["--msg-id", message_id]
        rc = mod.main(args)
        return rc, json.loads(capsys.readouterr().out)

    # Omitting the ID still works against a legacy single-record assignment.
    rc1, out1 = send("first round")
    assert rc1 == 0 and out1["route"] == "broker"
    initial = reports[r1]
    assert send("first round", r1)[0] == 0
    assert fallback_sends == []
    # IMMUTABLE keeps exit 4 and never falls back to Paseo.
    assert send("second round", r1) == (4, {"status": "failed", "error": "IMMUTABLE"})
    assert fallback_sends == []
    # PRODUCER_ASSIGNMENT_REQUIRED (e.g. unbound round 2) falls back to queued paseo send (#1836),
    # while leaving broker reports untouched.
    rc_fb1, out_fb1 = send("second round", r2)
    assert rc_fb1 == 5 and out_fb1["route"] == "paseo-fallback" and out_fb1["msg_id"] == r2
    assert out_fb1["broker_error"] == "PRODUCER_ASSIGNMENT_REQUIRED"
    rc_fb2, out_fb2 = send("unassigned worker", r1, sender="unknown")
    assert rc_fb2 == 5 and out_fb2["route"] == "paseo-fallback" and out_fb2["msg_id"] == r1
    assert len(fallback_sends) == 2
    assert list(reports) == [r1]

    monkeypatch.setenv("PASEO_AGENT_ID", "old-lead")
    with pytest.raises(coord.CoordinationError, match="CURRENT_OWNER_REQUIRED"):
        coord.assign_worker(role, SENDER, r2, new_round=True)
    monkeypatch.delenv("PASEO_AGENT_ID")
    with pytest.raises(coord.CoordinationError, match="CURRENT_OWNER_REQUIRED"):
        coord.assign_worker(role, SENDER, r2, new_round=True)
    monkeypatch.setenv("PASEO_AGENT_ID", REQUESTER)
    assert coord.assign_worker(role, SENDER, r2, new_round=True) == assignments[r2]

    fallback_sends.clear()
    assert send("second round", r2)[0] == 0
    assert send("second round", r2)[0] == 0
    assert fallback_sends == []
    assert send("changed second round", r2) == (4, {"status": "failed", "error": "IMMUTABLE"})
    assert send("second round", r1) == (4, {"status": "failed", "error": "IMMUTABLE"})
    assert fallback_sends == []
    assert send("first round", r1)[0] == 0
    assert reports[r1] == initial
    assert set(reports) == {r1, r2}

    # The lead's cache still contains round 1. Intake resolves round 2 exactly.
    coord._validate_report_or_fetch_assignment(reports[r2]["report"], role, cfg)
    wrong_id = {**reports[r2]["report"], "message_id": "unassigned-id"}
    with pytest.raises(coord.CoordinationError, match="REPORT_ASSIGNMENT_MISMATCH"):
        coord._validate_report_or_fetch_assignment(wrong_id, role, cfg)
    # A static assignment for another role still takes precedence and is never overridden by broker lookup.
    static_other = {**cfg, "assignments": {SENDER: {"id": "static-other", "recipient_role": "lead_other", "message_id": r1}}}
    monkeypatch.setattr(coord, "config", lambda **kwargs: static_other)
    with pytest.raises(coord.CoordinationError, match="PRODUCER_ASSIGNMENT_REQUIRED"):
        coord.notice(REQUESTER, SENDER, title="Worker task", detail="DONE", report=str(report_path), msg_id=r2)
    rc_static_fb, out_static_fb = send("second round", r2)
    assert rc_static_fb == 5 and out_static_fb["route"] == "paseo-fallback" and out_static_fb["msg_id"] == r2
    # A static pilot assignment for the same role preserves backwards-compatible explicit --msg-id overrides.
    static_same = {**cfg, "assignments": {SENDER: {"id": "static-pilot", "recipient_role": role, "message_id": r1}}}
    monkeypatch.setattr(coord, "config", lambda **kwargs: static_same)
    static_override_seen = {}

    def call_static(command, request, *, cfg):
        assert command == "report publish"
        static_override_seen["report"] = request["report"]
        return {"revision": 99}

    monkeypatch.setattr(coord, "call", call_static)
    assert send("static explicit id", "explicit-static-id")[0] == 0
    coord._validate_report_or_fetch_assignment(static_override_seen["report"], role, static_same)


def test_build_and_parse_pr_shape_with_msg_id():
    text = mod.build_message(
        title="queue item 5",
        detail="https://github.com/djbclark/djbclark-ade/pull/999",
        report=None,
        sender=SENDER,
        msg_id=TEST_MSG_ID,
    )
    assert text.splitlines()[0] == (
        "done: queue item 5, https://github.com/djbclark/djbclark-ade/pull/999"
    )
    assert text.splitlines()[1] == f"Please reply: ack {SENDER} {TEST_MSG_ID}"
    parsed = mod.parse_message(text)
    assert parsed == {
        "title": "queue item 5",
        "detail": "https://github.com/djbclark/djbclark-ade/pull/999",
        "sender": SENDER,
        "msg_id": TEST_MSG_ID,
    }


def test_build_auto_generates_msg_id():
    text = mod.build_message(
        title="auto-msg-id",
        detail="DONE",
        report=None,
        sender=SENDER,
    )
    parsed = mod.parse_message(text)
    assert parsed["title"] == "auto-msg-id"
    assert parsed["sender"] == SENDER
    assert parsed["msg_id"] is not None
    assert len(parsed["msg_id"]) == 32  # uuid4 hex


def test_parse_message_without_msg_id_backwards_compatible():
    text = f"done: legacy, DONE\nPlease reply: ack {SENDER}"
    parsed = mod.parse_message(text)
    assert parsed["title"] == "legacy"
    assert parsed["detail"] == "DONE"
    assert parsed["sender"] == SENDER
    assert parsed["msg_id"] is None


def test_build_status_and_report_shape():
    text = mod.build_message(
        title="slice-a",
        detail="DONE",
        report="/abs/a-report.md",
        sender=SENDER,
        msg_id=TEST_MSG_ID,
    )
    assert text.startswith("done: slice-a, DONE, /abs/a-report.md\n")
    assert mod.parse_message(text)["report"] == "/abs/a-report.md"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"title": "", "detail": "DONE", "report": None, "sender": SENDER},
        {"title": "a,b", "detail": "DONE", "report": None, "sender": SENDER},
        {"title": "ok", "detail": "", "report": None, "sender": SENDER},
        {"title": "ok", "detail": "x,y", "report": None, "sender": SENDER},
        {"title": "ok", "detail": "DONE", "report": "x\ny", "sender": SENDER},
        {"title": "ok", "detail": "DONE", "report": None, "sender": ""},
        {"title": "ok", "detail": "DONE", "report": None, "sender": "a b"},
        {"title": "ok", "detail": "DONE", "report": None, "sender": SENDER, "msg_id": "a b"},
    ],
)
def test_invalid_fields_refused(kwargs):
    with pytest.raises(ValueError):
        mod.build_message(**kwargs)


@pytest.mark.parametrize(
    "text",
    [
        "done: only-one-field\nPlease reply: ack x",
        "DONE: title, url\nPlease reply: ack x",
        "done: title, url\nack x",
        "done: title, url\nPlease reply: ack x\nextra",
        "written: /abs/report.md",
        "done: title, url\nNo reply needed: slice finished",
    ],
)
def test_parse_rejects_wrong_shape(text):
    with pytest.raises(ValueError):
        mod.parse_message(text)


def test_send_argv_is_paseo_send_json_no_wait_not_relay():
    msg = mod.build_message(title="t", detail="DONE", report=None, sender=SENDER, msg_id=TEST_MSG_ID)
    argv = mod.send_argv(REQUESTER, msg, paseo="/usr/bin/paseo")
    assert argv == ["/usr/bin/paseo", "send", "--json", "--no-wait", "--behavior", "queue", "--", REQUESTER, msg]
    assert "relay" not in " ".join(argv).lower()


def test_cli_print_and_argv():
    r = run_cli(
        "--print",
        "--argv",
        "--requester",
        REQUESTER,
        "--title",
        "push on completion",
        "--pr",
        "https://example.test/pr/1",
        "--sender",
        SENDER,
        "--msg-id",
        TEST_MSG_ID,
        "--paseo",
        "paseo",
    )
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    assert lines[0] == "done: push on completion, https://example.test/pr/1"
    assert lines[1] == f"Please reply: ack {SENDER} {TEST_MSG_ID}"
    argv = json.loads(lines[2])
    assert argv[1:4] == ["send", "--json", "--no-wait"]


def test_cli_refuses_bad_title():
    r = run_cli(
        "--print",
        "--requester",
        REQUESTER,
        "--title",
        "a,b",
        "--status",
        "DONE",
        "--sender",
        SENDER,
    )
    assert r.returncode == 2
    assert "title" in r.stderr


def test_send_queued_is_accepted_exit_5(monkeypatch):
    def fake_run(argv):
        assert argv[1:4] == ["send", "--json", "--no-wait"]
        return 0, json.dumps({"status": "queued"}), ""

    monkeypatch.setattr(mod, "run_send", fake_run)
    assert mod.main([
        "--send", "--requester", REQUESTER, "--title", "t", "--status", "DONE",
        "--sender", SENDER, "--paseo", "paseo",
    ]) == 5


def test_send_delivered_exit_0(monkeypatch):
    def fake_run(argv):
        return 0, json.dumps({"status": "sent"}), ""

    monkeypatch.setattr(mod, "run_send", fake_run)
    assert mod.main([
        "--send", "--requester", REQUESTER, "--title", "t", "--status", "DONE",
        "--sender", SENDER,
    ]) == 0


def test_disk_ack_atomic_write_and_check(tmp_path):
    done_file = tmp_path / "slice.done"
    done_file.write_text("DONE\n")
    ack_path = mod.write_ack_file(done_file, worker=SENDER, msg_id=TEST_MSG_ID)
    assert Path(ack_path).is_file()
    assert ack_path == str(done_file) + ".ack"

    # read_ack_file
    data = mod.read_ack_file(done_file)
    assert data is not None
    assert data["ack"] == SENDER
    assert data["msg_id"] == TEST_MSG_ID

    # check_ack matching
    checked = mod.check_ack(done_file, msg_id=TEST_MSG_ID)
    assert checked is not None
    assert checked["msg_id"] == TEST_MSG_ID

    # check_ack mismatch
    checked_bad = mod.check_ack(done_file, msg_id="other-id")
    assert checked_bad is None

    # CLI check-ack
    r = run_cli("--check-ack", str(done_file), "--msg-id", TEST_MSG_ID)
    assert r.returncode == 0
    out = json.loads(r.stdout)
    assert out["status"] == "acked"
    assert out["data"]["msg_id"] == TEST_MSG_ID

    # CLI check-ack mismatch fails with exit 1
    r_bad = run_cli("--check-ack", str(done_file), "--msg-id", "mismatch")
    assert r_bad.returncode == 1


def test_lead_ack_flow(tmp_path):
    done_file = tmp_path / "lead_test.done"
    done_file.write_text("DONE\n")

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import sys, json\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    print(json.dumps({'Status': 'idle'}))\n"
        "    sys.exit(0)\n"
        "if sys.argv[1:3] == ['send', '--json']:\n"
        "    print(json.dumps({'status': 'queued'}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    r = run_cli(
        "--lead-ack",
        "--worker",
        SENDER,
        "--msg-id",
        TEST_MSG_ID,
        "--done",
        str(done_file),
        "--paseo",
        str(fake_paseo),
    )
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["status"] == "acked"
    assert "disk" in out["routes"]
    assert "prompt" in out["routes"]
    assert Path(out["ack_file"]).is_file()

    # Also test lead_ack function directly
    rc, result = mod.lead_ack(
        worker=SENDER,
        msg_id=TEST_MSG_ID,
        done=str(done_file),
        timeout=5.0,
        paseo=str(fake_paseo),
    )
    assert rc == 0
    assert result["status"] == "acked"


def test_footer_and_teaching_require_the_shape():
    footer = FOOTER.read_text()
    assert "done: <title>, <PR URL>" in footer
    assert "Please reply: ack <your agent id> <msg-id>" in footer
    assert "bin/completion-notice" in footer
    assert "dual routes" in footer
    assert "bin/completion-notice --check-ack" in footer

    fan = FANOUT.read_text()
    assert "completion-notice" in fan
    assert "paseo send --json --no-wait" in fan
    assert "done: <title>, <PR URL>" in fan
    assert "dual routes" in fan
    assert "bin/completion-notice --lead-ack" in fan

    orch = ORCH.read_text()
    assert "Push on completion" in orch
    assert "completion-notice" in orch
    assert "Dual-route completion proof" in orch
    assert "https://github.com/getpaseo/paseo/issues/9498" in orch
    assert "bin/completion-notice --lead-ack" in orch
    assert "bin/completion-notice --check-ack" in orch

    agents = AGENTS.read_text()
    assert "ruling 2026-11-12" in agents
    assert "dual routes" in agents
    assert "prompt `ack <sender id> <msg-id>`" in agents
    assert "atomic `<done>.ack` disk artifact" in agents


@pytest.mark.parametrize("parent", ["main", "team-lead"])
def test_send_to_agent_tool_parent_is_a_noop(parent, monkeypatch, capsys):
    """2026-11-13: footer-following Agent-tool sub-agents ran `--requester main` and got "Agent not found: main"."""
    def boom(argv):
        raise AssertionError("paseo send must not run for an Agent-tool parent")

    monkeypatch.setattr(mod, "run_send", boom)
    rc = mod.main(["--send", "--requester", parent, "--title", "T", "--status", "DONE", "--sender", SENDER])
    out = capsys.readouterr()
    assert rc == 0
    assert json.loads(out.out) == {"status": "skipped", "result": "agent-tool-parent", "requester": parent,
                                   "exit_code": 0}
    assert "Agent-tool parent" in out.err and "nothing sent" in out.err


def test_cli_send_to_main_succeeds_without_paseo_or_sender(tmp_path):
    """End to end: no paseo binary on the path and no sender id (the sub-agent's env may lack both)."""
    r = run_cli("--send", "--requester", "main", "--title", "T", "--status", "DONE", "--sender", "",
                "--paseo", str(tmp_path / "no-paseo"))
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["result"] == "agent-tool-parent"


def test_send_to_main_still_validates_fields(capsys):
    assert mod.main(["--send", "--requester", "main", "--title", "a, b", "--status", "DONE"]) == 2
    assert "title" in capsys.readouterr().err
    assert mod.main(["--send", "--requester", " main\n", "--title", "T", "--status", "DONE"]) == 0


def test_print_to_main_still_prints_the_shape():
    r = run_cli("--print", "--requester", "main", "--title", "T", "--status", "DONE", "--sender", SENDER)
    assert r.returncode == 0 and r.stdout.startswith("done: T, DONE\n")


def test_real_paseo_requester_still_sends(monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(mod, "run_send", lambda argv: (seen.append(list(argv)) or (5, json.dumps({"status": "queued"}), "")))
    rc = mod.main(["--send", "--requester", REQUESTER, "--title", "T", "--status", "DONE", "--sender", SENDER])
    assert rc == 5 and seen and REQUESTER in seen[0]


def test_footer_tells_agent_tool_sub_agents_to_skip_the_notice():
    footer = FOOTER.read_text()
    assert "If `{lead}` is `main` or `team-lead` you are an Agent-tool sub-agent: skip this rule" in footer
    assert "Agent not found: main" in footer


@pytest.mark.parametrize("with_disk", [False, True])
def test_lead_ack_failed_send_requires_a_successful_route(tmp_path, monkeypatch, with_disk):
    monkeypatch.setattr(mod, "wait_for_idle", lambda *a, **kw: True)
    monkeypatch.setattr(mod, "run_send", lambda argv: (1, "", "send failed"))
    done = tmp_path / "slice.done" if with_disk else None

    rc, result = mod.lead_ack(worker=SENDER, msg_id=TEST_MSG_ID, done=done)

    assert rc == (0 if with_disk else 1)
    assert result["status"] == ("acked" if with_disk else "failed")
    assert result["routes"] == (["disk"] if with_disk else [])
    if with_disk:
        assert mod.check_ack(done, msg_id=TEST_MSG_ID)["ack"] == SENDER


def test_cli_lead_ack_requires_done_before_attempting_delivery(monkeypatch, capsys):
    def unexpected_delivery(**kwargs):
        pytest.fail("invalid arguments must not attempt delivery")

    monkeypatch.setattr(mod, "lead_ack", unexpected_delivery)
    rc = mod.main(["--lead-ack", "--worker", SENDER, "--msg-id", TEST_MSG_ID])

    assert rc == 2
    assert "--done is required for --lead-ack" in capsys.readouterr().err


SUCCESSOR = "66666666-7777-8888-9999-000000000000"


def _guarded(monkeypatch, action, target, reason=""):
    sys.path.insert(0, str(ROOT / "bin"))
    import ade_send_guard
    monkeypatch.setattr(mod, "guard_target", REAL_GUARD_TARGET)
    monkeypatch.setattr(ade_send_guard, "guard",
                        lambda requester, paseo="paseo", **kw: ade_send_guard.Decision(action, target, reason))


def test_send_to_a_replaced_requester_goes_to_its_successor(monkeypatch):
    sent = []
    _guarded(monkeypatch, "redirect", SUCCESSOR, "replaced")
    monkeypatch.setattr(mod, "run_send", lambda argv: (sent.append(argv) or 0, json.dumps({"status": "sent"}), ""))
    assert mod.main(["--send", "--requester", REQUESTER, "--title", "t", "--status", "DONE", "--sender", SENDER]) == 0
    assert SUCCESSOR in sent[0] and REQUESTER not in sent[0]


def test_lead_ack_does_not_prompt_an_archived_worker(monkeypatch, tmp_path):
    _guarded(monkeypatch, "refuse", SENDER, "archived")
    monkeypatch.setattr(mod, "wait_for_idle", lambda *a, **kw: True)
    monkeypatch.setattr(mod, "run_send", lambda argv: pytest.fail("an ack must not un-archive a worker"))
    rc, result = mod.lead_ack(worker=SENDER, msg_id=TEST_MSG_ID, done=tmp_path / "slice.done")
    assert result["routes"] == ["disk"] and rc == 0


def test_send_to_an_archived_requester_is_blocked_exit_4(monkeypatch, capsys):
    _guarded(monkeypatch, "refuse", REQUESTER, "archived")
    monkeypatch.setattr(mod, "run_send", lambda argv: pytest.fail("nothing may be sent to an archived requester"))
    assert mod.main(["--send", "--requester", REQUESTER, "--title", "t", "--status", "DONE", "--sender", SENDER]) == 4
    assert "BLOCKED" in capsys.readouterr().err


# --- gs-01 (2026-11-14): `gh run list --commit <short sha>` prints [] with exit 0; only the full SHA matches ---------------
FULL = "5a2228d" + "0123456789abcdef0123456789abcdef0"  # 40 hex digits, short form 5a2228d
assert len(FULL) == 40


def _fake_rev_parse(table):
    calls = []

    def fake(sha, cwd=None):
        calls.append((sha, cwd))
        return table.get(sha)
    fake.calls = calls
    return fake


@pytest.mark.parametrize("hint,expected", [
    ("find runs: gh run list --commit 5a2228d", f"find runs: gh run list --commit {FULL}"),
    ("gh run list --commit=5a2228d", f"gh run list --commit={FULL}"),
    ("gh run list -c 5a2228d", f"gh run list -c {FULL}"),
    ("gh run list --commit '5a2228d'", f"gh run list --commit '{FULL}'"),
    ('gh run list --commit "5A2228D"', f'gh run list --commit "{FULL}"'),
    ("gh run list --branch feat/x --limit 3 --commit 5a2228d --json url", f"gh run list --branch feat/x --limit 3 --commit {FULL} --json url"),
    ("gh run list --commit 5a2228d; gh run list -c 5a2228d", f"gh run list --commit {FULL}; gh run list -c {FULL}"),
    ("gh run ls --commit 5a2228d", f"gh run ls --commit {FULL}"),
    ("gh run list -c=5a2228d", f"gh run list -c={FULL}"),
    ("gh run list -c5a2228d", f"gh run list -c{FULL}"),
    ("gh run list --commit 5a2228d0", f"gh run list --commit {FULL}"),
], ids=["--commit", "--commit=", "-c", "single quotes", "upper case", "other flags around", "two hints", "ls alias", "-c=",
        "-cSHA", "8 digits"])
def test_a_short_sha_in_a_gh_run_list_hint_is_expanded(monkeypatch, hint, expected):
    fake = _fake_rev_parse({"5a2228d": FULL, "5A2228D": FULL, "5a2228d0": FULL})
    monkeypatch.setattr(mod, "_rev_parse", fake)
    assert mod.full_run_list_sha(hint) == expected
    text = mod.build_message(title="gs-01", detail=f"CI running; {hint}", report=None, sender=SENDER, msg_id=TEST_MSG_ID)
    assert FULL in text and "5a2228d," not in text


@pytest.mark.parametrize("hint", [
    f"gh run list --commit {FULL}",
    "gh run list --branch feat/x",
    "gh run list --commit HEAD",
    "gh run list --workflow 5a2228d",
    "git show 5a2228d",
    "gh run view 5a2228d",
    "fixed in 5a2228d and gh run list --branch b",
    "gh run list --commit 5a2228dxyz",
    "gh run list --commit abc",
    "gh run list --cache 5a2228d",
    "other-tool --commit 5a2228d",
    "gh run list --workflow build-c 5a2228d",
    "gh run view --commit 5a2228d",
    "gh run listx --commit 5a2228d",
    "gh run list --branch b | xargs foo --commit dead",
    "gh run list --branch b; bash -c face",
    "gh run list --branch b && other --commit dead",
    "gh run list --commit 5a2228d_x",
], ids=["full sha", "branch", "HEAD", "other flag value", "git show", "gh run view", "sha outside a hint", "not hex", "3 digits", "--cache",
        "other tool", "-c after a word char", "gh run view --commit", "gh run listx", "pipe", "semicolon", "and", "word char tail"])
def test_other_text_is_left_alone_and_git_is_not_asked(monkeypatch, hint):
    fake = _fake_rev_parse({})
    monkeypatch.setattr(mod, "_rev_parse", fake)
    assert mod.full_run_list_sha(hint) == hint
    assert fake.calls == []


def test_a_short_sha_that_names_no_commit_is_refused(monkeypatch, capsys):
    monkeypatch.setattr(mod, "_rev_parse", _fake_rev_parse({}))
    with pytest.raises(ValueError, match=r"full 40-character SHA.*--branch"):
        mod.build_message(title="gs-01", detail="CI running; gh run list --commit 5a2228d", report=None,
                          sender=SENDER, msg_id=TEST_MSG_ID)
    rc = mod.main(["--print", "--requester", REQUESTER, "--title", "gs-01", "--status",
                   "CI running; gh run list --commit 5a2228d", "--sender", SENDER])
    assert rc == 2 and "5a2228d" in capsys.readouterr().err


def test_title_is_checked_too(monkeypatch):
    monkeypatch.setattr(mod, "_rev_parse", _fake_rev_parse({"5a2228d": FULL}))
    text = mod.build_message(title="gh run list --commit 5a2228d", detail="DONE", report=None, sender=SENDER,
                             msg_id=TEST_MSG_ID)
    assert FULL in text


def test_oversize_title_or_detail_is_refused_before_any_scan():
    with pytest.raises(ValueError, match="at most"):
        mod.build_message(title="t", detail="gh run list " * 500, report=None, sender=SENDER, msg_id=TEST_MSG_ID)
    with pytest.raises(ValueError, match="at most"):
        mod.build_message(title="x" * (mod.MAX_FIELD + 1), detail="d", report=None, sender=SENDER, msg_id=TEST_MSG_ID)


def test_real_git_expands_and_refuses(tmp_path):
    def git(*a):
        return subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *a], cwd=tmp_path,
                              capture_output=True, text=True, check=True).stdout.strip()
    git("init", "-q")
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--allow-empty", "-q", "-m", "x")
    full = git("rev-parse", "HEAD")
    # a blob abbreviation is no commit (the ^{commit} peel is what refuses it)
    (tmp_path / "f.txt").write_text("hello\n")
    blob = git("hash-object", "-w", "f.txt")
    with pytest.raises(ValueError, match="full 40-character SHA"):
        mod.full_run_list_sha(f"gh run list --commit {blob[:8]}", cwd=str(tmp_path))
    # a branch named like the hex wins in rev-parse; the expansion must not follow it to another commit
    git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--allow-empty", "-q", "-m", "y")
    head = git("rev-parse", "HEAD")
    git("branch", full[:7], "HEAD")                      # a ref named like the OLD commit's short sha, pointing at the NEW one
    with pytest.raises(ValueError, match="full 40-character SHA"):
        mod.full_run_list_sha(f"gh run list --commit {full[:7]}", cwd=str(tmp_path))
    git("branch", "-D", full[:7])
    assert head != full
    assert mod.full_run_list_sha(f"gh run list --commit {full[:7]}", cwd=str(tmp_path)) == f"gh run list --commit {full}"
    with pytest.raises(ValueError, match="full 40-character SHA"):
        mod.full_run_list_sha("gh run list --commit deadbeef", cwd=str(tmp_path))
    with pytest.raises(ValueError):                       # not a git repository at all: refused, never passed on
        mod.full_run_list_sha(f"gh run list --commit {full[:7]}", cwd=str(tmp_path / "nowhere"))


def test_the_footer_names_the_full_sha_rule():
    text = FOOTER.read_text()
    assert "FULL 40-character SHA" in text and "gh run list --branch BRANCH" in text and "prints `[]` with exit 0" in text


@pytest.mark.parametrize("sha", ["5a22", "5a222", "5a2228"])
def test_a_sha_under_seven_digits_is_refused_without_asking_git(monkeypatch, sha):
    fake = _fake_rev_parse({sha: FULL})
    monkeypatch.setattr(mod, "_rev_parse", fake)
    with pytest.raises(ValueError, match=r"too few.*at least 7 digits.*--branch"):
        mod.full_run_list_sha(f"gh run list --commit {sha}")
    assert fake.calls == []


def test_seven_digits_is_the_floor(monkeypatch):
    monkeypatch.setattr(mod, "_rev_parse", _fake_rev_parse({"5a2228d": FULL}))
    assert mod.full_run_list_sha("gh run list -c 5a2228d") == f"gh run list -c {FULL}"


# --- #1094: --lead-ack must never un-archive an archived worker -----------------------------------------

@pytest.mark.parametrize("status", ["closed", "idle"])
def test_lead_ack_refuses_already_archived_worker_exit_4(tmp_path, status):
    done_file = tmp_path / "arch.done"
    done_file.write_text("DONE\n")
    send_log = tmp_path / "send.log"

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        f"    print(json.dumps({{'Id': sys.argv[3], 'Status': {status!r}, 'Archived': True}}))\n"
        "    sys.exit(0)\n"
        "if sys.argv[1] == 'send':\n"
        f"    Path({str(send_log)!r}).write_text('UNARCHIVED\\n')\n"
        "    print(json.dumps({'status': 'queued'}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    r = run_cli(
        "--lead-ack",
        "--worker",
        SENDER,
        "--msg-id",
        TEST_MSG_ID,
        "--done",
        str(done_file),
        "--paseo",
        str(fake_paseo),
    )
    assert r.returncode == 4, r.stderr
    assert not send_log.exists(), "lead-ack sent to Paseo and would have un-archived the worker"
    assert not Path(f"{done_file}.ack").exists()
    out = json.loads(r.stdout)
    assert out["status"] == "refused"
    assert out["archived"] is True
    assert out["routes"] == []
    assert "ack, then archive" in out["error"]
    assert "--disk-only" in out["error"]
    assert "ack, then archive" in r.stderr


def test_lead_ack_disk_only_writes_ack_without_calling_paseo(tmp_path):
    done_file = tmp_path / "diskonly.done"
    done_file.write_text("DONE\n")
    paseo_log = tmp_path / "paseo.log"

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "from pathlib import Path\n"
        f"Path({str(paseo_log)!r}).write_text(' '.join(sys.argv[1:]) + '\\n')\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    r = run_cli(
        "--lead-ack",
        "--disk-only",
        "--worker",
        SENDER,
        "--msg-id",
        TEST_MSG_ID,
        "--done",
        str(done_file),
        "--paseo",
        str(fake_paseo),
    )
    assert r.returncode == 0, r.stderr
    assert not paseo_log.exists(), "--disk-only must not invoke Paseo"
    out = json.loads(r.stdout)
    assert out["status"] == "acked"
    assert out["routes"] == ["disk"]
    assert mod.check_ack(done_file, msg_id=TEST_MSG_ID)["ack"] == SENDER


def test_guard_target_disables_owner_self_unarchive_for_completion_notice(monkeypatch, tmp_path):
    """Even when PASEO_AGENT_ID owns the archived worker, guard_target must refuse (not resume)."""
    sys.path.insert(0, str(ROOT / "bin"))
    import ade_send_guard

    lead_id = REQUESTER
    worker_id = SENDER
    monkeypatch.setenv("PASEO_AGENT_ID", lead_id)
    monkeypatch.setenv("ADE_PASEO_TRANSPORT", "cli")
    monkeypatch.setattr(mod, "guard_target", REAL_GUARD_TARGET)

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    aid = sys.argv[3]\n"
        f"    if aid == {worker_id!r}:\n"
        f"        print(json.dumps({{'Id': aid, 'Archived': True, 'Status': 'closed', 'ParentAgentId': {lead_id!r}}}))\n"
        "        sys.exit(0)\n"
        f"    if aid == {lead_id!r}:\n"
        "        print(json.dumps({'Id': aid, 'Archived': False, 'Status': 'idle'}))\n"
        "        sys.exit(0)\n"
        "if sys.argv[1] == 'ls':\n"
        "    print('[]')\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    # Sanity: raw ade_send_guard.guard WITH PASEO_AGENT_ID would allow owner resume,
    # whereas completion-notice's guard_target must REFUSE it.
    target, blocked = mod.guard_target(worker_id, str(fake_paseo))
    assert blocked is not None, "guard_target allowed owner self-unarchive on archived worker"
    assert "archived" in blocked.lower()

    # Defense-in-depth: even if guard() returns Decision(PASS, ..., resumed='owner'), guard_target refuses.
    monkeypatch.setattr(
        ade_send_guard,
        "guard",
        lambda requester, paseo="paseo", **kw: ade_send_guard.Decision(
            ade_send_guard.PASS, requester, "owner resume", resumed="owner", proof=f"parent:{lead_id}"
        ),
    )
    _, blocked2 = mod.guard_target(worker_id, str(fake_paseo))
    assert blocked2 is not None and "self-unarchive" in blocked2


def test_lead_ack_live_busy_worker_timeout_preserves_disk_fallback(tmp_path):
    done_file = tmp_path / "busy.done"
    done_file.write_text("DONE\n")
    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    print(json.dumps({'Id': sys.argv[3], 'Status': 'running', 'Archived': False}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    rc, result = mod.lead_ack(worker=SENDER, msg_id=TEST_MSG_ID, done=done_file, timeout=0.0, paseo=str(fake_paseo))
    assert rc == 0
    assert result["status"] == "acked"
    assert result["routes"] == ["disk"]
    assert "did not transition to idle" in result["warning"]


def test_lead_ack_worker_archived_mid_wait_skips_prompt_ack(tmp_path):
    done_file = tmp_path / "midwait.done"
    done_file.write_text("DONE\n")
    counter = tmp_path / "count.txt"
    counter.write_text("0")
    send_log = tmp_path / "send.log"

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"cpath = Path({str(counter)!r})\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    n = int(cpath.read_text()) + 1\n"
        "    cpath.write_text(str(n))\n"
        "    if n == 1:\n"
        "        print(json.dumps({'Id': sys.argv[3], 'Status': 'running', 'Archived': False}))\n"
        "    else:\n"
        "        print(json.dumps({'Id': sys.argv[3], 'Status': 'closed', 'Archived': True}))\n"
        "    sys.exit(0)\n"
        "if sys.argv[1] == 'send':\n"
        f"    Path({str(send_log)!r}).write_text('UNARCHIVED\\n')\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    rc, result = mod.lead_ack(worker=SENDER, msg_id=TEST_MSG_ID, done=done_file, timeout=5.0, paseo=str(fake_paseo))
    assert rc == 0
    assert not send_log.exists(), "must not send prompt ack when worker archived mid-wait"
    assert result["routes"] == ["disk"]
    assert result.get("archived") is True
    assert "archived during wait" in result["warning"]


# --- #1190: --lead-ack waits for post-ack idle so immediate archive does not race ---------------------------


def test_lead_ack_waits_for_post_ack_running_then_idle(tmp_path):
    """After a queued prompt ack, wait through quiet batching -> running -> idle before returning."""
    done_file = tmp_path / "settle.done"
    done_file.write_text("DONE\n")
    state_log = tmp_path / "inspect_calls.txt"
    state_log.write_text("0")

    # Sequence of agent inspect statuses:
    # 1: initial archive check (idle)
    # 2: pre-send wait_for_idle (idle)
    # 3: post-ack poll 1 (still idle during Paseo's 2s quiet queue)
    # 4: post-ack poll 2 (running — worker woke to ingest ack)
    # 5: post-ack poll 3 (running — still ingesting)
    # 6: post-ack poll 4 (idle — settled and ready to archive!)
    statuses = ["idle", "idle", "idle", "running", "running", "idle"]

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"cpath = Path({str(state_log)!r})\n"
        f"statuses = {statuses!r}\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    idx = int(cpath.read_text())\n"
        "    cpath.write_text(str(idx + 1))\n"
        "    st = statuses[min(idx, len(statuses) - 1)]\n"
        "    print(json.dumps({'Id': sys.argv[3], 'Status': st, 'Archived': False}))\n"
        "    sys.exit(0)\n"
        "if sys.argv[1:3] == ['send', '--json']:\n"
        "    print(json.dumps({'status': 'queued'}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    rc, result = mod.lead_ack(
        worker=SENDER,
        msg_id=TEST_MSG_ID,
        done=done_file,
        timeout=5.0,
        post_ack_timeout=5.0,
        post_ack_wake_window=1.0,
        post_ack_poll_interval=0.01,
        paseo=str(fake_paseo),
    )
    assert rc == 0
    assert result["status"] == "acked"
    assert result["routes"] == ["disk", "prompt"]
    assert result["post_ack_settled"] is True
    assert "warning" not in result
    assert int(state_log.read_text()) == len(statuses)


def test_lead_ack_post_ack_timeout_warns_without_failing_ack(tmp_path):
    """If the worker stays running past post_ack_timeout, report post_ack_settled=False + warning, exit 0."""
    done_file = tmp_path / "slow.done"
    done_file.write_text("DONE\n")
    state_log = tmp_path / "inspect_calls.txt"
    state_log.write_text("0")

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"cpath = Path({str(state_log)!r})\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    idx = int(cpath.read_text())\n"
        "    cpath.write_text(str(idx + 1))\n"
        "    st = 'idle' if idx < 2 else 'running'\n"
        "    print(json.dumps({'Id': sys.argv[3], 'Status': st, 'Archived': False}))\n"
        "    sys.exit(0)\n"
        "if sys.argv[1:3] == ['send', '--json']:\n"
        "    print(json.dumps({'status': 'sent'}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    rc, result = mod.lead_ack(
        worker=SENDER,
        msg_id=TEST_MSG_ID,
        done=done_file,
        timeout=5.0,
        post_ack_timeout=0.08,
        post_ack_wake_window=0.04,
        post_ack_poll_interval=0.01,
        paseo=str(fake_paseo),
    )
    assert rc == 0
    assert result["status"] == "acked"
    assert result["routes"] == ["disk", "prompt"]
    assert result["post_ack_settled"] is False
    assert "did not return to idle after prompt ack" in result["warning"]


def test_lead_ack_cli_no_wait_post_ack_skips_post_ack_inspect(tmp_path):
    """--no-wait-post-ack skips the post-ack settle loop completely."""
    done_file = tmp_path / "nowait.done"
    done_file.write_text("DONE\n")
    events_log = tmp_path / "events.txt"

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"epath = Path({str(events_log)!r})\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    with epath.open('a') as f: f.write('inspect\\n')\n"
        "    print(json.dumps({'Id': sys.argv[3], 'Status': 'idle', 'Archived': False}))\n"
        "    sys.exit(0)\n"
        "if sys.argv[1:3] == ['send', '--json']:\n"
        "    with epath.open('a') as f: f.write('send\\n')\n"
        "    print(json.dumps({'status': 'queued'}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    r = run_cli(
        "--lead-ack",
        "--worker",
        SENDER,
        "--msg-id",
        TEST_MSG_ID,
        "--done",
        str(done_file),
        "--no-wait-post-ack",
        "--paseo",
        str(fake_paseo),
    )
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["status"] == "acked"
    assert out["routes"] == ["disk", "prompt"]
    assert "post_ack_settled" not in out
    events = events_log.read_text().splitlines()
    assert events[-1] == "send", f"expected no post-ack inspect calls after send, got {events}"


def test_lead_ack_completed_delivery_status_settles_immediately(tmp_path):
    """When paseo send reports status=completed, no extra post-ack inspect poll is needed."""
    done_file = tmp_path / "done_completed.done"
    done_file.write_text("DONE\n")
    state_log = tmp_path / "inspect_calls.txt"
    state_log.write_text("0")

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"cpath = Path({str(state_log)!r})\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    idx = int(cpath.read_text())\n"
        "    cpath.write_text(str(idx + 1))\n"
        "    print(json.dumps({'Id': sys.argv[3], 'Status': 'idle', 'Archived': False}))\n"
        "    sys.exit(0)\n"
        "if sys.argv[1:3] == ['send', '--json']:\n"
        "    print(json.dumps({'status': 'completed'}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    rc, result = mod.lead_ack(
        worker=SENDER,
        msg_id=TEST_MSG_ID,
        done=done_file,
        timeout=5.0,
        paseo=str(fake_paseo),
    )
    assert rc == 0
    assert result["post_ack_settled"] is True
    assert int(state_log.read_text()) == 2


def test_lead_ack_post_ack_inspect_failure_fails_closed(tmp_path):
    """If inspect fails during post-ack settle, report post_ack_settled=False + warning."""
    done_file = tmp_path / "err.done"
    done_file.write_text("DONE\n")
    state_log = tmp_path / "inspect_calls.txt"
    state_log.write_text("0")

    fake_paseo = tmp_path / "fake_paseo"
    fake_paseo.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"cpath = Path({str(state_log)!r})\n"
        "if sys.argv[1:3] == ['agent', 'inspect']:\n"
        "    idx = int(cpath.read_text())\n"
        "    cpath.write_text(str(idx + 1))\n"
        "    if idx < 2:\n"
        "        print(json.dumps({'Id': sys.argv[3], 'Status': 'idle', 'Archived': False}))\n"
        "        sys.exit(0)\n"
        "    sys.exit(1)\n"
        "if sys.argv[1:3] == ['send', '--json']:\n"
        "    print(json.dumps({'status': 'sent'}))\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    fake_paseo.chmod(0o755)

    rc, result = mod.lead_ack(
        worker=SENDER,
        msg_id=TEST_MSG_ID,
        done=done_file,
        timeout=5.0,
        post_ack_timeout=5.0,
        post_ack_wake_window=0.05,
        post_ack_poll_interval=0.01,
        paseo=str(fake_paseo),
    )
    assert rc == 0
    assert result["post_ack_settled"] is False
    assert "did not return to idle after prompt ack" in result["warning"]





@pytest.mark.parametrize(("status", "enrolled", "transport_rc", "expected_rc", "recorded"), [
    ("queued", False, 5, 5, True),
    ("sent", False, 0, 0, True),
    ("completed", False, 0, 0, True),
    ("rejected", False, 1, 1, False),
    ("broker-accepted", True, 0, 0, True),
    ("local-buffered", True, 0, 5, False),
])
def test_send_records_receipt_only_after_transport_acceptance(
    tmp_path, monkeypatch, status, enrolled, transport_rc, expected_rc, recorded,
):
    monkeypatch.setenv("HOME", str(tmp_path))
    report = tmp_path / ".local/state/agent-reports/lead/slice-report.md"
    report.parent.mkdir(parents=True)
    report.write_text("Private report body\nDONE\n")
    message_id = "report:round/2"
    result = {"status": status, "msg_id": message_id}
    monkeypatch.setattr(mod._coord(), "notice", lambda *a, **kw: result if enrolled else None)
    monkeypatch.setattr(mod, "run_send", lambda argv: (transport_rc, json.dumps(result), ""))
    args = ["--send", "--requester", REQUESTER, "--title", "Private title", "--status", "DONE",
            "--sender", SENDER, "--report", str(report), "--msg-id", message_id]
    assert mod.main(args) == expected_rc
    audit = tmp_path / ".local/state/djbclark-ade/completion-notice/sent.jsonl"
    assert audit.exists() == recorded
    if recorded:
        row = json.loads(audit.read_text())
        assert set(row) == {"time_ns", "id", "report", "marker", "report_mtime_ns"}
        assert row["id"] == hashlib.sha256(message_id.encode()).hexdigest()[:24]
        assert row["report"] == "lead/slice-report.md"
        assert row["marker"] == "slice-report.md.done"
        assert row["report_mtime_ns"] == report.stat().st_mtime_ns


@pytest.mark.parametrize("explicit", [False, True])
def test_send_receipt_records_custom_marker(tmp_path, monkeypatch, explicit):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("ADE_NO_REPORT_DIR", raising=False)
    report = tmp_path / ".local/state/agent-reports/lead/slice-report.md"
    report.parent.mkdir(parents=True)
    marker = report.with_name("slice.finished")
    if not explicit:
        no_report = mod._load_sibling("ade_no_report")
        no_report.write_receipt(agent_id=SENDER, lead=REQUESTER, cwd=str(tmp_path), report=str(report),
                                done=str(marker), stub=None)
    monkeypatch.setattr(mod._coord(), "notice", lambda *a, **kw: None)
    monkeypatch.setattr(mod, "run_send", lambda argv: (0, '{"status":"sent"}', ""))
    args = ["--send", "--requester", REQUESTER, "--title", "Slice", "--status", "DONE",
            "--sender", SENDER, "--report", str(report)]
    if explicit:
        args += ["--done", str(marker)]
    assert mod.main(args) == 0
    row = json.loads((tmp_path / ".local/state/djbclark-ade/completion-notice/sent.jsonl").read_text())
    assert row["marker"] == marker.name


@pytest.mark.parametrize(("failure", "status", "transport_rc", "expected_rc"), [
    ("home", "sent", 0, 0),
    ("home", "queued", 5, 5),
    ("import", "sent", 0, 0),
    ("syntax", "queued", 5, 5),
    ("file_none", "sent", 0, 0),
    ("launch_lookup", "queued", 5, 5),
    ("missing_msg_id", "broker-accepted", 0, 0),
    ("wrong_msg_id_type", "broker-accepted", 0, 0),
    ("write", "queued", 5, 5),
])
def test_receipt_failures_preserve_transport_stdout_and_exit(
    tmp_path, monkeypatch, capsys, failure, status, transport_rc, expected_rc,
):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("ADE_NO_REPORT_DIR", raising=False)
    report = tmp_path / ".local/state/agent-reports/lead/slice-report.md"
    report.parent.mkdir(parents=True)
    report.write_text("DONE\n")
    enrolled = None
    if status == "broker-accepted":
        enrolled = {"status": status}
        if failure == "wrong_msg_id_type":
            enrolled["msg_id"] = 42
    monkeypatch.setattr(mod, "_coord", lambda: SimpleNamespace(notice=lambda *a, **kw: enrolled, CoordinationError=RuntimeError))
    monkeypatch.setattr(mod, "run_send", lambda argv: (transport_rc, json.dumps({"status": status}), ""))
    args = ["--send", "--requester", REQUESTER, "--title", "Slice", "--status", "DONE",
            "--sender", SENDER, "--report", str(report), "--msg-id", TEST_MSG_ID]

    with monkeypatch.context() as no_audit:
        no_audit.setattr(mod, "record_sent_notice", lambda *a: None)
        assert mod.main(args) == expected_rc
        expected = capsys.readouterr().out

    def raise_error(error):
        def fail(*a, **kw):
            raise error
        return fail

    with monkeypatch.context() as fault:
        if failure == "home":
            fault.setattr(Path, "home", raise_error(RuntimeError("HOME unavailable")))
        elif failure in {"import", "syntax"}:
            kind = ImportError if failure == "import" else SyntaxError
            fault.setattr(mod, "_load_sibling", raise_error(kind("launch module unavailable")))
        elif failure == "file_none":
            cached = ModuleType("ade_no_report")
            cached.__file__ = None
            fault.setitem(sys.modules, "ade_no_report", cached)
        elif failure == "launch_lookup":
            no_report = mod._load_sibling("ade_no_report")
            fault.setattr(no_report, "receipt_path", raise_error(no_report.NoReportError("lookup failed")))
        elif failure == "write":
            fault.setattr(mod.os, "write", raise_error(OSError("journal write failed")))
        assert mod.main(args) == expected_rc
    assert capsys.readouterr().out == expected
    if failure in {"file_none", "missing_msg_id", "wrong_msg_id_type"}:
        audit = tmp_path / ".local/state/djbclark-ade/completion-notice/sent.jsonl"
        assert json.loads(audit.read_text())["report"] == "lead/slice-report.md"


@pytest.mark.parametrize("report_arg", [None, "~/.local/state/agent-reports/lead/slice-report.md"])
def test_pr_only_and_tilde_notices_capture_local_receipts(tmp_path, monkeypatch, report_arg):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("ADE_NO_REPORT_DIR", raising=False)
    report = tmp_path / ".local/state/agent-reports/lead/slice-report.md"
    report.parent.mkdir(parents=True)
    if report_arg is None:
        mod._load_sibling("ade_no_report").write_receipt(
            agent_id=SENDER, lead=REQUESTER, cwd=str(tmp_path), report=str(report),
            done=str(report.with_name("custom.finished")), stub=None,
        )
    report.write_text("DONE\n")
    monkeypatch.setattr(mod._coord(), "notice", lambda *a, **kw: None)
    monkeypatch.setattr(mod, "run_send", lambda argv: (0, '{"status":"sent"}', ""))
    args = ["--send", "--requester", REQUESTER, "--title", "Slice", "--pr", "https://github.com/example/repo/pull/42",
            "--sender", SENDER, "--msg-id", TEST_MSG_ID]
    if report_arg is not None:
        args += ["--report", report_arg]
    assert mod.main(args) == 0
    row = json.loads((tmp_path / ".local/state/djbclark-ade/completion-notice/sent.jsonl").read_text())
    assert row["report"] == "lead/slice-report.md"
    assert row["marker"] == ("custom.finished" if report_arg is None else "slice-report.md.done")


@pytest.mark.parametrize("preexisting", [False, True])
def test_receipt_writer_sets_private_mode_only_on_new_directories(tmp_path, monkeypatch, preexisting):
    monkeypatch.setenv("HOME", str(tmp_path))
    report = tmp_path / ".local/state/agent-reports/lead/slice-report.md"
    report.parent.mkdir(parents=True)
    report.write_text("DONE\n")
    state = tmp_path / ".local/state/djbclark-ade"
    if preexisting:
        state.mkdir()
        state.chmod(0o755)
    old_umask = os.umask(0o022)
    try:
        mod.record_sent_notice(str(report), TEST_MSG_ID, SENDER, str(report) + ".done")
    finally:
        os.umask(old_umask)
    journal = state / "completion-notice/sent.jsonl"
    assert state.stat().st_mode & 0o777 == (0o755 if preexisting else 0o700)
    assert journal.parent.stat().st_mode & 0o777 == 0o700
    assert journal.stat().st_mode & 0o777 == 0o600


# --- #1836: broker PRODUCER_ASSIGNMENT_REQUIRED fallback to queued paseo send -----------------------------------


def test_broker_producer_assignment_required_falls_back_to_queued_paseo_send(monkeypatch, capsys):
    coord = mod._coord()

    def refuse_assignment(*args, **kwargs):
        raise coord.CoordinationError("PRODUCER_ASSIGNMENT_REQUIRED")

    sent_argvs = []

    def fake_run_send(argv):
        sent_argvs.append(list(argv))
        return 5, json.dumps({"status": "queued"}), ""

    monkeypatch.setattr(coord, "notice", refuse_assignment)
    monkeypatch.setattr(mod, "run_send", fake_run_send)

    rc = mod.main([
        "--send",
        "--requester", REQUESTER,
        "--sender", SENDER,
        "--title", "round 2 slice",
        "--status", "DONE",
        "--report", "/abs/slice-report.md",
        "--msg-id", TEST_MSG_ID,
        "--paseo", "/fake/paseo",
    ])
    captured = capsys.readouterr()
    assert rc == 5
    assert "PRODUCER_ASSIGNMENT_REQUIRED" in captured.err
    assert "falling back" in captured.err

    assert len(sent_argvs) == 1
    expected_msg = f"done: round 2 slice, DONE, /abs/slice-report.md\nPlease reply: ack {SENDER} {TEST_MSG_ID}"
    assert sent_argvs[0] == [
        "/fake/paseo", "send", "--json", "--no-wait", "--behavior", "queue", "--", REQUESTER, expected_msg
    ]

    out = json.loads(captured.out)
    assert out == {
        "status": "queued",
        "result": "accepted",
        "msg_id": TEST_MSG_ID,
        "route": "paseo-fallback",
        "fallback_from": "broker",
        "broker_error": "PRODUCER_ASSIGNMENT_REQUIRED",
        "exit_code": 5,
    }


@pytest.mark.parametrize("broker_err", [
    "IMMUTABLE",
    "UNKNOWN",
    "PERSISTED_MESSAGE_ID_REQUIRED",
    "INVALID_LEAD_SUCCESSION",
    "ENROLLMENT_REQUIRED",
])
def test_other_broker_errors_do_not_fall_back(monkeypatch, capsys, broker_err):
    coord = mod._coord()

    def fail_broker(*args, **kwargs):
        raise coord.CoordinationError(broker_err)

    monkeypatch.setattr(coord, "notice", fail_broker)
    monkeypatch.setattr(mod, "run_send", lambda argv: pytest.fail(f"unexpected fallback on {broker_err}: {argv}"))

    rc = mod.main([
        "--send",
        "--requester", REQUESTER,
        "--sender", SENDER,
        "--title", "round 2 slice",
        "--status", "DONE",
        "--msg-id", TEST_MSG_ID,
        "--paseo", "/fake/paseo",
    ])
    captured = capsys.readouterr()
    assert rc == 4
    assert json.loads(captured.out) == {"status": "failed", "error": broker_err}


@pytest.mark.parametrize("parent", ["main", "team-lead"])
def test_agent_tool_parents_never_fall_back_even_on_broker_refusal(monkeypatch, capsys, parent):
    coord = mod._coord()
    monkeypatch.setattr(coord, "notice", lambda *a, **kw: (_ for _ in ()).throw(coord.CoordinationError("PRODUCER_ASSIGNMENT_REQUIRED")))
    monkeypatch.setattr(mod, "run_send", lambda argv: pytest.fail("must never fall back for Agent-tool parent"))

    rc = mod.main([
        "--send",
        "--requester", parent,
        "--sender", SENDER,
        "--title", "subagent slice",
        "--status", "DONE",
        "--msg-id", TEST_MSG_ID,
    ])
    captured = capsys.readouterr()
    assert rc == 0
    assert json.loads(captured.out)["result"] == "agent-tool-parent"
