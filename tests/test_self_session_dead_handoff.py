"""Regression tests for ADE-DEAD-HANDOFF-RECORD (2026-11-30):
1. `accept` tolerates fast-forward HEAD ancestry (matching `finish`), recording sticky `accepted_head`
   and `head_advanced`, while failing closed on rewind/rebase/git errors/repo-flip.
2. `reconcile` marks unacknowledged `awaiting-ack` records whose successor is archived (`Archived: true`)
   or missing (`AGENT_NOT_FOUND` corroborated by absent token label) as `successor-archived` and restores
   `HANDING OFF ...` title; `handoff` cleanly supersedes reconciled `successor-archived` records while
   keeping unreconciled `awaiting-ack` records idempotent with zero Paseo probes.
3. Retire-last guidance is present in the successor prompt and docs.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

from test_self_session import (  # noqa: F401,E402
    HEAD,
    OTHER,
    PRED,
    SUCC,
    accept,
    isolated_claims,
    isolated_net_resume_plist,
    isolated_quota,
    isolated_supervisor,
    setup,
    ss,  # the module the shared fixtures use, so `ss.SessionError` is the class they raise (issue 1163)
    start,
)

NEW_HEAD = "b" * 40
OTHER_HEAD = "c" * 40


def test_accept_tolerates_fast_forward_with_recorded_head_in_ack_and_finishes(setup):
    service, native, record, path = start(setup)
    native.head = NEW_HEAD
    native.ancestor_rc = 0
    native.git_log = "bbbbbbb ledger update\naaaaaaa earlier\n"
    saw = []
    service.progress = saw.append

    # Standard ack carries record['head']; live HEAD has fast-forwarded to NEW_HEAD.
    done_accept = accept(service, record, path)
    assert done_accept["status"] == "acknowledged"
    assert done_accept["head"] == HEAD  # immutable creation head
    assert done_accept["accepted_head"] == NEW_HEAD
    assert done_accept["head_advanced"] == {
        "from": HEAD,
        "to": NEW_HEAD,
        "commits": ["bbbbbbb ledger update", "aaaaaaa earlier"],
        "more": False,
    }
    assert any("HEAD advanced 2 commit(s)" in m for m in saw)

    # finish completes cleanly on the same fast-forwarded HEAD.
    native.rows[PRED]["Status"] = "idle"
    done_finish = service.finish(path)
    assert done_finish["status"] == "archived"
    assert done_finish["head"] == HEAD
    assert done_finish["accepted_head"] == NEW_HEAD


def test_accept_also_accepts_fast_forwarded_head_in_ack_receipt(setup):
    service, native, record, path = start(setup)
    native.head = NEW_HEAD
    native.ancestor_rc = 0
    native.git_log = "bbbbbbb ledger update\n"

    service.env["PASEO_AGENT_ID"] = record["successor"]
    ack_path = service.state / "ack-ff.json"
    ack_path.write_text(json.dumps({
        "token": record["token"],
        "checkpoint_sha256": record["checkpoint_sha256"],
        "head": NEW_HEAD,
        "next_action": "continue keeper loop at new head",
    }))
    done = service.accept(path, ack_path)
    assert done["status"] == "acknowledged"
    assert done["accepted_head"] == NEW_HEAD
    assert done["ack"]["head"] == NEW_HEAD


def test_accept_rejects_unrelated_head_in_ack_even_on_fast_forward(setup):
    service, native, record, path = start(setup)
    native.head = NEW_HEAD
    native.ancestor_rc = 0
    service.env["PASEO_AGENT_ID"] = record["successor"]
    ack_path = service.state / "ack-bad-head.json"
    ack_path.write_text(json.dumps({
        "token": record["token"],
        "checkpoint_sha256": record["checkpoint_sha256"],
        "head": OTHER_HEAD,
        "next_action": "should fail",
    }))
    with pytest.raises(ss.SessionError, match="ack must attest"):
        service.accept(path, ack_path)


@pytest.mark.parametrize("rc", [1, 128, 2])
def test_accept_blocks_non_fast_forward_or_git_error(setup, rc):
    service, native, record, path = start(setup)
    native.head = NEW_HEAD
    native.ancestor_rc = rc
    with pytest.raises(ss.SessionError, match="checkpoint or HEAD changed.*not a fast-forward"):
        accept(service, record, path)
    saved = json.loads(path.read_text())
    assert saved["status"] == "awaiting-ack"
    assert "accepted_head" not in saved


@pytest.mark.parametrize("err", [OSError("no git"), subprocess.TimeoutExpired("git", 10)])
def test_accept_blocks_when_ancestry_check_cannot_run(setup, err):
    service, native, record, path = start(setup)
    native.head = NEW_HEAD
    native.ancestor_rc = err
    with pytest.raises(ss.SessionError, match="not a fast-forward"):
        accept(service, record, path)


def test_reconcile_marks_archived_unacknowledged_successor_and_restores_title(setup):
    service, native, checkpoint = setup
    native.rows[PRED]["Name"] = "Dann VPS 9 (keeper)"
    record = service.handoff(checkpoint, quiesced=True, requested_role="keeper", requested_reason="context pressure")
    path = Path(record["record"])
    assert record["status"] == "awaiting-ack"
    assert native.rows[PRED]["Name"] == "HANDING OFF Dann VPS 9 (keeper)"

    # Live successor: reconcile is a no-op.
    service.env["PASEO_AGENT_ID"] = PRED
    unchanged = service.reconcile(path)
    assert unchanged["status"] == "awaiting-ack"

    # Successor archives itself before accepting (keeper 949b64e5 live failure mode).
    native.rows[SUCC]["Archived"] = True
    native.rows[SUCC]["Status"] = "closed"
    native.rows[SUCC]["ArchivedAt"] = "2026-11-30T19:12:46.898Z"

    # Unauthorized caller cannot reconcile.
    service.env["PASEO_AGENT_ID"] = OTHER
    with pytest.raises(ss.SessionError, match="only predecessor"):
        service.reconcile(path)

    # Predecessor reconciles -> marked successor-archived, title restored.
    service.env["PASEO_AGENT_ID"] = PRED
    reconciled = service.reconcile(path)
    assert reconciled["status"] == "successor-archived"
    assert reconciled["abandoned_successor"]["successor"] == SUCC
    assert reconciled["abandoned_successor"]["cause"] == "successor-archived-before-ack"
    assert native.rows[PRED]["Name"] == "Dann VPS 9 (keeper)"

    # Unauthorized caller cannot replace the successor-archived record via handoff.
    service.env["PASEO_AGENT_ID"] = OTHER
    with pytest.raises(ss.SessionError, match="only predecessor"):
        service.handoff(checkpoint, quiesced=True, predecessor=PRED)

    # Next handoff cleanly supersedes the reconciled record and creates a fresh successor at NEW_HEAD.
    service.env["PASEO_AGENT_ID"] = PRED
    native.head = NEW_HEAD
    created_before = native.created
    new_rec = service.handoff(checkpoint, quiesced=True)
    assert native.created == created_before + 1
    assert new_rec["status"] == "awaiting-ack"
    assert new_rec["token"] != record["token"]
    assert new_rec["head"] == NEW_HEAD
    assert new_rec["identity"]["labels"]["ade.role"] == "keeper"
    assert new_rec["identity"]["title"] == "LEAD Dann VPS 9 (keeper)"
    assert new_rec["reason"] == "context pressure"
    assert len(new_rec["abandoned_attempts"]) == 1
    assert new_rec["abandoned_attempts"][0]["successor"] == SUCC
    assert new_rec["abandoned_attempts"][0]["token"] == record["token"]
    assert new_rec["abandoned_attempts"][0]["cause"] == "successor-archived-before-ack"


def test_handoff_stays_idempotent_without_paseo_probes_until_reconcile(setup, monkeypatch):
    """Fail-closed: transient Paseo daemon error raises in reconcile(strict=True); awaiting-ack handoff stays idempotent."""
    service, native, record, path = start(setup)
    service.env["PASEO_AGENT_ID"] = PRED
    monkeypatch.setattr(
        service,
        "inspect",
        lambda agent: (_ for _ in ()).throw(
            ss.NativeError("daemon timeout", {"op": "agent inspect", "code": None, "message": "daemon timeout", "rc": None, "stderr_tail": ""}, "unknown")
        ),
    )
    # reconcile raises (strict=True)
    with pytest.raises(ss.SessionError, match="daemon timeout"):
        service.reconcile(path)
    # handoff returns existing without making any Paseo inspect call
    calls_before = len(native.calls)
    same = service.handoff(Path(record["checkpoint"]), quiesced=True)
    assert same["token"] == record["token"]
    assert same["successor"] == SUCC
    assert len(native.calls) == calls_before


def test_reconcile_handles_missing_successor_agent_not_found_and_corroboration(setup):
    """MED-1: real native() JSON envelope tests — only AGENT_NOT_FOUND + absent token label marks dead."""
    service, native, record, path = start(setup)
    service.env["PASEO_AGENT_ID"] = PRED
    base_runner = service.runner

    def _run_with_inspect_envelope(envelope_obj, *, labelled=None):
        def stub(argv, **kwargs):
            if argv[:1] == ["paseo"] and argv[4:6] == ["agent", "inspect"] and argv[6] == SUCC:
                return subprocess.CompletedProcess(argv, 1, "", json.dumps(envelope_obj))
            return base_runner(argv, **kwargs)

        service.runner = stub
        if labelled is not None:
            native.labelled = list(labelled)
        return service.reconcile(path)

    # Non-AGENT_NOT_FOUND envelopes whose messages say "not found" MUST fail closed (never mark dead).
    for env in (
        {"error": {"code": "DAEMON_UNREACHABLE", "message": "Cannot connect to daemon at /x: socket not found"}},
        {"error": {"code": "INSPECT_FAILED", "message": "Failed to inspect agent: agent storage file not found"}},
        {"error": {"code": "NOT_FOUND", "message": "route missing"}},
    ):
        with pytest.raises(ss.SessionError):
            _run_with_inspect_envelope(env, labelled=[])
        assert json.loads(path.read_text())["status"] == "awaiting-ack"

    # AGENT_NOT_FOUND WITHOUT token-label absence corroboration MUST fail closed.
    with pytest.raises(ss.SessionError, match="token-label probe did not confirm absence"):
        _run_with_inspect_envelope(
            {"error": {"code": "AGENT_NOT_FOUND", "message": "gone"}},
            labelled=[{"id": SUCC}],
        )
    assert json.loads(path.read_text())["status"] == "awaiting-ack"

    # Exact AGENT_NOT_FOUND (even without "not found" in message) + absent token label -> successor-archived.
    reconciled = _run_with_inspect_envelope(
        {"error": {"code": "AGENT_NOT_FOUND", "message": "gone"}},
        labelled=[],
    )
    assert reconciled["status"] == "successor-archived"
    assert reconciled["abandoned_successor"]["cause"] == "successor-missing-before-ack"


def test_reconcile_ignores_non_boolean_archived_string(setup):
    """LOW-2 (kills K10): Archived='true' (string) is not boolean True and must not mark dead."""
    service, native, record, path = start(setup)
    service.env["PASEO_AGENT_ID"] = PRED
    native.rows[SUCC]["Archived"] = "true"
    unchanged = service.reconcile(path)
    assert unchanged["status"] == "awaiting-ack"


def test_reaccept_keeps_first_accepted_head_sticky_while_updating_head_advanced(setup):
    """LOW-2 (kills K5) + NOTE-3: accepted_head records first accept; head_advanced updates on re-accept."""
    service, native, record, path = start(setup)
    native.head = NEW_HEAD
    native.ancestor_rc = 0
    native.git_log = "bbbbbbb first ff\n"
    first_accept = accept(service, record, path)
    assert first_accept["accepted_head"] == NEW_HEAD
    assert first_accept["head_advanced"]["to"] == NEW_HEAD

    third_head = "d" * 40
    native.head = third_head
    native.git_log = "ddddddd second ff\nbbbbbbb first ff\n"
    second_accept = accept(service, record, path)
    assert second_accept["accepted_head"] == NEW_HEAD  # sticky at first accept
    assert second_accept["head_advanced"]["to"] == third_head


def test_appoint_refuses_successor_archived_with_specific_message(setup):
    """LOW-1: appoint gives a clear message directing handoff on successor-archived records."""
    service, native, record, path = start(setup)
    native.rows[SUCC]["Archived"] = True
    native.rows[SUCC]["Status"] = "closed"
    service.env["PASEO_AGENT_ID"] = PRED
    service.reconcile(path)

    appointed = "44444444-4444-4444-8444-444444444444"
    native.rows[SUCC]["Archived"] = False
    native.rows[SUCC]["Status"] = "idle"
    native.rows[appointed] = {
        "Id": appointed,
        "Provider": "pi",
        "Model": "opencode-go/deepseek-v4.1-flash",
        "Status": "idle",
        "Archived": False,
        "PendingPermissions": [],
        "Cwd": record["cwd"],
        "AvailableModes": [],
        "ParentAgentId": None,
    }
    service.env["PASEO_AGENT_ID"] = appointed
    with pytest.raises(ss.SessionError, match="run handoff to supersede rather than appoint"):
        service.appoint(path, appointed=appointed, operator_appointed=True, quiesced=True, pool="go")


def test_retire_last_guidance_present_in_prompt_and_docs(setup):
    service, native, record, _path = start(setup)
    run_call = next(argv for argv, _kw in native.calls if "agent" in argv and "run" in argv)
    prompt = run_call[-1]
    assert "Never archive yourself or the predecessor before accept" in prompt
    doc = (ROOT / "docs" / "self-session.md").read_text(encoding="utf-8")
    skill = (ROOT / "skills" / "self-handoff" / "SKILL.md").read_text(encoding="utf-8")
    assert "accepted_head" in doc and "successor-archived" in doc and "Retire last" in doc
    assert "never archive yourself or the predecessor before `accept`" in skill


def test_cli_exit_codes_for_successor_archived_reconcile_vs_status(setup, monkeypatch, capsys):
    """CLI `reconcile` exits 0 on `successor-archived` (action succeeded); `status` exits 1 (not healthy)."""
    import importlib.machinery
    import importlib.util

    service, native, record, path = start(setup)
    native.rows[SUCC]["Archived"] = True
    native.rows[SUCC]["Status"] = "closed"

    cli_path = ROOT / "bin" / "ade-self-session"
    loader = importlib.machinery.SourceFileLoader("ade_self_session_cli_test", str(cli_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    cli = importlib.util.module_from_spec(spec)
    loader.exec_module(cli)

    service.env["PASEO_AGENT_ID"] = PRED
    monkeypatch.setattr(cli, "Service", lambda *_a, **_kw: service)
    monkeypatch.setattr(sys, "argv", ["ade-self-session", "--state-dir", str(service.state), "--paseo-home", str(service.home), "reconcile", "--record", str(path)])
    rc_rec = cli.main()
    out_rec = capsys.readouterr()
    assert rc_rec == 0
    assert json.loads(out_rec.out)["status"] == "successor-archived"
    assert "re-run handoff" in out_rec.err

    monkeypatch.setattr(sys, "argv", ["ade-self-session", "--state-dir", str(service.state), "--paseo-home", str(service.home), "status", "--record", str(path)])
    rc_stat = cli.main()
    out_stat = capsys.readouterr()
    assert rc_stat == 1
    assert json.loads(out_stat.out)["status"] == "successor-archived"

    # Lead succession must NEVER redirect to a successor-archived record.
    import ade_lead_succession as als
    assert als.successor_of(PRED, state_dir=service.state, home=service.home) is None
