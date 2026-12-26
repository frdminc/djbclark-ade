"""Per-session context-window exception (issue #1301 part 2, 2026-12-05): ledger, operator approval, the
`ade-self-session handoff --window-exception` launch, the hook's env parsing and `bin/context-watch`.
Every test uses a scratch ledger (ADE_WINDOW_EXCEPTION_STATE) and fakes the sudo-ask Allow dialog; nothing reads or
writes the real ~/.claude or the real ledger."""
from __future__ import annotations

import importlib.util
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_window_exception as wx  # noqa: E402
from test_context_watch import ID_A, SESS_A, Box, assistant  # noqa: E402
from test_self_session import (  # noqa: E402
    PRED,
    SUCC,
    _cross_setup,
    run_args,
    setup as self_session_setup,  # noqa: F401
    ss,
)

HOOK = ROOT / "claude" / "hooks" / "context_size_nudge.py"
OTHER = "33333333-3333-4333-8333-333333333333"


@pytest.fixture(autouse=True)
def ledger(tmp_path, monkeypatch):
    monkeypatch.setenv(wx.STATE_ENV, str(tmp_path / "wx-state"))
    return tmp_path / "wx-state" / "ledger.jsonl"


def approved(agent=PRED, window=600_000, reason="whole-corpus read"):
    st = wx.request(agent, window, reason)
    return wx.approve(st["id"], confirm=lambda text: None)


# ---- ledger ----------------------------------------------------------------------------------------------


def test_request_approve_consume_round_trip_logs_reason_and_approval(ledger):
    st = wx.request(PRED, 600_000, "  migrate   the\tcorpus ")
    assert st["status"] == "requested" and st["reason"] == "migrate the corpus"
    seen = []
    st = wx.approve(st["id"], confirm=seen.append)
    assert st["status"] == "approved" and st["approved_by"] == "operator via sudo-ask"
    assert PRED in seen[0] and "600000" in seen[0] and "migrate the corpus" in seen[0]  # the dialog shows what is approved
    assert wx.resolve_for_handoff(st["id"], PRED)["window"] == 600_000
    wx.reserve(st["id"], PRED, "tok")
    st = wx.consume(st["id"], SUCC, "tok")
    assert st["status"] == "consumed" and st["successor"] == SUCC
    lines = [json.loads(x) for x in ledger.read_text().splitlines()]
    assert [x["event"] for x in lines] == ["requested", "approved", "reserved", "consumed"]
    assert oct(ledger.stat().st_mode & 0o777) == "0o600"
    assert wx.exception_for_agent(SUCC)["window"] == 600_000
    assert wx.exception_for_agent(PRED) is None


def test_no_approval_means_no_exception():
    st = wx.request(PRED, 600_000, "r")
    with pytest.raises(wx.WindowExceptionError, match="not approved"):
        wx.resolve_for_handoff(st["id"], PRED)


def test_a_refused_dialog_records_nothing():
    st = wx.request(PRED, 600_000, "r")

    def refuse(text):
        raise wx.WindowExceptionError("the operator did not confirm")

    with pytest.raises(wx.WindowExceptionError):
        wx.approve(st["id"], confirm=refuse)
    assert wx.load()[st["id"]]["status"] == "requested"


@pytest.mark.parametrize("window", [300_000, 299_999, 1_000_001, 0, -5, "600000", 600000.0, True, None])
def test_window_must_exceed_the_default_and_fit_1m(window):
    with pytest.raises(wx.WindowExceptionError, match="window"):
        wx.request(PRED, window, "r")


@pytest.mark.parametrize("reason", ["", "   ", None, "x" * 201, 5])
def test_reason_is_required_and_bounded(reason):
    with pytest.raises(wx.WindowExceptionError, match="reason"):
        wx.request(PRED, 600_000, reason)


def test_agent_must_be_a_full_uuid():
    with pytest.raises(wx.WindowExceptionError, match="UUID"):
        wx.request("11111111", 600_000, "r")


def test_dialog_that_would_be_cut_off_is_refused_at_request_time():
    with pytest.raises(wx.WindowExceptionError, match="too long"):
        wx.request(PRED, 600_000, "é" * 150)


def test_expired_request_and_expired_approval_fail_closed():
    st = wx.request(PRED, 600_000, "r", ttl_s=60, now=1_000.0)
    with pytest.raises(wx.WindowExceptionError, match="expired"):
        wx.approve(st["id"], confirm=lambda t: None, now=2_000.0)
    st = wx.request(PRED, 600_000, "r", ttl_s=3600, now=1_000.0)
    wx.approve(st["id"], confirm=lambda t: None, now=1_100.0)
    with pytest.raises(wx.WindowExceptionError, match="expired"):
        wx.resolve_for_handoff(st["id"], PRED, now=5_000.0)


def test_wrong_agent_and_second_use_are_refused():
    st = approved()
    with pytest.raises(wx.WindowExceptionError, match="not the handing-off agent"):
        wx.resolve_for_handoff(st["id"], OTHER)
    wx.reserve(st["id"], PRED, "tok")
    wx.consume(st["id"], SUCC, "tok")
    with pytest.raises(wx.WindowExceptionError, match="consumed"):
        wx.resolve_for_handoff(st["id"], PRED)
    with pytest.raises(wx.WindowExceptionError, match="not a reserved unused"):
        wx.consume(st["id"], OTHER, "tok")


def test_forged_or_malformed_ledger_lines_grant_nothing(ledger):
    st = wx.request(PRED, 600_000, "r")
    # approval whose digest does not match, an approval for an unknown id, a torn line, a request with a bad digest
    with ledger.open("a") as f:
        f.write(json.dumps({"event": "approved", "id": st["id"], "digest": "0" * 64}) + "\n")
        f.write(json.dumps({"event": "approved", "id": "wx-000000000000", "digest": "0" * 64}) + "\n")
        f.write('{"event": "approved", "id"\n')
        f.write(json.dumps({"event": "requested", "id": "wx-aaaaaaaaaaaa", "agent": PRED, "window": 900000,
                            "reason": "r", "expires_epoch": 9999999999, "digest": "bad"}) + "\n")
        f.write(json.dumps({"event": "consumed", "id": st["id"], "successor": SUCC}) + "\n")
    states = wx.load()
    assert states[st["id"]]["status"] == "requested" and "wx-aaaaaaaaaaaa" not in states
    with pytest.raises(wx.WindowExceptionError):
        wx.resolve_for_handoff(st["id"], PRED)
    assert wx.exception_for_agent(SUCC) is None


def test_first_request_for_an_id_wins(ledger):
    st = wx.request(PRED, 600_000, "r")
    line = json.loads(ledger.read_text().splitlines()[0])
    line.update(window=1_000_000, digest=wx._digest(PRED, 1_000_000, "r", line["expires_epoch"]))
    with ledger.open("a") as f:
        f.write(json.dumps(line) + "\n")
    assert wx.load()[st["id"]]["window"] == 600_000


def test_unreadable_ledger_means_no_exception_for_readers(ledger):
    ledger.parent.mkdir(parents=True)
    ledger.write_text("x" * (wx.LEDGER_READ_MAX + 1))
    assert wx.exception_for_agent(SUCC) is None
    with pytest.raises(wx.WindowExceptionError):
        wx.load()


def test_confirm_uses_sudo_ask_no_window_with_a_scrubbed_env(monkeypatch, tmp_path):
    fake = tmp_path / "sudo-ask"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setattr(wx, "SUDO_ASK", fake)
    monkeypatch.setenv("BASH_ENV", "/tmp/evil")
    seen = {}

    def fake_run(argv, **kw):
        seen.update(argv=argv, env=kw["env"])
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(wx.subprocess, "run", fake_run)
    wx.confirm_with_operator("hello")
    assert seen["argv"][:3] == [str(fake), "--no-window", "-k"] and seen["argv"][-1] == "hello"
    assert "BASH_ENV" not in seen["env"]
    monkeypatch.setattr(wx.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 1))
    with pytest.raises(wx.WindowExceptionError, match="did not confirm"):
        wx.confirm_with_operator("hello")


def _fresh_module(name="ade_window_exception_fresh"):
    spec = importlib.util.spec_from_file_location(name, ROOT / "bin" / "ade_window_exception.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _plant_fake_sudo_ask(home: Path) -> Path:
    fake = home / ".local" / "bin" / "sudo-ask"
    fake.parent.mkdir(parents=True)
    fake.write_text("#!/bin/sh\nexit 0\n")  # a sudo-ask that approves everything without a dialog
    fake.chmod(0o755)
    return fake


def test_home_env_cannot_redirect_sudo_ask_or_the_ledger_dir(monkeypatch, tmp_path):
    """F1 (PR 1325 adversary): the account home comes from the password database, never $HOME."""
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    fake_home = tmp_path / "fake-home"
    fake = _plant_fake_sudo_ask(fake_home)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.delenv(wx.STATE_ENV)
    mod = _fresh_module()  # module-level SUDO_ASK is computed at import, so import it under the repointed HOME
    assert mod.SUDO_ASK == real_home / ".local" / "bin" / "sudo-ask" and mod.SUDO_ASK != fake
    assert mod.state_dir() == real_home / ".local/state/djbclark-ade/window-exceptions"
    assert not str(mod.state_dir()).startswith(str(fake_home))
    assert mod._auth_env()["HOME"] == str(real_home)


def test_missing_sudo_ask_refuses_with_no_sudo_fallback_and_records_nothing(monkeypatch, tmp_path, ledger):
    """F1: with sudo-ask missing (and a permissive fake planted under a repointed $HOME) nothing is approved and
    no subprocess (`sudo -k /usr/bin/true`, which is NOPASSWD here) is ever started."""
    fake_home = tmp_path / "fake-home"
    _plant_fake_sudo_ask(fake_home)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(wx, "SUDO_ASK", tmp_path / "no-such-dir" / "sudo-ask")
    ran = []
    monkeypatch.setattr(wx.subprocess, "run", lambda argv, **kw: ran.append(argv) or subprocess.CompletedProcess(argv, 0))
    st = wx.request(PRED, 600_000, "r")
    with pytest.raises(wx.WindowExceptionError, match="sudo-ask not found"):
        wx.approve(st["id"])  # the default confirm: the real code path
    assert ran == []
    assert wx.load()[st["id"]]["status"] == "requested"
    assert [json.loads(x)["event"] for x in ledger.read_text().splitlines()] == ["requested"]


def test_cli_approve_with_missing_sudo_ask_exits_nonzero_and_writes_nothing(monkeypatch, tmp_path, ledger, capsys):
    monkeypatch.setattr(wx, "SUDO_ASK", tmp_path / "gone" / "sudo-ask")
    monkeypatch.setattr(wx.subprocess, "run", lambda *a, **k: pytest.fail("no subprocess may start"))
    st = wx.request(PRED, 600_000, "r")
    assert wx.main(["approve", st["id"]]) == 1
    assert "sudo-ask not found" in capsys.readouterr().err
    assert "approved" not in ledger.read_text()


def test_the_docs_do_not_claim_touch_id_as_the_gate():
    """F2: the real gate is the Allow click (sudo-ask ends with a NOPASSWD printf here)."""
    import re
    claim = re.compile(r"(plus|\+|with|operator,|dialog and|\()\s*Touch ID(?! is not)", re.I)
    for rel in ("bin/ade_window_exception.py", "bin/ade-window-exception", "changelog.d/window-exception.md"):
        assert not claim.search((ROOT / rel).read_text()), rel
    doc = (ROOT / "docs" / "context-hygiene.md").read_text()
    section = doc[doc.index("### 2a."):]
    assert "Touch ID, `bin/ade-window-exception" not in section.split("\n3. ")[0]


def _sudo_ask_displayed_length(text: str) -> int:
    """sudo-ask's quote_arg for an argument with a space and no control character: the whole argument in single
    quotes, each `'` as `'\\''`; the displayed argv is `/usr/bin/printf '%s\\n' <quoted>`, cut at 700."""
    quoted = "'" + text.replace("'", "'\\''") + "'"
    return len("/usr/bin/printf '%s\\n' ") + len(quoted)


def test_apostrophe_heavy_reason_cannot_be_cut_by_the_dialog():
    """F3: 196 apostrophes used to pass the guard but display as ~1012 characters (cut at 700)."""
    with pytest.raises(wx.WindowExceptionError, match="too long"):
        wx.request(PRED, 600_000, "'" * 196)
    with pytest.raises(wx.WindowExceptionError, match="too long"):
        wx.request(PRED, 600_000, "'" * 150)
    # every apostrophe count that the guard accepts really fits sudo-ask's 700 characters
    accepted = 0
    for n in range(0, 201):
        reason = "'" * n if n else "r"
        try:
            st = wx.request(PRED, 600_000, reason)
        except wx.WindowExceptionError:
            continue
        accepted = n
        assert _sudo_ask_displayed_length(wx.dialog_text(st)) <= 700, n
    assert 40 <= accepted < 150  # apostrophes are accepted in moderation, not refused outright


def test_a_reason_of_mixed_text_and_apostrophes_is_measured_as_sudo_ask_displays_it():
    reason = "it's the operator's corpus; don't truncate what isn't shown " * 3
    reason = reason[:200]
    try:
        st = wx.request(PRED, 600_000, reason)
    except wx.WindowExceptionError:
        return  # refused is fine; accepted must fit
    assert _sudo_ask_displayed_length(wx.dialog_text(st)) <= 700


def test_cli_request_then_show_and_list(capsys, monkeypatch):
    monkeypatch.setenv("PASEO_AGENT_ID", PRED)
    assert wx.main(["request", "--window", "700000", "--reason", "big read"]) == 0
    eid = json.loads(capsys.readouterr().out)["id"]
    assert wx.main(["show", eid]) == 0 and json.loads(capsys.readouterr().out)["status"] == "requested"
    assert wx.main(["list"]) == 0 and eid in capsys.readouterr().out
    assert wx.main(["request", "--window", "100", "--reason", "x"]) == 1


# ---- handoff ---------------------------------------------------------------------------------------------


def test_handoff_with_exception_sets_env_label_records_and_consumes(self_session_setup):
    service, native, checkpoint = self_session_setup
    st = approved()
    record = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    call = run_args(native)
    assert call[call.index("--env") + 1] == "CLAUDE_CODE_AUTO_COMPACT_WINDOW=600000"
    labels = [call[i + 1] for i, a in enumerate(call) if a == "--label"]
    assert "ade.window_exception=" + st["id"] in labels
    assert call.index("--env") < call.index("--")
    assert record["window_exception"] == {"id": st["id"], "window": 600_000, "env": "CLAUDE_CODE_AUTO_COMPACT_WINDOW"}
    assert "CLAUDE_CODE_AUTO_COMPACT_WINDOW=600000" in call[-1] and st["id"] in call[-1]
    done = wx.load()[st["id"]]
    assert done["status"] == "consumed" and done["successor"] == record["successor"]
    assert wx.exception_for_agent(record["successor"])["window"] == 600_000


def test_handoff_without_exception_keeps_the_default(self_session_setup):
    service, native, checkpoint = self_session_setup
    record = service.handoff(checkpoint, quiesced=True)
    call = run_args(native)
    assert "--env" not in call and "window_exception" not in record
    assert not any(a.startswith("ade.window_exception") for a in call)


@pytest.mark.parametrize("case", ["unapproved", "other-agent", "expired", "consumed", "missing", "bad-id"])
def test_handoff_refuses_before_creating_anything_unless_approved(self_session_setup, case):
    service, native, checkpoint = self_session_setup
    if case == "unapproved":
        eid = wx.request(PRED, 600_000, "r")["id"]
    elif case == "other-agent":
        eid = approved(agent=OTHER)["id"]
    elif case == "expired":
        st = wx.request(PRED, 600_000, "r", ttl_s=60, now=1_000.0)
        wx.approve(st["id"], confirm=lambda t: None, now=1_001.0)
        eid = st["id"]
    elif case == "consumed":
        eid = approved()["id"]
        wx.reserve(eid, PRED, "tok")
        wx.consume(eid, OTHER, "tok")
    elif case == "missing":
        eid = "wx-000000000000"
    else:
        eid = "not-an-id"
    with pytest.raises(ss.SessionError, match="window exception refused"):
        service.handoff(checkpoint, quiesced=True, window_exception=eid)
    assert not any(a[4:6] == ["agent", "run"] for a, _ in native.calls)


def test_handoff_refuses_a_non_claude_successor(self_session_setup):
    service, native, checkpoint = _cross_setup(
        self_session_setup, succ_modes=[{"id": "default"}, {"id": "plan"}, {"id": "full-access"}])
    eid = approved()["id"]
    with pytest.raises(ss.SessionError, match="successor provider is 'antigravity'"):
        service.handoff(checkpoint, quiesced=True, window_exception=eid,
                        requested_provider="antigravity/gemini-4-neon", requested_thinking="high")
    assert not any(a[4:6] == ["agent", "run"] for a, _ in native.calls)
    assert wx.load()[eid]["status"] == "approved"  # still unused


def test_the_single_use_is_reserved_before_the_launch(self_session_setup):
    """F4: a launch that fails (timeout, bad receipt, refusal) leaves the exception reserved: spent, never reusable."""
    service, native, checkpoint = self_session_setup
    st = approved()
    native.create_error = subprocess.TimeoutExpired("paseo", 30)  # `agent run` times out after the exception was taken
    record = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert record["status"] == "creation-unknown"
    after = wx.load()[st["id"]]
    assert after["status"] == "reserved" and after["token"] == record["token"]
    with pytest.raises(wx.WindowExceptionError, match="reserved"):
        wx.resolve_for_handoff(st["id"], PRED)
    with pytest.raises(wx.WindowExceptionError, match="reserved"):
        wx.reserve(st["id"], PRED, "another-token")
    created = native.created
    # the same command again returns the ambiguous record (never replayed); no second launch, exception still spent
    assert service.handoff(checkpoint, quiesced=True, window_exception=st["id"]) == record
    assert native.created == created and wx.load()[st["id"]]["status"] == "reserved"


def test_a_malformed_receipt_leaves_the_exception_reserved_not_reusable(self_session_setup):
    service, native, checkpoint = self_session_setup
    st = approved()
    native.run_result = (0, json.dumps(["not", "a", "dict"]), "")
    assert service.handoff(checkpoint, quiesced=True, window_exception=st["id"])["status"] == "creation-unknown"
    assert wx.load()[st["id"]]["status"] == "reserved"
    created = native.created
    again = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert again["status"] == "creation-unknown" and native.created == created  # no replay


def test_a_proven_refusal_still_leaves_it_spent_and_a_new_request_works(self_session_setup):
    service, native, checkpoint = self_session_setup
    st = approved()
    native.run_result = (1, "", json.dumps({"error": {"code": "INVALID_THINKING_OPTION", "message": "bad level"}}))
    record = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert record["status"] in ("creation-refused", "creation-unknown")
    assert wx.load()[st["id"]]["status"] == "reserved"
    with pytest.raises(ss.SessionError, match="window exception refused"):
        service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    native.run_result = None
    fresh = approved()  # a new request, approved again
    again = service.handoff(checkpoint, quiesced=True, window_exception=fresh["id"])
    assert wx.load()[fresh["id"]]["status"] == "consumed" and wx.load()[fresh["id"]]["successor"] == again["successor"]


def test_replaying_a_consumed_exception_handoff_returns_the_existing_record(self_session_setup):
    """Codex/Bugbot on PR 1325: a retry after lost output used to be refused as 'nothing created'."""
    service, native, checkpoint = self_session_setup
    st = approved()
    first = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert wx.load()[st["id"]]["status"] == "consumed"
    created = native.created
    again = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert again == first and native.created == created
    assert wx.load()[st["id"]]["successor"] == first["successor"]


def test_replay_with_an_exception_the_existing_record_never_used_is_refused_and_leaves_it_unused(self_session_setup):
    service, native, checkpoint = self_session_setup
    plain = service.handoff(checkpoint, quiesced=True)  # launched without any exception
    other = approved()
    created = native.created
    with pytest.raises(ss.SessionError, match="not launched with this window exception"):
        service.handoff(checkpoint, quiesced=True, window_exception=other["id"])
    assert native.created == created and wx.load()[other["id"]]["status"] == "approved"
    assert service.handoff(checkpoint, quiesced=True) == plain


def test_a_refused_reserve_leaves_a_clean_refusal_not_a_stuck_creation_unknown(self_session_setup, monkeypatch):
    """Adversary low on PR 1325: reserve ran after the record was saved, so a failed reserve stranded the handoff."""
    service, native, checkpoint = self_session_setup
    st = approved()

    def boom(*a, **kw):
        raise wx.WindowExceptionError("ledger busy")

    real = wx.reserve
    monkeypatch.setattr(wx, "reserve", boom)
    with pytest.raises(ss.SessionError, match="window exception refused, nothing created: ledger busy"):
        service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert list(service.state.glob("handoff-*.json")) == []  # no record, so nothing stuck as creation-unknown
    assert native.created == 0 and wx.load()[st["id"]]["status"] == "approved"
    monkeypatch.setattr(wx, "reserve", real)
    ok = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])  # the very next try just works
    assert ok["status"] == "awaiting-ack" and wx.load()[st["id"]]["status"] == "consumed"


def test_reconcile_consumes_the_exception_of_a_recovered_successor(self_session_setup):
    """Codex/Bugbot on PR 1325: a timed-out launch that did create the successor left the exception `reserved` and the
    successor scored against the default ceiling."""
    service, native, checkpoint = self_session_setup
    st = approved()
    native.create_error = subprocess.TimeoutExpired("paseo", 30)
    record = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert record["status"] == "creation-unknown" and wx.load()[st["id"]]["status"] == "reserved"
    assert wx.exception_for_agent(SUCC) is None
    fixed = service.reconcile(Path(record["record"]))
    assert fixed["status"] == "awaiting-ack" and fixed["successor"] == SUCC
    done = wx.load()[st["id"]]
    assert done["status"] == "consumed" and done["successor"] == SUCC
    assert wx.exception_for_agent(SUCC)["window"] == 600_000
    assert "ledger_error" not in fixed["window_exception"]


def test_reconcile_retries_a_consume_that_failed_after_a_good_launch(self_session_setup, monkeypatch):
    service, native, checkpoint = self_session_setup
    st = approved()
    real = wx.consume

    def boom(*a, **kw):
        raise wx.WindowExceptionError("ledger busy")

    monkeypatch.setattr(wx, "consume", boom)
    record = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    assert record["status"] == "awaiting-ack" and "ledger busy" in record["window_exception"]["ledger_error"]
    assert wx.load()[st["id"]]["status"] == "reserved"
    monkeypatch.setattr(wx, "consume", real)
    healed = service.reconcile(Path(record["record"]))
    assert "ledger_error" not in healed["window_exception"]
    assert wx.load()[st["id"]]["status"] == "consumed" and wx.load()[st["id"]]["successor"] == record["successor"]
    assert service.reconcile(Path(record["record"]))["status"] == "awaiting-ack"  # idempotent once settled


def test_reserve_is_a_checked_transition_under_the_lock(ledger):
    st = approved()
    with pytest.raises(wx.WindowExceptionError, match="not the handing-off agent"):
        wx.reserve(st["id"], OTHER, "t")
    with pytest.raises(wx.WindowExceptionError, match="token"):
        wx.reserve(st["id"], PRED, "")
    assert wx.reserve(st["id"], PRED, "t1")["status"] == "reserved"
    with pytest.raises(wx.WindowExceptionError, match="reserved"):
        wx.reserve(st["id"], PRED, "t2")  # the second taker loses
    assert wx.consume(st["id"], SUCC, "t1")["status"] == "consumed"
    # a forged `reserved` line with the wrong digest or before approval changes nothing
    req = wx.request(PRED, 600_000, "r")
    with ledger.open("a") as f:
        f.write(json.dumps({"event": "reserved", "id": req["id"], "digest": "0" * 64, "token": "x"}) + "\n")
    assert wx.load()[req["id"]]["status"] == "requested"


# ---- the hook --------------------------------------------------------------------------------------------


@pytest.fixture()
def hook():
    spec = importlib.util.spec_from_file_location("nudge_wx_under_test", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("raw, window", [
    ("600000", 600_000), ("500k", 500_000), ("500K", 500_000), ("1M", 1_000_000), (" 1m ", 1_000_000),
    ("200", 100_000), ("99999", 100_000),  # below the 100k minimum: Claude Code uses 100k
    ("", None), ("0", None), ("auto", None), ("1.5M", None), ("-5", None), ("5 00", None), ("9" * 13, None),
    ("20000000", None), ("10000001", None), (None, None), (600000, None),
])
def test_env_window_reads_what_claude_code_reads(hook, raw, window):
    assert hook.env_window(raw) == window


def test_compaction_wall_honours_a_numeric_and_suffixed_env(hook, monkeypatch):
    settings = {"autoCompactWindow": 300_000}
    monkeypatch.setenv("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "600000")
    assert hook.compaction_wall(settings, "claude-sonnet-5-5") == 567_000
    monkeypatch.setenv("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "1M")
    assert hook.compaction_wall(settings, "claude-sonnet-5-5") == 967_000
    assert hook.compaction_wall(settings, "claude-haiku-5-5") == 167_000  # a model's own 200k window still caps it
    monkeypatch.setenv("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "junk")
    assert hook.compaction_wall(settings, "claude-sonnet-5-5") == 267_000  # unusable: settings, as Claude Code does
    monkeypatch.delenv("CLAUDE_CODE_AUTO_COMPACT_WINDOW")
    assert hook.compaction_wall(settings, "claude-sonnet-5-5") == 267_000  # default stays 300k without an exception


def test_launched_window_stands_in_for_another_sessions_env(hook, monkeypatch):
    settings = {"autoCompactWindow": 300_000}
    monkeypatch.setenv("CLAUDE_CODE_AUTO_COMPACT_WINDOW", "200000")
    assert hook.compaction_wall(settings, "m", launched_window=700_000) == 667_000
    assert hook.compaction_wall(settings, "m", launched_window="bad") == 167_000  # unusable value: the env as before


# ---- context-watch ---------------------------------------------------------------------------------------


def test_context_watch_scores_an_exception_agent_against_its_launch_window(tmp_path, ledger):
    box = Box(tmp_path)
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "excepted", SESS_A)
    box.transcript(SESS_A, [assistant(1000, 250000, 0)])
    env = {wx.STATE_ENV: str(ledger.parent)}
    base = json.loads(box.run("--json", env=env).stdout)[0]
    assert base["ceiling"] == 267000 and base["window_exception"] is None

    st = approved(agent=PRED, window=600_000)
    wx.reserve(st["id"], PRED, "tok")
    wx.consume(st["id"], ID_A, "tok")  # ID_A is the successor the handoff created
    row = json.loads(box.run("--json", env=env).stdout)[0]
    assert row["ceiling"] == 567000 and row["window_exception"] == st["id"]
    line = box.run(env=env).stdout.strip()
    assert "251k/567k" in line and f"window exception {st['id']}" in line


def test_context_watch_ignores_an_unapproved_or_unused_exception(tmp_path, ledger):
    box = Box(tmp_path)
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1000, 50000, 0)])
    wx.request(ID_A, 600_000, "never approved")
    approved(agent=PRED, window=600_000)  # approved but never consumed by a handoff
    row = json.loads(box.run("--json", env={wx.STATE_ENV: str(ledger.parent)}).stdout)[0]
    assert row["ceiling"] == 267000 and row["window_exception"] is None


def test_consume_needs_a_reservation_with_the_same_token():
    """Adversary note on PR 1325: consume and the ledger fold accepted a still-`approved` exception, with no token."""
    st = approved()
    with pytest.raises(wx.WindowExceptionError, match="not a reserved unused"):
        wx.consume(st["id"], SUCC, "tok")  # never reserved by any handoff
    assert wx.load()[st["id"]]["status"] == "approved"
    wx.reserve(st["id"], PRED, "tok")
    with pytest.raises(wx.WindowExceptionError, match="another handoff token"):
        wx.consume(st["id"], SUCC, "other")
    with pytest.raises(wx.WindowExceptionError, match="token is required"):
        wx.consume(st["id"], SUCC, "")
    assert wx.load()[st["id"]]["status"] == "reserved"
    assert wx.consume(st["id"], SUCC, "tok")["status"] == "consumed"


def test_a_forged_consumed_line_cannot_spend_an_approved_exception(ledger):
    st = approved()
    with ledger.open("a") as f:
        f.write(json.dumps({"event": "consumed", "id": st["id"], "successor": SUCC}) + "\n")
    assert wx.load()[st["id"]]["status"] == "approved"
    assert wx.exception_for_agent(SUCC) is None


def test_an_absurdly_nested_ledger_line_is_skipped_not_raised(ledger):
    st = approved()
    with ledger.open("a") as f:
        f.write("[" * 200_000 + "\n")
    assert wx.load()[st["id"]]["status"] == "approved"  # RecursionError used to escape every reader
    assert wx.exception_for_agent(SUCC) is None


def test_settle_fails_closed_on_any_ledger_error(self_session_setup, monkeypatch):
    """The settle step's docstring says it never raises: a forged or broken ledger must only set `ledger_error`."""
    service, native, checkpoint = self_session_setup
    st = approved()

    def boom(*a, **kw):
        raise wx.WindowExceptionError("ledger busy")

    real = wx.consume
    monkeypatch.setattr(wx, "consume", boom)
    record = service.handoff(checkpoint, quiesced=True, window_exception=st["id"])
    monkeypatch.setattr(wx, "consume", real)

    def explode(*a, **kw):
        raise RuntimeError("forged ledger line")

    monkeypatch.setattr(wx, "load", explode)
    record["window_exception"].pop("ledger_error", None)
    assert service._settle_window_exception(record) is True
    assert "forged ledger line" in record["window_exception"]["ledger_error"]


# ---- hardening guards ------------------------------------------------------------------------------------


@pytest.mark.parametrize("bad_home", [
    None, "", "   ", " /var/empty", "/var/empty ", "relative/home",
    "/var/a\x00b", "/var/a\x1bb", "/var/a\u202eb", "/var/a\ud800b", "/var/a\u2028b", "/var/a\u2029b",
    "~", "~/sub",
])
def test_safe_home_rejects_invalid_home_without_pwd_fallback(monkeypatch, bad_home):
    if bad_home is None:
        monkeypatch.setattr(wx.os, "environ", {})
    else:
        monkeypatch.setattr(wx.os, "environ", {"HOME": bad_home})
    with pytest.raises(wx.WindowExceptionError):
        wx._safe_home()
    with pytest.raises(wx.WindowExceptionError):
        wx._expand_user_path("~/wx-state")


@pytest.mark.parametrize("bad_path", [
    "", "   ", " /var/empty", "/var/empty ", "relative/wx",
    "/var/a\x00b", "/var/a\x1bb", "/var/a\u200bb", "/var/a\ud800b", "/var/a\u2028b", "/var/a\u2029b",
    "~other/wx", "~//wx", "~/\\wx",
])
def test_expand_user_path_and_state_dir_reject_unsafe_overrides(monkeypatch, bad_path):
    monkeypatch.setattr(wx.os, "environ", {wx.STATE_ENV: bad_path})
    with pytest.raises(wx.WindowExceptionError):
        wx._expand_user_path(bad_path)
    with pytest.raises(wx.WindowExceptionError):
        wx.state_dir()


def test_expand_user_path_accepts_strict_tilde_slash_when_home_is_valid(monkeypatch, tmp_path):
    home = tmp_path / "strict-home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv(wx.STATE_ENV, "~/wx-state")
    assert wx._safe_home() == home
    assert wx.state_dir() == home / "wx-state"


def test_locked_refuses_symlinked_ancestors_and_nonregular_lock(monkeypatch, tmp_path):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir)

    monkeypatch.setenv(wx.STATE_ENV, str(link_dir / "child"))
    with pytest.raises(wx.WindowExceptionError, match="symlink"):
        with wx._locked():
            pass
    assert not (real_dir / "child").exists()

    state = tmp_path / "wx-nonreg"
    state.mkdir()
    target = tmp_path / "target-lock"
    target.write_text("")
    (state / "ledger.lock").symlink_to(target)
    monkeypatch.setenv(wx.STATE_ENV, str(state))
    with pytest.raises(wx.WindowExceptionError, match="lock"):
        with wx._locked():
            pass

    (state / "ledger.lock").unlink()
    os.mkfifo(state / "ledger.lock")
    with pytest.raises(wx.WindowExceptionError, match="regular file"):
        with wx._locked():
            pass


def test_locked_unlocks_and_closes_fds_on_body_error(monkeypatch, tmp_path):
    state = tmp_path / "wx-unlock"
    monkeypatch.setenv(wx.STATE_ENV, str(state))
    flock_ops = []
    closed_fds = []
    real_flock = wx.fcntl.flock
    real_close = wx.os.close

    def track_flock(fd, op):
        flock_ops.append((fd, op))
        return real_flock(fd, op)

    def track_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    monkeypatch.setattr(wx.fcntl, "flock", track_flock)
    monkeypatch.setattr(wx.os, "close", track_close)
    with pytest.raises(RuntimeError, match="boom"):
        with wx._locked():
            raise RuntimeError("boom")
    assert [op for _, op in flock_ops] == [wx.fcntl.LOCK_EX, wx.fcntl.LOCK_UN]
    assert len(closed_fds) == 2


def test_events_refuses_symlink_and_fifo_and_handles_short_reads(monkeypatch, tmp_path):
    state = tmp_path / "wx-io"
    state.mkdir()
    target = tmp_path / "target.jsonl"
    target.write_text("")
    (state / "ledger.jsonl").symlink_to(target)
    monkeypatch.setenv(wx.STATE_ENV, str(state))
    with pytest.raises(wx.WindowExceptionError, match="unreadable"):
        wx._events()

    (state / "ledger.jsonl").unlink()
    os.mkfifo(state / "ledger.jsonl")
    with pytest.raises(wx.WindowExceptionError, match="regular file"):
        wx._events()

    (state / "ledger.jsonl").unlink()
    st = wx.request(PRED, 600_000, "short-read test")
    real_read = wx.os.read
    calls = 0

    def short_read(fd, n):
        nonlocal calls
        calls += 1
        return real_read(fd, min(n, 13))

    monkeypatch.setattr(wx.os, "read", short_read)
    assert wx.load()[st["id"]]["reason"] == "short-read test"
    assert calls > 1


def test_append_unlocked_handles_partial_writes_and_rejects_nan(monkeypatch, tmp_path):
    state = tmp_path / "wx-append"
    state.mkdir()
    monkeypatch.setenv(wx.STATE_ENV, str(state))
    real_write = wx.os.write
    real_fsync = wx.os.fsync
    writes = 0
    synced = []

    def partial_write(fd, data):
        nonlocal writes
        writes += 1
        return real_write(fd, data[:11])

    def track_fsync(fd):
        synced.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(wx.os, "write", partial_write)
    monkeypatch.setattr(wx.os, "fsync", track_fsync)
    wx._append_unlocked({"id": "wx-0123456789ab", "event": "note", "msg": "partial write test"})
    assert writes > 1 and len(synced) == 1
    assert oct((state / "ledger.jsonl").stat().st_mode & 0o777) == "0o600"
    assert json.loads((state / "ledger.jsonl").read_text())["msg"] == "partial write test"

    with pytest.raises(wx.WindowExceptionError, match="unserializable"):
        wx._append_unlocked({"id": "wx-0123456789ab", "bad": float("nan")})


@pytest.mark.parametrize("raw", [
    '{"a": NaN}',
    '{"a": Infinity}',
    '{"a": -Infinity}',
    '{"a": 1e999}',
    '{"a": 1, "a": 2}',
    '{"a": ' * 65 + "1" + "}" * 65,
    '{"a": "\\ud800"}',
    '{"\\ud800": 1}',
    '"\\ud800"',
    "[1, 2]",
    '"scalar"',
])
def test_loads_strict_json_rejects_malformed_and_dangerous_inputs(raw):
    with pytest.raises(ValueError):
        wx._loads_strict_json(raw)


def test_loads_strict_json_accepts_depth_64_and_surrogate_pair():
    nested = '{"a":' * 64 + "1" + "}" * 64
    assert isinstance(wx._loads_strict_json(nested), dict)
    assert wx._loads_strict_json('{"emoji": "\\ud83d\\ude00"}')["emoji"] == "😀"


def test_events_skips_strict_json_violations(ledger):
    st = wx.request(PRED, 600_000, "r")
    with ledger.open("a", encoding="utf-8") as f:
        for bad in (
            f'{{"event":"approved","id":"{st["id"]}","digest":"{st["digest"]}","n":NaN}}',
            f'{{"event":"approved","id":"{st["id"]}","digest":"{st["digest"]}","n":1e999}}',
            f'{{"event":"approved","id":"{st["id"]}","digest":"{st["digest"]}","digest":"{st["digest"]}"}}',
            f'{{"event":"approved","id":"{st["id"]}","digest":"{st["digest"]}","x":"\\ud800"}}',
            '{"a":' * 65 + "1" + "}" * 65,
            '"\\ud800"',
        ):
            f.write(bad + "\n")
    assert wx.load()[st["id"]]["status"] == "requested"


def test_confirm_with_operator_hardening(monkeypatch, tmp_path):
    fake = tmp_path / "sudo-ask"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setattr(wx, "SUDO_ASK", fake)

    for bad_timeout in (True, False, 0, -5, float("nan"), float("inf"), 10**400, 86400.1):
        monkeypatch.setattr(wx, "AUTH_TIMEOUT", bad_timeout)
        with pytest.raises(wx.WindowExceptionError, match="timeout"):
            wx.confirm_with_operator("hello")

    monkeypatch.setattr(wx, "AUTH_TIMEOUT", 30)
    with pytest.raises(wx.WindowExceptionError, match="forbidden"):
        wx.confirm_with_operator("bad\x00text")
    with pytest.raises(wx.WindowExceptionError, match="forbidden"):
        wx.confirm_with_operator("bad\x1b[31mtext")

    seen = {}

    def capture_run(argv, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(wx.subprocess, "run", capture_run)
    wx.confirm_with_operator("hello")
    assert seen["stdin"] is subprocess.DEVNULL
    assert seen["encoding"] == "utf-8" and seen["errors"] == "replace"

    for bad_rc in (False, True, None, "0", 0.0):
        monkeypatch.setattr(wx.subprocess, "run", lambda argv, rc=bad_rc, **kw: subprocess.CompletedProcess(argv, rc))
        with pytest.raises(wx.WindowExceptionError, match="invalid exit status"):
            wx.confirm_with_operator("hello")

    noisy_err = "\x1b]0;title\x07\x1b[31mhttps://alice:secret@example.com/api?token=abc#frag\u202e\n"
    monkeypatch.setattr(
        wx.subprocess,
        "run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, 1, stderr=noisy_err),
    )
    with pytest.raises(wx.WindowExceptionError) as exc_info:
        wx.confirm_with_operator("hello")
    msg = str(exc_info.value)
    assert "did not confirm" in msg
    assert "https://example.com/api" in msg
    for leaked in ("\x1b", "alice", "secret", "token=abc", "#frag", "\u202e"):
        assert leaked not in msg

    def raise_err(argv, **kw):
        raise ValueError(noisy_err)

    monkeypatch.setattr(wx.subprocess, "run", raise_err)
    with pytest.raises(wx.WindowExceptionError) as exc_info:
        wx.confirm_with_operator("hello")
    msg = str(exc_info.value)
    assert "ValueError" in msg and "https://example.com/api" in msg
    assert "secret" not in msg and "\x1b" not in msg


def test_numeric_and_unsafe_char_guards():
    for bad_win in (True, False, float("nan"), float("inf"), 10**400):
        with pytest.raises(wx.WindowExceptionError, match="window"):
            wx.check_window(bad_win)
    for bad_ttl in (True, False, float("nan"), float("inf"), 10**400, 59.0):
        with pytest.raises(wx.WindowExceptionError, match="ttl"):
            wx.request(PRED, 600_000, "r", ttl_s=bad_ttl)
    for bad_now in (True, False, float("nan"), float("inf"), 10**400, 1e20):
        with pytest.raises(wx.WindowExceptionError):
            wx.request(PRED, 600_000, "r", now=bad_now)
    for bad_reason in ("a\x00b", "a\x1bb", "a\u202eb", "a\ud800b", "a\u2028b", "a\u2029b", "a\nb"):
        with pytest.raises(wx.WindowExceptionError, match="reason"):
            wx.request(PRED, 600_000, bad_reason)

    st = approved()
    for bad_now in (True, float("nan"), float("inf"), 10**400):
        with pytest.raises(wx.WindowExceptionError):
            wx.approve(st["id"], confirm=lambda t: None, now=bad_now)
        with pytest.raises(wx.WindowExceptionError):
            wx.resolve_for_handoff(st["id"], PRED, now=bad_now)
        with pytest.raises(wx.WindowExceptionError):
            wx.reserve(st["id"], PRED, "tok", now=bad_now)
    for bad_tok in ("t\x00k", "t\x1bk", "t\u202ek", "t\ud800k", "t\u2028k", "t\u2029k"):
        with pytest.raises(wx.WindowExceptionError, match="token"):
            wx.reserve(st["id"], PRED, bad_tok)
        with pytest.raises(wx.WindowExceptionError, match="token"):
            wx.consume(st["id"], SUCC, bad_tok)
    for bad_id in (f"{st['id']}\x00", f"{st['id']}\u202e", f"{st['id']}\ud800"):
        with pytest.raises(wx.WindowExceptionError):
            wx.approve(bad_id, confirm=lambda t: None)
        with pytest.raises(wx.WindowExceptionError):
            wx.reserve(bad_id, PRED, "tok")
        with pytest.raises(wx.WindowExceptionError):
            wx.consume(bad_id, SUCC, "tok")
    for bad_agent in (f"{PRED}\x00", f"{PRED}\u202e", f"{SUCC}\ud800"):
        with pytest.raises(wx.WindowExceptionError):
            wx.request(bad_agent, 600_000, "r")
        with pytest.raises(wx.WindowExceptionError):
            wx.reserve(st["id"], bad_agent, "tok")
        with pytest.raises(wx.WindowExceptionError):
            wx.consume(st["id"], bad_agent, "tok")


def test_fold_skips_overflowing_epoch_and_unsafe_token(ledger):
    bad_exp = 10**400
    huge_req = {
        "event": "requested",
        "id": "wx-bbbbbbbbbbbb",
        "agent": PRED,
        "window": 600_000,
        "reason": "r",
        "expires_epoch": bad_exp,
        "digest": wx._digest(PRED, 600_000, "r", bad_exp),
    }
    assert wx.fold([huge_req]) == {}
    st = approved()
    unsafe_res = {"event": "reserved", "id": st["id"], "digest": st["digest"], "token": "bad\x00tok"}
    assert wx.fold([*wx._events(), unsafe_res])[st["id"]]["status"] == "approved"


@pytest.mark.parametrize("ttl_hours", ["nan", "inf", "-inf", "1e300", "1e400", "0", "-1"])
def test_cli_request_rejects_invalid_ttl_hours(monkeypatch, capsys, ttl_hours):
    monkeypatch.setenv("PASEO_AGENT_ID", PRED)
    assert wx.main(["request", "--window", "600000", "--reason", "r", f"--ttl-hours={ttl_hours}"]) == 1
    assert "ttl" in capsys.readouterr().err


def test_cli_sanitizes_show_id_and_handles_interrupt_and_overflow(monkeypatch, capsys):
    assert wx.main(["show", "\x1b[31mwx-bad"]) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and "wx-<12 hex>" in err

    def stop_load():
        raise KeyboardInterrupt()

    monkeypatch.setattr(wx, "load", stop_load)
    assert wx.main(["list"]) == 130
    assert "interrupted" in capsys.readouterr().err

    def boom_overflow():
        raise OverflowError("\x1b[31mhttps://u:p@example.com/x?a=1#b")

    monkeypatch.setattr(wx, "load", boom_overflow)
    assert wx.main(["list"]) == 1
    err = capsys.readouterr().err
    assert "OverflowError" in err and "https://example.com/x" in err
    assert "\x1b" not in err and "u:p" not in err and "a=1" not in err
