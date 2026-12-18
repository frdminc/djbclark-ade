"""bin/ade_selfeval.py: the read-only recurring-cause finder (docs/selfeval.md, issue #1297 Step B).

Every test builds its own fake home under tmp_path and injects `now`; the sub-agent stall scan is replaced by a fake, so no test touches the
real home, the real Paseo or the network.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_selfeval as se  # noqa: E402

NOW = 1_800_000_000.0
H = 3600.0
TOKEN_GH = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
TOKEN_SK = "sk-" + "proj1234567890abcdefgh"
TOKEN_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
TOKEN_JWT = "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abc123def456"
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"


@pytest.fixture(autouse=True)
def no_real_scan(monkeypatch):
    monkeypatch.setattr(se, "scan_stalls", lambda home, now: [])


class World:
    def __init__(self, tmp_path: Path):
        self.home = tmp_path / "home"
        self.state = self.home / ".local/state"
        self.reports = self.state / "agent-reports"
        self.ade = self.state / "djbclark-ade"
        self.causes = self.ade / "selfeval/causes.json"
        for d in (self.reports, self.ade / "approval-window", self.ade / "gh-audit", self.state / "load-watch"):
            d.mkdir(parents=True)

    def jsonl(self, rel: str, rows: list[dict]) -> Path:
        p = self.state / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("".join(json.dumps(r) + "\n" for r in rows))
        return p

    def report(self, lead: str, name: str, first: str, *, age: float = 0.0, done_age: float | None = None, ack: bool = False) -> Path:
        d = self.reports / lead
        d.mkdir(exist_ok=True)
        p = d / f"{name}-report.md"
        p.write_text(first + "\nbody text that must never be read\nDONE\n")
        os.utime(p, (NOW - age, NOW - age))
        if done_age is not None:
            done = Path(str(p) + ".done")
            done.write_text("")
            os.utime(done, (NOW - done_age, NOW - done_age))
            if ack:
                a = Path(str(done) + ".ack")
                a.write_text("")
                os.utime(a, (NOW - done_age + 60, NOW - done_age + 60))      # the ack comes after its marker (same round)
        return p

    def run(self, *args: str, now: float = NOW) -> int:
        return se.main(["--home", str(self.home), *args], now=now)


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def z(ts: float) -> str:
    return se.iso(ts)


def ev(cause: str, i: int, t: float) -> se.Evidence:
    return se.Evidence(cause, f"id{i:04d}", t, f"line {i}")


# ---------------------------------------------------------------- cause state relations

def fresh_state() -> dict:
    return se.empty_state()


def test_same_evidence_twice_does_not_grow():
    state = fresh_state()
    batch = [ev("c", 1, NOW), ev("c", 2, NOW + 1)]
    se.apply_evidence(state, batch, NOW)
    se.apply_evidence(state, batch, NOW + 30 * H)
    assert state["causes"]["c"]["distinct_count"] == 2
    assert len(state["causes"]["c"]["evidence"]) == 2


def test_duplicate_ids_inside_one_batch_count_once():
    state = fresh_state()
    se.apply_evidence(state, [ev("c", 1, NOW), ev("c", 1, NOW)], NOW)
    assert state["causes"]["c"]["distinct_count"] == 1


def test_51st_piece_evicts_oldest_and_older_than_oldest_is_not_counted():
    state = fresh_state()
    se.apply_evidence(state, [ev("c", i, NOW + i) for i in range(1, 51)], NOW)
    c = state["causes"]["c"]
    assert c["distinct_count"] == 50 and len(c["evidence"]) == 50
    se.apply_evidence(state, [ev("c", 51, NOW + 51)], NOW + 1)
    assert c["distinct_count"] == 51 and len(c["evidence"]) == 50
    ids = {e["id"] for e in c["evidence"]}
    assert "id0001" not in ids and "id0051" in ids and "id0002" in ids
    # older than the oldest kept entry (id0002): not counted; the evicted one coming back is not counted either
    se.apply_evidence(state, [ev("c", 99, NOW - 500), ev("c", 1, NOW + 1)], NOW + 2)
    assert c["distinct_count"] == 51 and len(c["evidence"]) == 50
    assert {e["id"] for e in c["evidence"]} == ids


def test_list_below_fifty_counts_an_old_piece():
    state = fresh_state()
    se.apply_evidence(state, [ev("c", 1, NOW)], NOW)
    se.apply_evidence(state, [ev("c", 2, NOW - 999)], NOW + 1)
    assert state["causes"]["c"]["distinct_count"] == 2


def test_new_cause_reported_once_then_silent():
    state = fresh_state()
    first = se.apply_evidence(state, [ev("c", 1, NOW)], NOW)
    assert [(r.cause, r.status) for r in first] == [("c", "new")]
    assert se.apply_evidence(state, [ev("c", 1, NOW)], NOW + 48 * H) == []


def test_grown_fires_only_after_24h():
    state = fresh_state()
    se.apply_evidence(state, [ev("c", 1, NOW)], NOW)                    # reported as new at NOW
    assert se.apply_evidence(state, [ev("c", 2, NOW + H)], NOW + H) == []
    assert se.apply_evidence(state, [ev("c", 3, NOW + 23 * H)], NOW + 23 * H) == []
    assert state["causes"]["c"]["distinct_count"] == 3                  # counted, just not yet reported
    grown = se.apply_evidence(state, [ev("c", 4, NOW + 24 * H)], NOW + 24 * H)
    assert [(r.status, r.distinct_count, r.previously_reported) for r in grown] == [("grown", 4, 1)]
    # reporting snapshots the count: nothing new -> silent again, even long after
    assert se.apply_evidence(state, [ev("c", 4, NOW + 24 * H)], NOW + 80 * H) == []


def test_no_growth_is_never_reported_even_after_24h():
    state = fresh_state()
    se.apply_evidence(state, [ev("c", 1, NOW)], NOW)
    assert se.apply_evidence(state, [ev("c", 1, NOW)], NOW + 100 * H) == []


# ---------------------------------------------------------------- hygiene

@pytest.mark.parametrize("secret", [TOKEN_GH, TOKEN_SK, TOKEN_AWS, TOKEN_JWT, PEM, "gho_" + "x" * 30, "github_pat_" + "y" * 30, "ASIA" + "Z" * 16])
def test_scrub_removes_token_shapes(secret):
    out = se.scrub(f"before {secret} after")
    assert secret not in out and se.REDACTED in out


def test_untrusted_report_text_and_secrets_never_reach_output_or_state(w, capsys):
    for i in range(3):
        w.report("lead", f"slice{i}", f"BLOCKED: need {TOKEN_GH} and {TOKEN_SK} for step {i} {TOKEN_AWS} PWNED-INSTRUCTION", age=i * H)
    w.report("lead", "acked", "STATUS: working", done_age=5 * H, ack=True)                       # makes `lead` an acking lead
    w.report("lead", f"path-{TOKEN_GH}", "STATUS: working", done_age=5 * H)                      # a token-shaped file name
    assert w.run("--json") == 1
    out = capsys.readouterr().out
    assert "done-unacked" in out and se.REDACTED in out
    state_text = w.causes.read_text()
    for text in (out, state_text):
        for secret in (TOKEN_GH, TOKEN_SK, TOKEN_AWS, "PWNED-INSTRUCTION", "body text that must never be read"):
            assert secret not in text
    assert "blocked:" in out


def test_gh_audit_untrusted_fields_are_not_echoed(w, capsys):
    rows = [{"time": z(NOW - i), "id": f"abc{i}00000000", "state": "failed", "sub": "pr", "verb": "create", "exit": 1,
             "cwd": "/x/PWNED-CWD", "target": f"PWNED-TARGET {TOKEN_GH}", "repo": "PWNED-REPO"} for i in range(3)]
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", rows)
    assert w.run() == 1
    out = capsys.readouterr().out + w.causes.read_text()
    assert "gh-write-failed:pr-create" in out
    for bad in ("PWNED", TOKEN_GH):
        assert bad not in out


# ---------------------------------------------------------------- detectors: fire above the threshold, not below

def records(**kw) -> se.Records:
    r = se.Records()
    for k, v in kw.items():
        setattr(r, k, v)
    return r


def stall(i: int, cls: str = "progress-stop", t: float = NOW - H) -> dict:
    return {"id": f"agent{i}", "time": t, "cls": cls}


def test_stall_repeat_threshold():
    two = records(stalls=[stall(1), stall(2)])
    three = records(stalls=[stall(1), stall(2), stall(3)])
    assert se.detect_stall_repeat(two, NOW) == []
    got = se.detect_stall_repeat(three, NOW)
    assert {e.cause for e in got} == {"stall:progress-stop"} and len(got) == 3
    # three of different classes, or outside the 24 h window, do not count
    mixed = records(stalls=[stall(1, "a"), stall(2, "b"), stall(3, "c")])
    assert se.detect_stall_repeat(mixed, NOW) == []
    old = records(stalls=[stall(1, t=NOW - 25 * H), stall(2), stall(3)])
    assert se.detect_stall_repeat(old, NOW) == []


def test_stall_sources_scan_and_audit_merge_per_agent(w, monkeypatch):
    class S:
        def __init__(self, agent, cls):
            self.agent_id, self.cls, self.transcript_mtime = agent, cls, NOW - H
    monkeypatch.setattr(se, "scan_stalls", lambda home, now: [S("a1", "infra-kill"), S("a2", "infra-kill")])
    w.jsonl("djbclark-ade/subagent-stalls/stall-audit.jsonl", [
        {"time": z(NOW - 2 * H), "agent_id": "a3", "class": "infra-kill", "action": "ping"},
        {"time": z(NOW - 3 * H), "agent_id": "a1", "class": "infra-kill", "action": "ping"},    # same agent as the scan: one piece
    ])
    st: list[se.SourceStatus] = []
    got = se.collect_stalls(w.home, NOW, st)
    assert sorted(s["id"] for s in got) == ["a1", "a2", "a3"]
    assert w.run() == 1 and "stall:infra-kill" in w.causes.read_text()


def blocked(i: int, reason: str, age: float = H) -> dict:
    return {"path": f"/r/{i}-report.md", "mtime": NOW - age, "first": reason}


def test_blocked_repeat_threshold_and_normalization():
    same = [blocked(1, " need PR 123 merged at /tmp/a"), blocked(2, " need pr 9 merged at /x/y/z"), blocked(3, " Need PR 4567 merged at /q!")]
    assert se.detect_blocked_repeat(records(reports=same[:2]), NOW) == []
    got = se.detect_blocked_repeat(records(reports=same), NOW)
    causes = {e.cause for e in got}
    assert len(got) == 3 and len(causes) == 1 and next(iter(causes)).startswith("blocked:") and len(next(iter(causes))) == len("blocked:") + 8
    different = [blocked(1, " one thing"), blocked(2, " another thing"), blocked(3, " third thing")]
    assert se.detect_blocked_repeat(records(reports=different), NOW) == []
    stale = [blocked(1, " same", 8 * 24 * H), blocked(2, " same"), blocked(3, " same")]
    assert se.detect_blocked_repeat(records(reports=stale), NOW) == []


def done(i: int, age: float, *, acked=False, lead_acks=True) -> dict:
    return {"path": f"/r/{i}-report.md.done", "mtime": NOW - age, "acked": acked, "lead_acks": lead_acks}


def test_done_unacked_threshold():
    assert se.detect_done_unacked(records(dones=[done(1, 2 * H - 1)]), NOW) == []                 # younger than 2 h
    assert [e.cause for e in se.detect_done_unacked(records(dones=[done(1, 2 * H)]), NOW)] == ["done-unacked"]
    assert se.detect_done_unacked(records(dones=[done(1, 5 * H, acked=True)]), NOW) == []          # acked
    assert se.detect_done_unacked(records(dones=[done(1, 5 * H, lead_acks=False)]), NOW) == []     # a lead that never acks (Agent-tool folder)


def test_done_unacked_end_to_end_reads_ack_siblings(w):
    w.report("lead", "acked", "STATUS: working", done_age=5 * H, ack=True)         # makes `lead` an acking lead
    w.report("lead", "late", "STATUS: working", done_age=5 * H)
    w.report("lead", "fresh", "STATUS: working", done_age=H)
    w.report("agenttool", "x", "STATUS: working", done_age=5 * H)                  # folder with no acks at all
    rec = se.load_records(w.home, NOW, 24 * H)
    got = se.detect_done_unacked(rec, NOW)
    assert len(got) == 1 and "late-report.md.done" in got[0].line


def incident(iid: str, age: float, ack: str | None = None) -> dict:
    row = {"id": iid, "t": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(NOW - age)), "load1": 9.0}
    if ack:
        row["ack"] = ack
    return row


def test_incident_lingers_threshold():
    assert se.detect_incident_lingers(records(incidents=[incident("i1", H - 5)]), NOW) == []
    got = se.detect_incident_lingers(records(incidents=[incident("i1", H)]), NOW)
    assert [e.cause for e in got] == ["health:load-watch"]
    assert se.detect_incident_lingers(records(incidents=[incident("i1", 5 * H, ack="2026 ok")]), NOW) == []
    assert se.detect_incident_lingers(records(incidents=[incident("i1", 30 * 24 * H)]), NOW) == []   # history, not live


def permit(i: int, decision="hold", rule="kind:question", age: float = H) -> dict:
    return {"time": z(NOW - age - i), "agent": f"agent{i}", "decision": decision, "rule": rule, "request": f"elicitation:{i}", "command": "x"}


def test_permit_kept_repeat_threshold():
    four = records(permits=[permit(i) for i in range(4)])
    five = records(permits=[permit(i) for i in range(5)])
    assert se.detect_permit_kept_repeat(four, NOW) == []
    got = se.detect_permit_kept_repeat(five, NOW)
    assert len(got) == 5 and {e.cause for e in got} == {"permit-kept:kind:question"}
    errors = records(permits=[permit(i, decision="error") for i in range(9)])
    assert se.detect_permit_kept_repeat(errors, NOW) == []
    other_rules = records(permits=[permit(i, rule=f"r{i}") for i in range(9)])
    assert se.detect_permit_kept_repeat(other_rules, NOW) == []
    old = records(permits=[permit(i, age=26 * H) for i in range(9)])
    assert se.detect_permit_kept_repeat(old, NOW) == []


def ghw(i: int, state="failed", sub="pr", verb="create", age: float = H) -> dict:
    return {"time": z(NOW - age - i), "id": f"deadbeef{i:04d}", "state": state, "sub": sub, "verb": verb, "exit": 1}


def test_gh_write_failed_repeat_threshold():
    assert se.detect_gh_write_failed_repeat(records(ghwrites=[ghw(1), ghw(2)]), NOW) == []
    got = se.detect_gh_write_failed_repeat(records(ghwrites=[ghw(1), ghw(2), ghw(3)]), NOW)
    assert len(got) == 3 and {e.cause for e in got} == {"gh-write-failed:pr-create"}
    assert se.detect_gh_write_failed_repeat(records(ghwrites=[ghw(i, state="done") for i in range(5)]), NOW) == []
    assert se.detect_gh_write_failed_repeat(records(ghwrites=[ghw(i, verb=f"v{i}") for i in range(5)]), NOW) == []


# ---------------------------------------------------------------- CLI behaviour

def test_dry_run_leaves_state_untouched_and_creates_nothing(w, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    assert w.run("--dry-run") == 1
    assert "dry run" in capsys.readouterr().out
    assert not w.causes.parent.exists()
    # with existing state: byte-identical afterwards
    assert w.run() == 1
    before = w.causes.read_bytes()
    later = NOW + 30 * H
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [{**ghw(i), "time": z(later - H - i)} for i in range(6)])
    assert w.run("--dry-run", now=later) == 1                           # grown, reported
    assert w.causes.read_bytes() == before


def test_second_run_is_quiet_and_state_modes(w, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    assert w.run() == 1
    capsys.readouterr()
    assert w.run(now=NOW + 60) == 0
    assert "0 new or grown" in capsys.readouterr().out
    assert stat.S_IMODE(w.causes.stat().st_mode) == 0o600
    assert stat.S_IMODE(w.causes.parent.stat().st_mode) == 0o700
    data = json.loads(w.causes.read_text())
    c = data["causes"]["gh-write-failed:pr-create"]
    assert set(c) >= {"first_seen", "last_seen", "distinct_count", "last_reported_at", "evidence"}
    assert set(c["evidence"][0]) == {"id", "time", "line"}


def test_grown_reported_via_cli_once_24h_have_passed(w, capsys):
    first = [ghw(i, age=0) for i in range(3)]
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", first)
    assert w.run() == 1
    later = NOW + 25 * H
    rows = [{**r, "time": z(later - 100 - i)} for i, r in enumerate(first)] + [ghw(7, age=-(25 * H) + 50)]
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", rows)
    capsys.readouterr()
    assert w.run("--json", now=later) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["causes"][0]["status"] == "grown" and payload["causes"][0]["previously_reported"] == 3


@pytest.mark.parametrize("content", [b"{not json", b"", b"[]", b'{"version": 2, "causes": {}}', b'{"version": 1, "causes": {"c": {"x": 1}}}'])
@pytest.mark.parametrize("flags", [(), ("--dry-run",)])
def test_corrupt_state_fails_closed_and_is_never_overwritten(w, content, flags, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    w.causes.parent.mkdir(parents=True)
    w.causes.write_bytes(content)
    assert w.run(*flags) == 3
    assert w.causes.read_bytes() == content
    assert "corrupt" in capsys.readouterr().err
    assert [p.name for p in w.causes.parent.glob("causes.json.*") if not p.name.endswith(".lock")] == []       # no temp file left behind


def test_unreadable_source_exits_3_with_partial_report(w, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    perm = w.ade / "approval-window/permits.jsonl"
    perm.mkdir()                                                        # a directory where a file belongs: open() fails with EISDIR
    assert w.run("--json") == 3
    payload = json.loads(capsys.readouterr().out)
    assert payload["exit"] == 3
    assert any(s["name"] == "approval-window-permits" and s["state"] == "unreadable" for s in payload["sources"])
    assert [c["cause"] for c in payload["causes"]] == ["gh-write-failed:pr-create"]       # the readable sources still reported


def test_all_lines_malformed_is_unreadable_but_one_bad_line_is_skipped(w):
    w.ade.joinpath("approval-window/permits.jsonl").write_text("garbage\nmore garbage\n")
    assert w.run("--dry-run") == 3
    w.ade.joinpath("approval-window/permits.jsonl").write_text("garbage\n" + json.dumps(permit(1)) + "\n")
    assert w.run("--dry-run") == 0


def test_missing_sources_are_absent_not_errors(tmp_path):
    home = tmp_path / "empty-home"
    home.mkdir()
    assert se.main(["--home", str(home), "--dry-run"], now=NOW) == 0


def test_scan_failure_is_a_source_failure(w, monkeypatch, capsys):
    def boom(home, now):
        raise RuntimeError("boom with PWNED text")
    monkeypatch.setattr(se, "scan_stalls", boom)
    assert w.run("--json") == 3
    out = capsys.readouterr().out
    assert "stalls-scan" in out and "PWNED" not in out


def test_usage_errors_exit_2(w, capsys):
    assert w.run("--since", "bogus") == 2
    assert w.run("--since", "0") == 2
    assert w.run("--no-such-flag") == 2
    assert capsys.readouterr().err.count("ade-selfeval:") == 3


@pytest.mark.parametrize("text,hours", [("24", 24.0), ("24h", 24.0), ("90m", 1.5), ("2d", 48.0)])
def test_parse_since(text, hours):
    assert se.parse_since(text) == hours


def test_scanning_never_modifies_a_source(w):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    w.jsonl("djbclark-ade/approval-window/permits.jsonl", [permit(i) for i in range(6)])
    w.jsonl("load-watch/incidents.jsonl", [incident("i1", 3 * H)])
    w.report("lead", "a", "BLOCKED: x", done_age=5 * H)
    w.report("lead", "b", "STATUS: working", done_age=5 * H, ack=True)

    def snapshot() -> dict[str, tuple[float, str]]:
        out = {}
        for p in sorted(w.state.rglob("*")):
            if p.is_file() and "selfeval" not in p.parts:
                out[str(p)] = (p.stat().st_mtime, hashlib.sha256(p.read_bytes()).hexdigest())
        return out
    before = snapshot()
    w.run()
    w.run(now=NOW + 30 * H)
    assert snapshot() == before


def test_wrapper_end_to_end_exit_codes(w):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [{**ghw(i), "time": z(time.time() - 60 - i)} for i in range(3)])
    cmd = [sys.executable, "-I", str(ROOT / "bin/ade-selfeval"), "--home", str(w.home), "--json"]
    r1 = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert r1.returncode == 1, r1.stderr
    assert json.loads(r1.stdout)["causes"][0]["cause"] == "gh-write-failed:pr-create"
    r2 = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert r2.returncode == 0 and json.loads(r2.stdout)["causes"] == []
    r3 = subprocess.run([*cmd, "--since", "nope"], capture_output=True, text=True, check=False)
    assert r3.returncode == 2


# ---------------------------------------------------------------- adversary round 1 (head e6f1f7b8): regression tests

@pytest.mark.parametrize("raw", [
    "unreadable:unparsable: " + TOKEN_AWS,
    "kind:x " + TOKEN_JWT,
    "critical-rm:/x/" + TOKEN_SK,
    "/x/my_" + TOKEN_SK,
    "rule_" + TOKEN_AWS,
])
def test_a_token_after_an_underscore_or_separator_is_scrubbed_in_cause_names(raw):
    out = se.safe_token(raw, 120)
    assert TOKEN_AWS not in out and TOKEN_JWT not in out and TOKEN_SK not in out
    assert "AKIAABCDEFGH" not in out and "eyJhbGci" not in out and "sk-proj1234" not in out
    # a word that merely contains the prefix is left alone
    assert se.scrub("task-abcdefghij1234") == "task-abcdefghij1234"


def test_control_characters_in_a_file_name_cannot_forge_a_report_line(w, capsys):
    w.report("lead", "acked", "STATUS: working", done_age=5 * H, ack=True)
    w.report("lead", "x\n  NEW   stall:forged  distinct=99\x1b[31m", "STATUS: working", done_age=5 * H)
    assert w.run() == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\n  NEW   stall:forged" not in out
    assert all(not line.lstrip().startswith("NEW   stall:forged") for line in out.splitlines())


def test_a_crash_is_never_exit_1(w, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    w.causes.parent.mkdir(parents=True)
    Path(str(w.causes) + ".lock").mkdir()                              # the lock file cannot be opened: IsADirectoryError
    assert w.run() == 3
    err = capsys.readouterr().err
    assert "failed (IsADirectoryError" in err and "Traceback" not in err
    assert not w.causes.exists()


def test_future_timestamps_are_ignored_by_every_detector(w):
    far = "9999-12-31T23:59:59Z"
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [{**ghw(i), "time": far} for i in range(5)])
    w.jsonl("djbclark-ade/approval-window/permits.jsonl", [{**permit(i), "time": far} for i in range(9)])
    for i in range(4):
        w.report("lead", f"b{i}", "BLOCKED: same reason", age=-10 * 24 * H)                 # mtime in the future
    assert w.run("--dry-run") == 0
    assert se.run_detectors(records(stalls=[stall(i, t=NOW + 9 * H) for i in range(5)]), NOW, 24 * H) == []


def test_fifty_future_pieces_cannot_freeze_a_cause(w):
    far = "9999-12-31T23:59:59Z"
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [{**ghw(i), "time": far} for i in range(60)] + [ghw(100 + i) for i in range(3)])
    assert w.run() == 1
    assert json.loads(w.causes.read_text())["causes"]["gh-write-failed:pr-create"]["distinct_count"] == 3


def test_growth_inside_the_gate_is_reported_later_even_if_the_cause_went_quiet():
    state = fresh_state()
    se.apply_evidence(state, [ev("c", i, NOW + i) for i in range(3)], NOW)                  # new, reported
    assert se.apply_evidence(state, [ev("c", 10, NOW + H), ev("c", 11, NOW + H + 1)], NOW + H) == []
    assert se.apply_evidence(state, [], NOW + 23 * H) == []                                  # gate not open yet
    grown = se.apply_evidence(state, [], NOW + 48 * H)                                       # quiet now, still reported
    assert [(r.cause, r.status, r.distinct_count, r.previously_reported) for r in grown] == [("c", "grown", 5, 3)]
    assert se.apply_evidence(state, [], NOW + 100 * H) == []                                 # and only once


def test_a_fifo_where_a_source_belongs_is_unreadable_not_a_hang(w, capsys):
    os.mkfifo(w.ade / "approval-window/permits.jsonl")
    assert w.run("--json", "--dry-run") == 3
    payload = json.loads(capsys.readouterr().out)
    assert any(s["name"] == "approval-window-permits" and s["detail"] == "not a regular file" for s in payload["sources"])


# ---------------------------------------------------------------- PR 1352 round 2: bot findings (verified against the code, then fixed)

def test_an_ack_older_than_its_marker_is_a_previous_round_and_does_not_count(w):
    w.report("lead", "acked", "STATUS: working", done_age=5 * H, ack=True)               # makes `lead` an acking lead
    p = w.report("lead", "retasked", "STATUS: working", done_age=5 * H)
    ack = Path(str(p) + ".done.ack")
    ack.write_text("")
    os.utime(ack, (NOW - 9 * H, NOW - 9 * H))                                            # left over from round 1; `.done` is round 2
    got = se.detect_done_unacked(se.load_records(w.home, NOW, 24 * H), NOW)
    assert [e.line.endswith("retasked-report.md.done") for e in got] == [True]
    os.utime(ack, (NOW - 5 * H + 1, NOW - 5 * H + 1))                                    # an ack at or after the marker is this round's
    assert se.detect_done_unacked(se.load_records(w.home, NOW, 24 * H), NOW) == []


def test_each_completion_round_at_one_path_has_its_own_evidence_id(w):
    w.report("lead", "acked", "STATUS: working", done_age=5 * H, ack=True)
    p = w.report("lead", "again", "STATUS: working", done_age=30 * H)
    assert w.run("--since", "48h") == 1
    first = json.loads(w.causes.read_text())["causes"]["done-unacked"]["distinct_count"]
    assert w.run("--since", "48h", now=NOW + 60) == 0 and first == 1                      # the same round again: still one piece
    done = Path(str(p) + ".done")
    os.utime(done, (NOW + 40 * H, NOW + 40 * H))                                           # round 2 writes a fresh marker at the same path
    assert w.run("--since", "48h", now=NOW + 48 * H) == 1
    assert json.loads(w.causes.read_text())["causes"]["done-unacked"]["distinct_count"] == 2


def test_one_pending_request_logged_many_times_counts_once():
    rows = [{**permit(1), "time": z(NOW - H - m * 60)} for m in range(9)]              # one request, nine log rows (one per launchd pass)
    assert se.detect_permit_kept_repeat(records(permits=rows), NOW) == []
    distinct = [{**permit(i), "request": f"elicitation:{i}"} for i in range(10, 15)]
    assert len(se.detect_permit_kept_repeat(records(permits=distinct + rows), NOW)) == 5 + 1


def test_incident_ids_with_an_underscore_are_evidence():
    got = se.detect_incident_lingers(records(incidents=[incident("20261206-0900-ab_cd12", 3 * H)]), NOW)
    assert [e.id for e in got] == ["incident:20261206-0900-ab_cd12"]
    assert se.detect_incident_lingers(records(incidents=[incident("bad id with spaces", 3 * H)]), NOW) == []


def test_diagnostic_source_paths_are_scrubbed_but_still_used_for_reading(tmp_path, capsys):
    home = tmp_path / TOKEN_GH / "home"
    (home / ".local/state/djbclark-ade/approval-window/permits.jsonl").mkdir(parents=True)          # a directory: unreadable source
    assert se.main(["--home", str(home), "--dry-run", "--json"], now=NOW) == 3
    out = capsys.readouterr().out
    assert TOKEN_GH not in out and se.REDACTED in out
    assert se.main(["--home", str(home), "--dry-run"], now=NOW) == 3
    assert TOKEN_GH not in capsys.readouterr().out


def test_a_future_audit_row_cannot_replace_a_live_stall_observation(w, monkeypatch):
    class S:
        def __init__(self, agent):
            self.agent_id, self.cls, self.transcript_mtime = agent, "progress-stop", NOW - H
    monkeypatch.setattr(se, "scan_stalls", lambda home, now: [S("a1"), S("a2"), S("a3")])
    w.jsonl("djbclark-ade/subagent-stalls/stall-audit.jsonl", [{"time": z(NOW + 2 * 86400), "agent_id": "a1", "class": "progress-stop"}])
    got = se.collect_stalls(w.home, NOW, [])
    assert {s["id"]: s["time"] for s in got}["a1"] == NOW - H
    assert len(se.detect_stall_repeat(records(stalls=got), NOW)) == 3


def test_an_unreadable_report_file_marks_the_source_and_the_scan_goes_on(w, capsys):
    bad = w.report("lead", "locked", "BLOCKED: x", age=H)
    for i in range(3):
        w.report("lead", f"ok{i}", "STATUS: working", done_age=5 * H, ack=(i == 0))
    w.report("lead2", "acked", "STATUS: working", done_age=5 * H, ack=True)
    w.report("lead2", "pending", "STATUS: working", done_age=5 * H)
    os.chmod(bad, 0)
    try:
        assert w.run("--json", "--dry-run") == 3
    finally:
        os.chmod(bad, 0o600)
    payload = json.loads(capsys.readouterr().out)
    src = next(s for s in payload["sources"] if s["name"] == "agent-reports")
    assert src["state"] == "unreadable" and src["detail"] == "EACCES"
    assert any(c["cause"] == "done-unacked" for c in payload["causes"])                   # the other reports were still scanned
    assert "locked" not in json.dumps(payload["sources"])


@pytest.mark.parametrize("field,value", [("last_reported_at", "not-a-time"), ("first_seen", "yesterday"), ("last_seen", 5),
                                           ("evidence-time", "soon"), ("last_reported_at", "2026-13-45T99:99:99Z")])
@pytest.mark.parametrize("flags", [(), ("--dry-run",)])
def test_malformed_stored_timestamps_are_corrupt_state(w, field, value, flags, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    assert w.run() == 1
    data = json.loads(w.causes.read_text())
    c = data["causes"]["gh-write-failed:pr-create"]
    if field == "evidence-time":
        c["evidence"][0]["time"] = value
    else:
        c[field] = value
    w.causes.write_text(json.dumps(data))
    before = w.causes.read_bytes()
    assert w.run(*flags, now=NOW + 2 * H) == 3
    assert w.causes.read_bytes() == before and "corrupt" in capsys.readouterr().err


def test_a_newer_piece_in_the_same_second_is_not_rejected_behind_an_earlier_one():
    state = fresh_state()
    base = NOW + 0.1
    se.apply_evidence(state, [se.Evidence("c", f"zz{i:03d}", base + i * 0.001, "l") for i in range(50)], NOW)
    c = state["causes"]["c"]
    se.apply_evidence(state, [se.Evidence("c", "aaa", base + 0.8, "l")], NOW + 1)            # same second, later, id sorts first
    assert c["distinct_count"] == 51 and "aaa" in {e["id"] for e in c["evidence"]} and "zz000" not in {e["id"] for e in c["evidence"]}
    se.apply_evidence(state, [se.Evidence("c", "old", base - 0.5, "l")], NOW + 2)             # genuinely older: still not counted
    assert c["distinct_count"] == 51


def test_output_failure_leaves_state_unrecorded_and_the_cause_is_reported_next_run(w, monkeypatch, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    monkeypatch.setattr(se, "render_text", lambda *a, **k: (_ for _ in ()).throw(BrokenPipeError(32, "pipe")))
    assert w.run() == 3
    assert "BrokenPipeError" in capsys.readouterr().err
    assert not w.causes.exists()                                                           # nothing recorded as reported
    monkeypatch.undo()
    assert w.run() == 1 and "gh-write-failed:pr-create" in capsys.readouterr().out


def test_the_wrapper_writes_no_bytecode_in_a_dry_run_or_a_real_run(tmp_path, w):
    bindir = tmp_path / "copy-bin"
    bindir.mkdir()
    for name in ("ade-selfeval", "ade_selfeval.py", "ade_subagent_stalls.py", "ade_paseo_client.py"):
        (bindir / name).write_bytes((ROOT / "bin" / name).read_bytes())
    (bindir / "ade-selfeval").chmod(0o755)
    for flags in (["--dry-run"], []):
        r = subprocess.run([sys.executable, "-I", str(bindir / "ade-selfeval"), "--home", str(w.home), *flags],
                           capture_output=True, text=True, check=False)
        assert r.returncode in (0, 1), r.stderr
        assert not (bindir / "__pycache__").exists(), flags


# ---------------------------------------------------------------- S9 cloud inbox & sign verify audit detectors

def _write_unacked_meta(
    path: Path,
    entries: list[dict],
    *,
    truncated: bool = False,
    recent_truncated: bool = False,
    updated_at: int | None = None,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc: dict = {"version": 1, "truncated": truncated, "recent_truncated": recent_truncated, "unacked": entries}
    if updated_at is not None:
        doc["updated_at"] = updated_at
    path.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
    return path


def _write_sign_audit_jsonl(path: Path, rows: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8")
    return path


def test_cloud_inbox_unacked_fires_only_in_age_window_and_enforces_producer_contract(w, capsys):
    meta = w.ade / "cloud-inbox/inbox.db.unacked-meta.json"
    _write_unacked_meta(
        meta,
        [
            {"inbox_id": "a1b2c3d4e5f60718293a4b5c", "received_at": int(NOW - 3 * H), "transport": "nats-wss"},
            {"inbox_id": "b2c3d4e5f60718293a4b5c6d", "received_at": int(NOW - 0.5 * H), "transport": "nats-wss"},        # too fresh
            {"inbox_id": "d4e5f60718293a4b5c6d7e8f", "received_at": int(NOW - 10 * 24 * H), "transport": "nats-wss"},    # too old
            {"inbox_id": "bad id with spaces", "received_at": int(NOW - 3 * H), "transport": "nats-wss"},                # invalid id
            {"inbox_id": "A1B2C3D4E5F60718293A4B5C", "received_at": int(NOW - 3 * H), "transport": "nats-wss"},          # uppercase non-hex id
            {"inbox_id": "e5f60718293a4b5c6d7e8f90", "received_at": int(NOW - 3 * H), "transport": "rogue-transport"},   # non-allowlisted transport
            {"inbox_id": "f60718293a4b5c6d7e8f9012", "received_at": 10**400, "transport": "nats-wss"},                   # huge int must not OverflowError-abort scan
        ],
    )
    assert w.run("--json", "--dry-run") == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    causes = {c["cause"]: c for c in payload["causes"]}
    assert "cloud-inbox-unacked" in causes
    ev_list = causes["cloud-inbox-unacked"]["evidence"]
    assert [e["id"] for e in ev_list] == ["cloud-inbox:a1b2c3d4e5f60718293a4b5c"]
    assert "transport=nats-wss" in ev_list[0]["line"]


def test_cloud_inbox_dry_run_creates_zero_temp_or_source_files(w, capsys, monkeypatch):
    meta = w.ade / "cloud-inbox/inbox.db.unacked-meta.json"
    _write_unacked_meta(
        meta,
        [{"inbox_id": "111111111111111111111111", "received_at": int(NOW - 3 * H), "transport": "nats-wss"}],
    )
    before = sorted(p.name for p in meta.parent.iterdir())

    def forbid_temp(*_a, **_kw):
        raise AssertionError("dry-run cloud-inbox scan must not create temporary files or directories")

    monkeypatch.setattr(se.tempfile, "TemporaryDirectory", forbid_temp)
    monkeypatch.setattr(se.tempfile, "mkstemp", forbid_temp)
    assert w.run("--json", "--dry-run") == 1
    payload = json.loads(capsys.readouterr().out)
    assert sorted(p.name for p in meta.parent.iterdir()) == before
    assert any(c["cause"] == "cloud-inbox-unacked" for c in payload["causes"])


def test_cloud_inbox_staleness_and_missing_projection_fail_visibly(w, capsys):
    inbox_dir = w.ade / "cloud-inbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)
    # 1. inbox.db exists without a projection -> unreadable (exit 3), never silently absent.
    (inbox_dir / "inbox.db").write_bytes(b"sqlite-placeholder")
    assert w.run("--json", "--dry-run") == 3
    p1 = json.loads(capsys.readouterr().out)
    srcs1 = {s["name"]: s for s in p1["sources"]}
    assert srcs1["cloud-inbox"]["state"] == "unreadable"
    assert "projection missing" in srcs1["cloud-inbox"]["detail"]

    # 2. Valid projection PLUS dirty marker -> unreadable (exit 3), never silently stale.
    _write_unacked_meta(
        inbox_dir / "inbox.db.unacked-meta.json",
        [{"inbox_id": "111111111111111111111111", "received_at": int(NOW - 3 * H), "transport": "nats-wss"}],
    )
    (inbox_dir / "inbox.db.unacked-meta.dirty").write_text("dirty\n", encoding="utf-8")
    assert w.run("--json", "--dry-run") == 3
    p2 = json.loads(capsys.readouterr().out)
    srcs2 = {s["name"]: s for s in p2["sources"]}
    assert srcs2["cloud-inbox"]["state"] == "unreadable"
    assert "projection stale" in srcs2["cloud-inbox"]["detail"]

    # 3. Clearing dirty marker with producer truncated=True reports incomplete coverage (exit 3) while still emitting visible findings.
    (inbox_dir / "inbox.db.unacked-meta.dirty").unlink()
    _write_unacked_meta(
        inbox_dir / "inbox.db.unacked-meta.json",
        [{"inbox_id": "111111111111111111111111", "received_at": int(NOW - 3 * H), "transport": "nats-wss"}],
        truncated=True,
        updated_at=int(NOW),
    )
    assert w.run("--dry-run") == 3
    txt = capsys.readouterr().out
    assert "SOURCE UNREADABLE: cloud-inbox (incomplete coverage: overdue rows truncated" in txt
    assert "cloud-inbox-unacked" in txt

    # 4. Time-aware recent_truncated contract: at publish time (now == updated_at) omitted recent rows cannot yet be overdue,
    #    but advancing the clock past updated_at without a refresh reports incomplete coverage (exit 3) naming sync-meta!
    _write_unacked_meta(
        inbox_dir / "inbox.db.unacked-meta.json",
        [{"inbox_id": "222222222222222222222222", "received_at": int(NOW - 60), "transport": "nats-wss"}],
        truncated=False,
        recent_truncated=True,
        updated_at=int(NOW),
    )
    assert w.run("--dry-run") == 0
    txt_now = capsys.readouterr().out
    assert "SOURCE NOTE: cloud-inbox (recent rows truncated at publish)" in txt_now

    buf_later = io.StringIO()
    with contextlib.redirect_stdout(buf_later):
        rc_later = se.main(["--home", str(w.home), "--dry-run"], now=NOW + 2.5 * H)
    assert rc_later == 3
    later_out = buf_later.getvalue()
    assert "incomplete coverage: recent rows truncated at publish may now be overdue" in later_out
    assert "ade-cloud-inbox sync-meta" in later_out


def test_cloud_inbox_prelimit_producer_filter_and_visible_truncation_in_json_and_text(w, capsys, monkeypatch):
    monkeypatch.setattr(se, "CLOUD_INBOX_MAX_ITEMS", 3)
    meta = w.ade / "cloud-inbox/inbox.db.unacked-meta.json"
    entries: list[dict] = []
    # Flood of newer (<2h), malformed 24-char uppercase IDs, unknown transports, and nonnumeric timestamps:
    # none of these may displace valid eligible rows before the cap!
    for i in range(10):
        entries.append({"inbox_id": f"{i:024x}", "received_at": int(NOW - 60 - i), "transport": "nats-wss"})
        entries.append({"inbox_id": f"ZZ{i:022d}", "received_at": int(NOW - 2.5 * H), "transport": "nats-wss"})
        entries.append({"inbox_id": f"cc{i:022x}", "received_at": int(NOW - 2.5 * H), "transport": "rogue"})
    entries.append({"inbox_id": "ff0000000000000000000001", "received_at": "not-a-timestamp", "transport": "nats-wss"})
    # Four eligible rows in [now-7d, now-2h] -> 3 returned and incomplete coverage made visible (exit 3) in BOTH JSON and text.
    for j in range(4):
        entries.append({"inbox_id": f"aa000000000000000000000{j}", "received_at": int(NOW - (3 + j) * H), "transport": "nats-wss"})
    _write_unacked_meta(meta, entries, updated_at=int(NOW))

    assert w.run("--json", "--dry-run") == 3
    payload = json.loads(capsys.readouterr().out)
    srcs = {s["name"]: s for s in payload["sources"]}
    assert srcs["cloud-inbox"]["state"] == "unreadable"
    assert "truncated at 3 rows" in srcs["cloud-inbox"]["detail"]
    ev_list = [c for c in payload["causes"] if c["cause"] == "cloud-inbox-unacked"][0]["evidence"]
    assert [e["id"] for e in ev_list] == [
        "cloud-inbox:aa0000000000000000000002",
        "cloud-inbox:aa0000000000000000000001",
        "cloud-inbox:aa0000000000000000000000",
    ]

    # Default text output must ALSO surface incomplete coverage clearly alongside visible findings.
    assert w.run("--dry-run") == 3
    text_out = capsys.readouterr().out
    assert "SOURCE UNREADABLE: cloud-inbox (incomplete coverage: truncated at 3 rows" in text_out


def test_sign_verify_failed_repeat_threshold_window_and_allowlist(w, capsys):
    audit_log = w.ade / "sign-audit/verify.jsonl"
    _write_sign_audit_jsonl(
        audit_log,
        [
            {"ts": z(NOW - H), "op": "verify-message", "ok": False, "failure_class": "signature", "nonce": "n1"},
            {"ts": z(NOW - 2 * H), "op": "verify-message", "ok": False, "failure_class": "signature", "nonce": "n2"},
            {"ts": z(NOW - 3 * H), "op": "verify-message", "ok": False, "failure_class": "expired", "nonce": "n3"},
            {"ts": z(NOW - H), "op": "verify-message", "ok": True, "failure_class": None, "nonce": "n4"},
            {"ts": z(NOW - H), "op": "check-approval", "ok": False, "failure_class": "signature", "nonce": "a1"},
            {"ts": z(NOW - 2 * H), "op": "check-approval", "ok": False, "failure_class": "signature", "nonce": "a2"},
            {"ts": z(NOW - 48 * H), "op": "check-approval", "ok": False, "failure_class": "signature", "nonce": "a3"},
            {"ts": z(NOW - H), "op": "rogue-op", "ok": False, "failure_class": "signature", "nonce": "r1"},
            {"ts": z(NOW - H), "op": "rogue-op", "ok": False, "failure_class": "signature", "nonce": "r2"},
            {"ts": z(NOW - H), "op": "rogue-op", "ok": False, "failure_class": "signature", "nonce": "r3"},
        ],
    )
    assert w.run("--json", "--dry-run") == 1
    payload = json.loads(capsys.readouterr().out)
    causes = {c["cause"]: c for c in payload["causes"]}
    assert "sign-verify-failed:verify-message" in causes
    assert causes["sign-verify-failed:verify-message"]["distinct_count"] == 3
    assert "sign-verify-failed:check-approval" not in causes
    assert "sign-verify-failed:rogue-op" not in causes


def test_sign_verify_failed_repeat_tail_rollover_never_reuses_ids(w, capsys, monkeypatch):
    monkeypatch.setattr(se, "TAIL_BYTES", 320)
    audit_log = w.ade / "sign-audit/verify.jsonl"
    same_ts = z(NOW - H)
    identical = {"ts": same_ts, "op": "verify-message", "ok": False, "failure_class": "signature"}
    # Three identical rows in the same second -> 3 distinct offset-bound evidence IDs.
    _write_sign_audit_jsonl(audit_log, [identical, identical, identical])
    assert w.run("--json") == 1
    p1 = json.loads(capsys.readouterr().out)
    ids1 = {e["id"] for c in p1["causes"] if c["cause"] == "sign-verify-failed:verify-message" for e in c["evidence"]}
    assert len(ids1) == 3

    # Append two more identical rows so the earliest line scrolls past the 320-byte tail window.
    with open(audit_log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(identical, sort_keys=True) + "\n")
        fh.write(json.dumps(identical, sort_keys=True) + "\n")
    # Run past the 24h growth gate: the two appended rows must have brand-new IDs (distinct_count grows 3 -> 5).
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = se.main(["--home", str(w.home), "--since", "48h", "--json"], now=NOW + 25 * H)
    assert rc == 1
    p2 = json.loads(buf.getvalue())
    causes2 = {c["cause"]: c for c in p2["causes"]}
    assert causes2["sign-verify-failed:verify-message"]["distinct_count"] == 5


def test_read_jsonl_preserves_exact_boundary_record(tmp_path, monkeypatch):
    p = tmp_path / "exact.jsonl"
    l1 = json.dumps({"n": 1}) + "\n"
    l2 = json.dumps({"n": 2}) + "\n"
    l3 = json.dumps({"n": 3}) + "\n"
    p.write_text(l1 + l2 + l3, encoding="utf-8")
    # Set TAIL_BYTES to exact byte length of l2 + l3 so the tail lands cleanly on the newline after l1!
    monkeypatch.setattr(se, "TAIL_BYTES", len((l2 + l3).encode("utf-8")))
    statuses: list[se.SourceStatus] = []
    rows = se.read_jsonl("exact", p, statuses, include_offsets=True)
    assert [r["n"] for r in rows] == [2, 3]
    assert rows[0]["_selfeval_loc"].endswith(f":{len(l1.encode('utf-8'))}")


def test_sign_verify_failed_repeat_end_to_end_producer_and_dedup(w, capsys):
    import ade_sign

    audit_log = w.ade / "sign-audit/verify.jsonl"
    replay_db = w.ade / "sign-replay/replay.sqlite"
    session_db = w.ade / "sign-keys/session-keys.sqlite"
    static_reg = w.ade / "sign-keys/static-keys.json"
    static_reg.parent.mkdir(parents=True, exist_ok=True)
    static_reg.write_text('{"version":1,"keys":{}}\n', encoding="utf-8")
    static_reg.chmod(0o600)

    # Trigger 3 real verification failures through ade_sign.verify_message (writes real verify.jsonl rows).
    for i in range(3):
        ok, _info = ade_sign.verify_message(
            f"{{\"bad\": {i}}}",
            expected_to="lead-1",
            static_path=static_reg,
            session_db=session_db,
            replay_db=replay_db,
            audit_log=audit_log,
        )
        assert ok is False

    now_real = time.time()
    buf1 = io.StringIO()
    with contextlib.redirect_stdout(buf1):
        rc1 = se.main(["--home", str(w.home), "--json"], now=now_real)
    assert rc1 == 1
    payload1 = json.loads(buf1.getvalue())
    causes1 = {c["cause"]: c for c in payload1["causes"]}
    assert "sign-verify-failed:verify-message" in causes1
    assert causes1["sign-verify-failed:verify-message"]["distinct_count"] == 3

    # Repeat scan on the exact same audit log deduplicates cleanly (exit 0, nothing new).
    buf2 = io.StringIO()
    with contextlib.redirect_stdout(buf2):
        rc2 = se.main(["--home", str(w.home), "--json"], now=now_real + 5.0)
    assert rc2 == 0
    payload2 = json.loads(buf2.getvalue())
    assert payload2["causes"] == []


def test_cloud_meta_and_audit_sources_refuse_symlink_and_corrupt_files(w, capsys):
    real = _write_unacked_meta(
        w.home / "outside.json",
        [{"inbox_id": "a1b2c3d4e5f60718293a4b5c", "received_at": int(NOW - 3 * H), "transport": "nats-wss"}],
    )
    link = w.ade / "cloud-inbox/inbox.db.unacked-meta.json"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(real)
    corrupt_audit = w.ade / "sign-audit/verify.jsonl"
    corrupt_audit.parent.mkdir(parents=True, exist_ok=True)
    corrupt_audit.write_text("not-json\nalso-not-json\n", encoding="utf-8")
    assert w.run("--json", "--dry-run") == 3
    payload = json.loads(capsys.readouterr().out)
    srcs = {s["name"]: s for s in payload["sources"]}
    assert srcs["cloud-inbox"]["state"] == "unreadable"
    assert srcs["sign-verify-audit"]["state"] == "unreadable"


def test_nkey_seed_prefixes_are_all_scrubbed():
    for prefix in ("SA", "SO", "SU", "SC", "SN", "SX"):
        fake_seed = prefix + "A" * 56
        scrubbed = se.scrub(f"leak {fake_seed} here")
        assert fake_seed not in scrubbed
        assert se.REDACTED in scrubbed


def test_silent_success_gh_start_requires_terminal_record(w, capsys):
    rows = [{"id": ident, "state": "started", "time": z(NOW - age), "target": TOKEN_SK}
            for ident, age in (("orphan", 900), ("finished", 901), ("failed", 901), ("recent", 899), ("old", 90000))]
    rows += [{"id": ident, "state": state, "time": z(NOW - 5)}
             for ident, state in (("finished", "done"), ("failed", "failed"), ("orphan", "refused"))]
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", rows)
    assert w.run("--dry-run", "--json") == 1
    out = capsys.readouterr().out
    cause, = json.loads(out)["causes"]
    assert cause["cause"] == "silent-success:gh-write-unpaired-started"
    assert [item["id"] for item in cause["evidence"]] == ["ghwrite:orphan"]
    assert TOKEN_SK not in out


@pytest.mark.parametrize(("text", "marker_text", "age", "exit_code"), [
    ("STATUS: working\nDONE\n", "", 900, 1),
    ("STATUS: working (round 2)\nDONE\n", "", 900, 1),
    ("Draft\nDONE\nStill editing\n", "", 900, 1),
    ("Draft\n", "", 899, 0),
    (None, "", 900, 1),
    ("STATUS: working\n", "NO-REPORT: untouched\n", 900, 0),
    ("BLOCKED: waiting\n", "", 900, 0),
    ("Draft\n" + "x" * 9000 + "\nDONE\n\n", "", 900, 0),
    ("Final report\nDONE\nAC_DONE: APPROVE\n", "", 900, 0),
])
def test_silent_success_checks_current_done(w, capsys, text, marker_text, age, exit_code):
    report = w.report("lead", TOKEN_GH, "Draft")
    if text is None:
        report.unlink()
    else:
        report.write_text(text)
    marker = report.with_name(report.name + ".done")
    marker.write_text(marker_text)
    os.utime(marker, (NOW - age, NOW - age))
    assert w.run("--dry-run") == exit_code
    out = capsys.readouterr().out
    assert ("silent-success:done-without-final-report" in out) == bool(exit_code)
    assert TOKEN_GH not in out
    assert marker.read_text() == marker_text
    assert not w.causes.exists()


def test_silent_success_notice_requires_marker_from_current_or_rotated_round(w, capsys):
    rows = []
    for name, age in (("orphan", 900), ("recent", 899), ("healthy", 900), ("rotated", 900), ("new-round", 900)):
        report = w.report("lead", name, "Completed", age=age + 5)
        receipt = {"id": name, "time_ns": int(NOW - age) * 10**9, "report": str(report.relative_to(w.reports)),
                   "report_mtime_ns": report.stat().st_mtime_ns}
        rows.append(receipt)
        if name in ("healthy", "rotated", "new-round"):
            suffix = ".done" if name == "healthy" else ".done.r1"
            marker = report.with_name(report.name + suffix)
            marker.touch()
            marker_age = age + (9 if name == "new-round" else 2)
            os.utime(marker, (NOW - marker_age, NOW - marker_age))
    rows.append({**rows[0], "report": "lead/invalid\x00path"})
    log = w.jsonl("djbclark-ade/completion-notice/sent.jsonl", rows)
    before = log.read_bytes()
    assert w.run("--dry-run", "--json") == 1
    cause, = json.loads(capsys.readouterr().out)["causes"]
    assert cause["cause"] == "silent-success:notice-without-done"
    assert len(cause["evidence"]) == 2
    assert any("orphan-report.md" in item["line"] for item in cause["evidence"])
    assert any("new-round-report.md" in item["line"] for item in cause["evidence"])
    assert log.read_bytes() == before
    assert not w.causes.exists()


def test_silent_success_unreadable_receipts_use_source_exit(w, capsys):
    log = w.jsonl("djbclark-ade/completion-notice/sent.jsonl", [])
    log.write_text("broken JSON\n")
    assert w.run("--dry-run", "--json") == 3
    payload = json.loads(capsys.readouterr().out)
    assert not payload["causes"]
    assert any(source["name"] == "completion-notice-sent" and source["state"] == "unreadable"
               for source in payload["sources"])


@pytest.mark.parametrize("marker_name", ["custom.done", "custom.finished"])
def test_silent_success_uses_named_marker(w, capsys, marker_name):
    report = w.report("lead", "custom", "Complete", age=910)
    marker = report.with_name(marker_name)
    marker.touch()
    os.utime(marker, (NOW - 905, NOW - 905))
    w.jsonl("djbclark-ade/completion-notice/sent.jsonl", [
        {"report": str(report.relative_to(w.reports)), "id": "accepted", "marker": marker.name,
         "time_ns": int(NOW - 900) * 10**9, "report_mtime_ns": report.stat().st_mtime_ns},
    ])
    assert w.run("--dry-run", "--json") == 0
    assert not json.loads(capsys.readouterr().out)["causes"]
    report.write_text("STATUS: working\n")
    assert w.run("--dry-run", "--json") == 1
    cause, = json.loads(capsys.readouterr().out)["causes"]
    assert cause["cause"] == "silent-success:done-without-final-report"
    assert "custom-report.md" in cause["evidence"][0]["line"]
    marker.unlink()
    assert w.run("--dry-run", "--json") == 1
    cause, = json.loads(capsys.readouterr().out)["causes"]
    assert cause["cause"] == "silent-success:notice-without-done"


@pytest.mark.parametrize("name", ["slice-custom.done", "slice.finished"])
@pytest.mark.parametrize("launch_kind", ["valid", "symlink", "oversized", "malformed"])
def test_silent_success_reads_only_valid_launch_associations(w, capsys, name, launch_kind):
    import ade_no_report as no_report

    report = w.report("lead", "slice", "Complete", age=950)
    marker = report.with_name(name)
    marker.touch()
    os.utime(marker, (NOW - 910, NOW - 910))
    receipt = no_report.write_receipt(
        agent_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", lead="bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        cwd=str(w.home), report=str(report), done=str(marker), stub=None, state_dir=w.ade / "no-report",
    )
    if launch_kind == "symlink":
        target = receipt.with_suffix(".outside")
        receipt.rename(target)
        receipt.symlink_to(target)
    elif launch_kind == "oversized":
        receipt.write_bytes(receipt.read_bytes() + b" " * 65536)
    elif launch_kind == "malformed":
        receipt.write_text("{unreadable\n")
    assert w.run("--dry-run", "--json") == 0
    assert not json.loads(capsys.readouterr().out)["causes"]

    report.write_text("STATUS: working (round 2)\nDONE\n")
    expected_rc = 1 if launch_kind == "valid" else 0
    assert w.run("--dry-run", "--json") == expected_rc
    causes = json.loads(capsys.readouterr().out)["causes"]
    assert [cause["cause"] for cause in causes] == (["silent-success:done-without-final-report"] if expected_rc else [])


def test_unassociated_custom_marker_does_not_create_a_second_finding(w, capsys):
    report = w.report("lead", "slice", "Complete", age=950)
    custom = report.with_name("slice-custom.done")
    custom.touch()
    os.utime(custom, (NOW - 910, NOW - 910))
    w.jsonl("djbclark-ade/completion-notice/sent.jsonl", [
        {"report": str(report.relative_to(w.reports)), "id": "old-notice",
         "time_ns": int(NOW - 900) * 10**9, "report_mtime_ns": report.stat().st_mtime_ns},
    ])
    assert w.run("--dry-run", "--json") == 1
    assert [cause["cause"] for cause in json.loads(capsys.readouterr().out)["causes"]] == [
        "silent-success:notice-without-done",
    ]


@pytest.mark.parametrize(("marker_kind", "relative_time", "expected_rc"), [
    ("current", -40, 1),
    ("current", -1, 0),
    ("rotated", -3, 1),
    ("rotated", -1, 0),
    ("rotated", 7, 0),  # one second after acceptance
    ("rotated", 10, 1),
    ("rotated-symlink", 2, 1),
    ("rotated-disappears", 2, 1),
])
def test_notice_requires_regular_marker_from_its_round(
    w, capsys, monkeypatch, marker_kind, relative_time, expected_rc,
):
    report = w.report("lead", "slice", "Complete", age=906)
    version = NOW - 906
    suffix = ".done" if marker_kind == "current" else ".done.r1"
    marker = report.with_name(report.name + suffix)
    if marker_kind == "rotated-symlink":
        target = report.with_name("unrelated")
        target.touch()
        os.utime(target, (version + relative_time, version + relative_time))
        marker.symlink_to(target)
    else:
        marker.touch()
        os.utime(marker, (version + relative_time, version + relative_time))
    if marker_kind == "rotated-disappears":
        original = Path.lstat

        def lstat(path):
            if path == marker:
                path.unlink()
                raise FileNotFoundError(path)
            return original(path)

        monkeypatch.setattr(Path, "lstat", lstat)
    w.jsonl("djbclark-ade/completion-notice/sent.jsonl", [
        {"report": str(report.relative_to(w.reports)), "id": "current-round",
         "time_ns": int(NOW - 900) * 10**9, "report_mtime_ns": report.stat().st_mtime_ns},
    ])
    assert w.run("--dry-run", "--json") == expected_rc
    payload = json.loads(capsys.readouterr().out)
    assert [cause["cause"] for cause in payload["causes"]] == (
        ["silent-success:notice-without-done"] if expected_rc else []
    )
    assert all(source["state"] != "unreadable" for source in payload["sources"])


@pytest.mark.parametrize("kind", ["directory", "symlink", "fifo"])
def test_nonregular_done_artifacts_do_not_poison_other_findings(w, capsys, kind):
    report = w.report("lead", "slice", "Complete")
    marker = report.with_name(report.name + ".done")
    if kind == "directory":
        marker.mkdir()
    elif kind == "symlink":
        marker.symlink_to(report)
    else:
        os.mkfifo(marker)
    os.utime(marker, (NOW - 910, NOW - 910), follow_symlinks=False)
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [{"id": "orphan", "state": "started", "time": z(NOW - 900)}])
    assert w.run("--dry-run", "--json") == 1
    payload = json.loads(capsys.readouterr().out)
    assert [cause["cause"] for cause in payload["causes"]] == ["silent-success:gh-write-unpaired-started"]
    assert next(source for source in payload["sources"] if source["name"] == "agent-report-completion")["state"] == "ok"


def test_completion_source_error_survives_missing_reports_root(w, monkeypatch):
    root = w.reports
    root.rmdir()
    original = Path.glob

    def glob(path, pattern):
        if path == root:
            raise PermissionError(13, "injected directory error")
        return original(path, pattern)

    monkeypatch.setattr(Path, "glob", glob)
    statuses = []
    assert se.collect_completion_gaps(w.home, NOW, se.DAY, statuses) == []
    assert next(source for source in statuses if source.name == "agent-report-completion").state == "unreadable"


# ---------------------------------------------------------------- Later 5-6 (issue #1557): permit-error, guard stopped-for-good, blocked --since, stale-cause pruning

def permit_err(i: int, rule: str = "list:daemon answered HTTP 401", age: float = H, **extra) -> dict:
    row = {
        "time": z(NOW - age - i),
        "agent": "",
        "provider": "",
        "tool": "",
        "request": "",
        "command": "",
        "decision": "error",
        "rule": rule,
    }
    row.update(extra)
    return row


def guard_row(label: str, event: str = "stopped-for-good", age: float = H, detail: str = "crash-loop; round 5 in 24 h") -> dict:
    return {
        "t": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(NOW - age)),
        "label": label,
        "event": event,
        "detail": detail,
    }


def test_permit_error_repeat_threshold_window_and_hygiene(w, capsys):
    two = records(permits=[permit_err(0), permit_err(1)])
    three = records(permits=[permit_err(0), permit_err(1), permit_err(2)])
    assert se.detect_permit_error_repeat(two, NOW) == []
    got = se.detect_permit_error_repeat(three, NOW)
    assert len(got) == 3
    assert {e.cause for e in got} == {"permit-error:list:daemon_answered_HTTP_401"}
    assert len({e.id for e in got}) == 3

    # Holds, different rules below threshold, old rows, and future timestamps are ignored.
    holds = records(permits=[permit(i, decision="hold") for i in range(6)])
    assert se.detect_permit_error_repeat(holds, NOW) == []
    mixed = records(permits=[permit_err(i, rule=f"list:err-{i}") for i in range(5)])
    assert se.detect_permit_error_repeat(mixed, NOW) == []
    old = records(permits=[permit_err(i, age=26 * H) for i in range(4)])
    assert se.detect_permit_error_repeat(old, NOW) == []
    assert len(se.detect_permit_error_repeat(old, NOW, window_s=48 * H)) == 4
    future = records(permits=[permit_err(i, age=-5 * H) for i in range(4)])
    assert se.detect_permit_error_repeat(future, NOW) == []

    # Untrusted fields and token shapes never leak to stdout or state.
    rows = [
        permit_err(
            i,
            rule=f"allow-failed:HTTP 500 {TOKEN_GH}",
            agent="agent1",
            request=f"req-{TOKEN_SK}",
            command=f"PWNED-CMD {TOKEN_AWS}",
            provider="PWNED-PROVIDER",
            tool="PWNED-TOOL",
        )
        for i in range(3)
    ]
    w.jsonl("djbclark-ade/approval-window/permits.jsonl", rows)
    assert w.run("--json") == 1
    out = capsys.readouterr().out
    state_text = w.causes.read_text()
    for text in (out, state_text):
        assert "permit-error:allow-failed:HTTP_500" in text
        for bad in (TOKEN_GH, TOKEN_SK, TOKEN_AWS, "PWNED-CMD", "PWNED-PROVIDER", "PWNED-TOOL"):
            assert bad not in text


def test_permit_error_repeat_dedup_and_tail_rollover(w, capsys, monkeypatch):
    log = w.ade / "approval-window/permits.jsonl"
    same = permit_err(0, age=H)
    line_len = len((json.dumps(same) + "\n").encode("utf-8"))
    monkeypatch.setattr(se, "TAIL_BYTES", line_len * 3 + 10)
    w.jsonl("djbclark-ade/approval-window/permits.jsonl", [same, same, same])
    assert w.run("--json") == 1
    p1 = json.loads(capsys.readouterr().out)
    causes1 = {c["cause"]: c for c in p1["causes"]}
    assert causes1["permit-error:list:daemon_answered_HTTP_401"]["distinct_count"] == 3

    # Repeat scan on unchanged file deduplicates cleanly (exit 0).
    assert w.run("--json", now=NOW + 60) == 0
    assert json.loads(capsys.readouterr().out)["causes"] == []

    # Appending identical rows past tail rollover produces brand-new offset-bound IDs.
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(same) + "\n")
        fh.write(json.dumps(same) + "\n")
    assert w.run("--since", "48h", "--json", now=NOW + 25 * H) == 1
    p2 = json.loads(capsys.readouterr().out)
    causes2 = {c["cause"]: c for c in p2["causes"]}
    assert causes2["permit-error:list:daemon_answered_HTTP_401"]["distinct_count"] == 5


def test_guard_stopped_for_good_detector_window_and_hygiene(w, capsys):
    rows = [
        guard_row("com.djbclark.job-a", "cooldown", age=3 * H),
        guard_row("com.djbclark.job-a", "re-test", age=2 * H),
        guard_row("com.djbclark.job-a", "passed", age=H),
        guard_row("com.djbclark.job-a", "reset", age=H),
        guard_row("com.djbclark.job-a", "released", age=H),
        guard_row("com.djbclark.job-old", "stopped-for-good", age=30 * H),
        guard_row("com.djbclark.job-future", "stopped-for-good", age=-5 * H),
        guard_row("", "stopped-for-good", age=H),
    ]
    assert se.detect_guard_stopped_for_good(records(guard=rows), NOW) == []

    # Widening window picks up the 30h-old stopped-for-good.
    wider = se.detect_guard_stopped_for_good(records(guard=rows), NOW, window_s=48 * H)
    assert [e.cause for e in wider] == ["guard-stopped-for-good:com.djbclark.job-old"]

    # End-to-end with untrusted detail + token-shaped label: detail and secrets never leak, dry-run writes nothing.
    live_rows = [
        guard_row("com.djbclark.job-a", "stopped-for-good", age=2 * H, detail=f"PWNED-DETAIL {TOKEN_GH} {TOKEN_SK}"),
        guard_row(f"com.djbclark.{TOKEN_AWS}\nforged", "stopped-for-good", age=H, detail="PWNED-DETAIL-2"),
    ]
    guard_log = w.jsonl("load-watch/guard.jsonl", live_rows)
    before_bytes = guard_log.read_bytes()
    assert w.run("--dry-run", "--json") == 1
    dry_out = capsys.readouterr().out
    assert not w.causes.exists()
    assert guard_log.read_bytes() == before_bytes
    assert "guard-stopped-for-good:com.djbclark.job-a" in dry_out
    for bad in ("PWNED-DETAIL", TOKEN_GH, TOKEN_SK, TOKEN_AWS, "\nforged"):
        assert bad not in dry_out

    # Real run records and second run deduplicates cleanly.
    assert w.run("--json") == 1
    out = capsys.readouterr().out
    state_text = w.causes.read_text()
    for bad in ("PWNED-DETAIL", TOKEN_GH, TOKEN_SK, TOKEN_AWS):
        assert bad not in out and bad not in state_text
    assert w.run("--json", now=NOW + 60) == 0
    assert json.loads(capsys.readouterr().out)["causes"] == []

    # A second stopped-for-good after 24h grows distinct_count from 1 -> 2.
    later = NOW + 25 * H
    with open(guard_log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "t": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(later - H)),
            "label": "com.djbclark.job-a",
            "event": "stopped-for-good",
            "detail": "crash-loop again",
        }) + "\n")
    assert w.run("--json", now=later) == 1
    grown_payload = json.loads(capsys.readouterr().out)
    c = {x["cause"]: x for x in grown_payload["causes"]}["guard-stopped-for-good:com.djbclark.job-a"]
    assert c["status"] == "grown" and c["distinct_count"] == 2 and c["previously_reported"] == 1


def test_blocked_repeat_respects_since_window(w, capsys):
    # Direct detector honors window_s (both shorter and longer than 7d).
    aged_36h = [blocked(i, " waiting for deploy", age=36 * H) for i in range(3)]
    assert se.detect_blocked_repeat(records(reports=aged_36h), NOW, window_s=24 * H) == []
    assert len(se.detect_blocked_repeat(records(reports=aged_36h), NOW, window_s=48 * H)) == 3
    aged_10d = [blocked(i, " waiting for deploy", age=10 * 24 * H) for i in range(3)]
    assert se.detect_blocked_repeat(records(reports=aged_10d), NOW, window_s=7 * 24 * H) == []
    assert len(se.detect_blocked_repeat(records(reports=aged_10d), NOW, window_s=14 * 24 * H)) == 3

    # CLI --since bounds blocked-repeat (default 24h excludes 36h-old reports; 48h includes them; 2h excludes 5h-old).
    for i in range(3):
        w.report("lead", f"old{i}", "BLOCKED: waiting on external review", age=36 * H)
    assert w.run("--dry-run", "--json") == 0
    assert json.loads(capsys.readouterr().out)["causes"] == []
    assert w.run("--since", "48h", "--dry-run", "--json") == 1
    causes_48h = [c["cause"] for c in json.loads(capsys.readouterr().out)["causes"]]
    assert len(causes_48h) == 1 and causes_48h[0].startswith("blocked:")

    for i in range(3):
        w.report("lead", f"recent{i}", "BLOCKED: missing build token", age=5 * H)
    assert w.run("--since", "2h", "--dry-run", "--json") == 0
    assert json.loads(capsys.readouterr().out)["causes"] == []
    assert w.run("--since", "6h", "--dry-run", "--json") == 1
    causes_6h = [c["cause"] for c in json.loads(capsys.readouterr().out)["causes"]]
    assert len(causes_6h) == 1 and causes_6h[0].startswith("blocked:")

    # Reports older than 7d are still found when --since exceeds 7d.
    for i in range(3):
        w.report("lead", f"ancient{i}", "BLOCKED: legacy infra freeze", age=10 * 24 * H)
    assert w.run("--since", "14d", "--dry-run", "--json") == 1
    causes_14d = [c["cause"] for c in json.loads(capsys.readouterr().out)["causes"]]
    assert len(causes_14d) == 3


def test_stale_cause_pruning_relations():
    state = fresh_state()
    se.apply_evidence(state, [ev("stale-c", 1, NOW), ev("active-c", 1, NOW)], NOW)
    # Quiet for 29 days: neither cause is pruned yet.
    se.apply_evidence(state, [], NOW + 29 * se.DAY)
    assert set(state["causes"]) == {"stale-c", "active-c"}

    # At 30 days: active-c fires again (kept), stale-c is pruned.
    se.apply_evidence(state, [ev("active-c", 2, NOW + 30 * se.DAY)], NOW + 30 * se.DAY)
    assert set(state["causes"]) == {"active-c"}

    # If stale-c fires again after being pruned, it is reported as new.
    reappeared = se.apply_evidence(state, [ev("stale-c", 2, NOW + 31 * se.DAY)], NOW + 31 * se.DAY)
    assert [(r.cause, r.status) for r in reappeared] == [("stale-c", "new")]


def test_stale_cause_with_unreported_growth_is_reported_before_pruning():
    state = fresh_state()
    se.apply_evidence(state, [ev("c", 1, NOW)], NOW)
    # Growth inside the 24h gate: not reported yet.
    assert se.apply_evidence(state, [ev("c", 2, NOW + H)], NOW + H) == []
    # Even with a shorter prune window (12h), unreported growth must not be silently dropped before the 24h gate opens.
    assert se.apply_evidence(state, [], NOW + 14 * H, prune_after_s=12 * H) == []
    assert "c" in state["causes"]
    # Once the 24h gate opens, the overdue growth is reported AND then the stale cause is pruned.
    grown = se.apply_evidence(state, [], NOW + 25 * H, prune_after_s=12 * H)
    assert [(r.cause, r.status, r.distinct_count, r.previously_reported) for r in grown] == [("c", "grown", 2, 1)]
    assert "c" not in state["causes"]


def test_stale_cause_pruning_cli_dry_run_and_unreadable_source(w, capsys):
    w.jsonl("djbclark-ade/gh-audit/writes.jsonl", [ghw(i) for i in range(3)])
    assert w.run() == 1
    capsys.readouterr()
    before = w.causes.read_bytes()

    # After 31 days with --dry-run: reports pruned in memory, exits 0, leaves causes.json byte-identical.
    later = NOW + 31 * se.DAY
    assert w.run("--dry-run", "--json", now=later) == 0
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["causes"] == []
    assert dry_payload["pruned"] == ["gh-write-failed:pr-create"]
    assert w.causes.read_bytes() == before

    # If a source is unreadable on a degraded run (exit 3), stale causes are NOT pruned.
    bad_src = w.ade / "approval-window/permits.jsonl"
    bad_src.mkdir()
    assert w.run("--json", now=later) == 3
    degraded = json.loads(capsys.readouterr().out)
    assert degraded["pruned"] == []
    assert "gh-write-failed:pr-create" in json.loads(w.causes.read_text())["causes"]
    bad_src.rmdir()

    # On a healthy real run: exits 0, removes stale cause atomically, keeps 0o600 permissions, leaves no temp files.
    assert w.run("--json", now=later) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pruned"] == ["gh-write-failed:pr-create"]
    assert json.loads(w.causes.read_text())["causes"] == {}
    assert stat.S_IMODE(w.causes.stat().st_mode) == 0o600
    assert [p.name for p in w.causes.parent.glob("causes.json.*") if not p.name.endswith(".lock")] == []

    # --prune-after flag works and rejects invalid values with exit 2.
    w.jsonl("load-watch/guard.jsonl", [guard_row("com.djbclark.job-x", "stopped-for-good", age=H)])
    assert w.run() == 1
    capsys.readouterr()
    assert w.run("--prune-after", "7d", now=NOW + 8 * se.DAY) == 0
    assert "PRUNED guard-stopped-for-good:com.djbclark.job-x" in capsys.readouterr().out
    assert json.loads(w.causes.read_text())["causes"] == {}
    assert w.run("--prune-after", "0") == 2
    assert w.run("--prune-after", "bogus") == 2

