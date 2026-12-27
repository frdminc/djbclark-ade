"""bin/ref and bin/ref-append: global base-36 counter, issued.log, refusal."""
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(argv, env, stdin=None):
    return subprocess.run(argv, cwd=ROOT, env=env, input=stdin, capture_output=True,
                          text=True, timeout=30)


def env_with(refs_dir):
    e = dict(os.environ, REFS_DIR=str(refs_dir), PASEO_AGENT_ID="test-agent")
    e["PATH"] = str(ROOT / "bin") + os.pathsep + e["PATH"]
    return e


def test_ref_issues_sequential_ids_and_log(tmp_path):
    d = tmp_path / "refs"
    e = env_with(d)
    r1 = run(["ref", "Chief of Staff"], e)
    assert r1.returncode == 0 and r1.stdout.strip().startswith("Ref: CHIEFOFSTAFF-1 "), r1.stdout + r1.stderr
    r2 = run(["ref", "CHIEF"], e)
    assert r2.stdout.strip().startswith("Ref: CHIEF-2 ")
    lines = (d / "issued.log").read_text().splitlines()
    assert lines[0].startswith("1\tCHIEFOFSTAFF\t") and lines[0].endswith("\ttest-agent")
    assert lines[1].startswith("2\tCHIEF\t")
    assert (d / "GLOBAL.count").read_text().strip() == "2"


def test_ref_append_appends_then_refuses_double(tmp_path):
    d = tmp_path / "refs"
    e = env_with(d)
    r = run(["ref-append", "TESTBOT"], e, stdin="hello\n")
    assert r.returncode == 0
    assert "Ref: TESTBOT-1 " in r.stdout, r.stdout
    r2 = run(["ref-append", "TESTBOT"], e, stdin=r.stdout)
    assert r2.returncode == 2 and "already ends with a Ref line" in r2.stderr


def test_ref_lookup_prints_bot_time_and_agent(tmp_path):
    e = env_with(tmp_path / "refs")
    run(["ref", "CLAUDE"], e)
    run(["ref", "ADE"], e)
    for query in ("CLAUDE-1", "claude-1", "1", "Ref: CLAUDE-1"):
        r = run(["ref", "lookup", query], e)
        assert r.returncode == 0, (query, r.stderr)
        out = r.stdout.splitlines()
        assert out[0] == "Ref: CLAUDE-1" and out[1] == "bot: CLAUDE"
        assert out[2].startswith("issued: 20") and out[3] == "agent: test-agent"
    assert run(["ref", "lookup", "2"], e).stdout.splitlines()[1] == "bot: ADE"


def test_ref_lookup_accepts_a_stamped_query_and_pins_the_stamp_format(tmp_path):
    import re

    d = tmp_path / "refs"
    e = env_with(d)
    r1 = run(["ref", "ADE"], e)
    stamped = r1.stdout.strip()
    assert re.fullmatch(r"Ref: ADE-[0-9a-z]+ \d{4}-\d{2}-\d{2}_\d{2}:\d{2}:\d{2}", stamped), stamped
    r = run(["ref", "lookup", stamped], e)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines()[0] == "Ref: ADE-1"
    lines = (d / "issued.log").read_text().splitlines()
    assert re.fullmatch(r"1\tADE\t\d{4}-\d{2}-\d{2}_\d{2}:\d{2}:\d{2}\ttest-agent", lines[0]), lines[0]


def test_ref_lookup_exit_1_when_never_issued_or_wrong_bot(tmp_path):
    d = tmp_path / "refs"
    e = env_with(d)
    run(["ref", "CLAUDE"], e)
    r = run(["ref", "lookup", "zz"], e)
    assert r.returncode == 1 and "never issued" in r.stderr and r.stdout == ""
    r = run(["ref", "lookup", "ADE-1"], e)
    assert r.returncode == 1 and "issued to CLAUDE, not ADE" in r.stderr
    assert run(["ref", "lookup", "82118f5 x"], e).returncode == 2  # not an id at all
    assert run(["ref", "lookup"], e).returncode != 0


def test_ref_lookup_is_read_only_and_survives_a_missing_dir(tmp_path):
    d = tmp_path / "never-created"
    r = run(["ref", "lookup", "1"], env_with(d))
    assert r.returncode == 1 and not d.exists()
    # an old 2-column log line and the counter are left alone
    d2 = tmp_path / "old"
    d2.mkdir()
    (d2 / "issued.log").write_text("7\tOLDBOT\n")
    before = sorted(p.name for p in d2.iterdir())
    r = run(["ref", "lookup", "OLDBOT-7"], env_with(d2))
    assert r.returncode == 0 and "unknown" in r.stdout and "none recorded" in r.stdout
    assert sorted(p.name for p in d2.iterdir()) == before


def test_ref_lookup_word_is_reserved_in_any_case_and_a_fifo_log_does_not_hang(tmp_path):
    d = tmp_path / "refs"
    d.mkdir()
    os.mkfifo(d / "issued.log")
    e = env_with(d)
    assert run(["ref", "LOOKUP", "1"], e).returncode == 1  # the subcommand, not a bot called LOOKUP
    assert not (d / "GLOBAL.count").exists()


def test_ref_skip_id_advances_counter_without_recording_excluded_id(tmp_path):
    d = tmp_path / "refs"
    e = env_with(d)
    r = run(["ref", "--skip-id", "1", "CLAUDE"], e)
    assert r.returncode == 0 and r.stdout.strip().startswith("Ref: CLAUDE-2 "), r.stdout + r.stderr
    assert (d / "GLOBAL.count").read_text().strip() == "2"
    assert run(["ref", "lookup", "CLAUDE-1"], e).returncode == 1
    assert run(["ref", "lookup", "CLAUDE-2"], e).returncode == 0
    # Multiple/bot-prefixed --skip-id forms skip consecutively without issuing skipped IDs.
    r2 = run(["ref", "--skip-id", "CLAUDE-3", "--skip-id=4", "CLAUDE"], e)
    assert r2.returncode == 0 and r2.stdout.strip().startswith("Ref: CLAUDE-5 ")
    assert run(["ref", "lookup", "3"], e).returncode == 1
    assert run(["ref", "lookup", "4"], e).returncode == 1
    assert run(["ref", "lookup", "CLAUDE-5"], e).returncode == 0
    # Rejects malformed --skip-id and --skip-id with lookup.
    assert run(["ref", "--skip-id", "bad id!", "CLAUDE"], e).returncode != 0
    assert run(["ref", "--skip-id", "1", "lookup", "2"], e).returncode != 0


def test_ref_optional_turn_column_and_adopted_binding_row(tmp_path):
    d = tmp_path / "refs"
    e = env_with(d)
    # 1. --turn writes 5th column and ref lookup prints turn:
    r1 = run(["ref", "--turn", "turn-abc-123", "CLAUDE"], e)
    assert r1.returncode == 0 and r1.stdout.strip().startswith("Ref: CLAUDE-1 ")
    lines = (d / "issued.log").read_text().splitlines()
    cols = lines[0].split("\t")
    assert len(cols) == 5 and cols[0] == "1" and cols[1] == "CLAUDE" and cols[3] == "test-agent" and cols[4] == "turn-abc-123"
    lk1 = run(["ref", "lookup", "CLAUDE-1"], e)
    assert lk1.returncode == 0 and "turn: turn-abc-123" in lk1.stdout

    # 2. REF_TURN_ID env var also writes 5th column (sanitizing control chars).
    e_turn = dict(e, REF_TURN_ID="turn\twith\nws")
    r2 = run(["ref", "CODEX"], e_turn)
    assert r2.returncode == 0 and r2.stdout.strip().startswith("Ref: CODEX-2 ")
    lk2 = run(["ref", "lookup", "2"], e)
    assert lk2.returncode == 0 and "turn: turn with ws" in lk2.stdout

    # 3. 4-column row followed by Better Paseo adopted-ref 5-column binding row preserves ts and merges turn.
    r3 = run(["ref", "ADE"], e)
    assert r3.returncode == 0 and r3.stdout.strip().startswith("Ref: ADE-3 ")
    orig_lines = (d / "issued.log").read_text().splitlines()
    assert len(orig_lines[2].split("\t")) == 4
    with (d / "issued.log").open("a") as fh:
        fh.write("3\tADE\t2026-12-01T22:00:00-05:00\ttest-agent\tturn-adopted-9\n")
    lk3 = run(["ref", "lookup", "ADE-3"], e)
    assert lk3.returncode == 0 and "turn: turn-adopted-9" in lk3.stdout
    assert orig_lines[2].split("\t")[2] in lk3.stdout

    # 4. --turn is rejected with lookup.
    assert run(["ref", "--turn", "t1", "lookup", "1"], e).returncode != 0
