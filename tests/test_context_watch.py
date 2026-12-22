"""bin/context-watch (2026-10-28): per running Claude Code agent, tokens used vs the real compaction ceiling.
Every test runs the real script as a subprocess against a scratch HOME, a scratch PASEO_HOME and a fake
`paseo` on CONTEXT_WATCH_PASEO; the host's real transcripts, settings and daemon are never read."""
import glob
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "bin" / "context-watch"
ID_A = "aaaaaaaa-1111-4111-8111-111111111111"
ID_B = "bbbbbbbb-2222-4222-8222-222222222222"
ID_C = "cccccccc-3333-4333-8333-333333333333"
SESS_A = "5e5a0000-0000-4000-8000-00000000000a"
SESS_B = "5e5b0000-0000-4000-8000-00000000000b"


def assistant(inp, cache_read=0, cache_create=0, sidechain=False):
    return json.dumps({
        "type": "assistant", "isSidechain": sidechain,
        "message": {"model": "claude-sonnet-5-5", "usage": {
            "input_tokens": inp, "cache_read_input_tokens": cache_read,
            "cache_creation_input_tokens": cache_create, "output_tokens": 9}}})


class Box:
    def __init__(self, tmp_path):
        self.home = tmp_path / "home"
        (self.home / ".claude" / "projects").mkdir(parents=True)
        self.paseo_home = self.home / ".paseo"
        self.ls = []  # what the fake `paseo ls --json` prints
        self.ls_fails = False
        self.provider_models = {}  # provider -> list[dict] for `paseo provider models <provider> --json`
        self.fake = tmp_path / "paseo"

    def settings(self, **kw):
        (self.home / ".claude" / "settings.json").write_text(json.dumps(kw))

    def transcript(self, session, lines, project="-Users-x-src-proj", age=0, raw=None):
        d = self.home / ".claude" / "projects" / project
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"{session}.jsonl"
        p.write_text(raw if raw is not None else "\n".join(lines) + "\n")
        if age:
            t = time.time() - age
            os.utime(p, (t, t))
        return p

    def agent(self, agent_id, title, session, provider="claude/claude-sonnet-5-5", state=True):
        self.ls.append({"id": agent_id, "shortId": agent_id[:7], "name": title, "provider": provider,
                        "status": "running", "cwd": "~/src/proj"})
        if state:
            d = self.paseo_home / "agents" / "Users-x-src-proj"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{agent_id}.json").write_text(json.dumps({
                "id": agent_id, "provider": provider.split("/")[0], "cwd": "/Users/x/src/proj",
                "title": title, "persistence": {"sessionId": session}}))

    def run(self, *args, env=None, input=""):
        body = f"#!/bin/sh\necho \"$@\" > '{self.fake.parent / 'argv.txt'}'\ncat > '{self.fake.parent / 'stdin.txt'}'\n"
        cases = "\n".join(
            f"  '{prov}') cat <<'EOF'\n{json.dumps(models)}\nEOF\n    exit 0 ;;"
            for prov, models in self.provider_models.items()
        )
        body += (
            "if [ \"$1\" = 'provider' ] && [ \"$2\" = 'models' ]; then\n"
            + (f"  case \"$3\" in\n{cases}\n  esac\n" if cases else "")
            + "  exit 1\nfi\n"
        )
        if self.ls_fails:
            body += "echo 'daemon down' >&2\nexit 1\n"
        else:
            body += f"cat <<'EOF'\n{json.dumps(self.ls)}\nEOF\n"
        self.fake.write_text(body)
        self.fake.chmod(0o755)
        e = {k: v for k, v in os.environ.items() if not k.startswith(("PASEO", "CONTEXT_WATCH", "CLAUDE"))}
        e.update(HOME=str(self.home), PASEO_HOME=str(self.paseo_home), CONTEXT_WATCH_PASEO=str(self.fake))
        e.update(env or {})
        return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True, env=e,
                              timeout=30, input=input)


@pytest.fixture()
def box(tmp_path):
    return Box(tmp_path)


def two_agents(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "small one", SESS_A)
    box.agent(ID_B, "big one", SESS_B)
    # Sum of the three fields; the newest NON-sidechain block wins over a newer sidechain one.
    box.transcript(SESS_A, [assistant(1000, 50000, 9000), assistant(10, 90000, 3990),
                            assistant(1, 266000, 500, sidechain=True)])
    box.transcript(SESS_B, [assistant(5, 100000, 1000), assistant(14000, 200000, 0)])


def test_lines_sorted_fullest_first_with_wall_distance(box):
    two_agents(box)
    r = box.run()
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == [
        "bbbbbbbb big one 214k/267k (80%) boundary · wall in 53k · paseo~21%",
        "aaaaaaaa small one 94k/267k (35%) ok · wall in 173k · paseo~9%",
    ]


def test_json_is_a_list_of_records_sorted_the_same_way(box):
    two_agents(box)
    r = box.run("--json")
    assert r.returncode == 0, r.stderr
    rows = json.loads(r.stdout)
    assert [x["id"] for x in rows] == [ID_B, ID_A]
    top = rows[0]
    assert (top["short_id"], top["title"], top["tokens"], top["ceiling"], top["headroom"], top["pct"]) == (
        "bbbbbbbb", "big one", 214000, 267000, 53000, 80.1)
    assert top["status"] == "ok" and top["session"] == SESS_B and top["source"] == "paseo"
    assert (top["nudge_band"], top["paseo_window"], top["paseo_pct"]) == ("boundary", 1_000_000, 21.4)
    assert top["nudge_level"] is None and top["nudge_growth"] is None


def test_ceiling_follows_autocompactwindow_minus_33k(box):
    box.settings(autoCompactWindow=100000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1000, 50000, 0)])
    assert box.run().stdout.splitlines() == ["aaaaaaaa x 51k/67k (76%) ok · wall in 16k · paseo~5%"]


def test_without_settings_falls_back_to_the_model_window(box):
    box.agent(ID_A, "x", SESS_A)  # no settings.json at all
    box.transcript(SESS_A, [assistant(1000, 50000, 0)])
    # nothing known: the hook's 300k fallback window - 33k (the readout used to guess 200k, 2026-11-21)
    assert json.loads(box.run("--json").stdout)[0]["ceiling"] == 267000
    box.settings()  # readable settings with no window and no [1m] model: the same fallback
    assert json.loads(box.run("--json").stdout)[0]["ceiling"] == 267000
    box.settings(model="opus[1m]")
    assert json.loads(box.run("--json").stdout)[0]["ceiling"] == 967000


def test_past_the_wall_reads_as_such(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 270000, 0)])
    assert box.run().stdout.splitlines() == [
        "aaaaaaaa x 270k/267k (101%) wall · wall passed by 3k · paseo~27%"]


def test_min_pct_hides_the_emptier_agents_and_unknown_ones(box):
    two_agents(box)
    box.agent(ID_C, "gone", "no-such-session")
    r = box.run("--min-pct", "50")
    assert r.returncode == 0
    assert r.stdout.splitlines() == [
        "bbbbbbbb big one 214k/267k (80%) boundary · wall in 53k · paseo~21%"]


def test_unreadable_transcript_prints_question_mark_and_exits_0(box):
    two_agents(box)
    box.agent(ID_C, "gone", "dead0000-0000-4000-8000-00000000000d")
    box.transcript("cafe0000-0000-4000-8000-00000000000c", [], raw="not json\n\x00\xff garbage\n")
    box.agent("dddddddd-4444-4444-8444-444444444444", "garbled", "cafe0000-0000-4000-8000-00000000000c")
    r = box.run()
    assert r.returncode == 0
    lines = r.stdout.splitlines()
    assert lines[:2] == [
        "bbbbbbbb big one 214k/267k (80%) boundary · wall in 53k · paseo~21%",
        "aaaaaaaa small one 94k/267k (35%) ok · wall in 173k · paseo~9%",
    ]
    assert sorted(lines[2:]) == ["cccccccc gone ?", "dddddddd garbled ?"]
    rows = {x["id"]: x for x in json.loads(box.run("--json").stdout)}
    assert rows[ID_C]["status"] == "no-transcript" and rows[ID_C]["tokens"] is None


def test_agent_without_a_state_file_is_unknown_not_guessed(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A, state=False)
    box.transcript(SESS_A, [assistant(1, 100000, 0)])  # a newest-in-project guess would find this
    assert box.run().stdout.splitlines() == ["aaaaaaaa x ?"]


def test_unsupported_provider_gets_an_unknown_row(box):
    two_agents(box)
    box.agent(ID_C, "codex one", SESS_A, provider="codex/gpt-6.1-sol")
    rows = json.loads(box.run("--json").stdout)
    assert [row["id"] for row in rows] == [ID_B, ID_A, ID_C]
    assert rows[-1]["size"] == "unknown"
    assert rows[-1]["reason"] == "unsupported-provider:codex"
    assert rows[-1]["tokens"] is None


def pi_usage(entry, parent, tokens):
    return {"type": "message", "id": entry, "parentId": parent, "message": {
        "role": "assistant", "usage": {"input": 1, "output": 1, "totalTokens": tokens},
    }}


def pi_transcript(box, session, start, records, *, cwd="/Users/x/src/proj", suffix=""):
    directory = box.home / ".pi/agent/sessions/--Users-x-src-proj--"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{start}_{session}.jsonl"
    header = {"type": "session", "cwd": cwd, "id": session, "timestamp": start}
    path.write_text("".join(json.dumps(row) + "\n" for row in [header, *records]) + suffix)
    return path


def test_pi_prefers_native_link_and_its_latest_active_usage(box):
    box.agent(ID_A, "Pi seat", SESS_A, provider="pi/clinepass-t-e/cline-pass/deepseek-v4.1-flash-1017")
    box.ls[-1].update(createdAt="2026-12-13T14:00:00Z", LastUsage={"InputTokens": 7_000_000})
    path = pi_transcript(box, SESS_A, "2026-12-10T14:00:00Z", [
        pi_usage("original", None, 200_000),
        pi_usage("latest", "original", 474_211),
        pi_usage("abandoned", "original", 999_000),
        {"type": "message", "id": "tool", "parentId": "latest",
         "message": {"role": "toolResult", "content": "x" * 70_000}},
    ], suffix='{"type":"mess')
    pi_transcript(box, SESS_B, "2026-12-13T14:00:00Z", [pi_usage("other", None, 700_000)])
    state_file = next((box.paseo_home / "agents").glob(f"*/{ID_A}.json"))
    state = json.loads(state_file.read_text())
    state["persistence"]["nativeHandle"] = str(path)
    state_file.write_text(json.dumps(state))
    box.agent(ID_B, "Claude seat", SESS_B)
    (row,) = json.loads(box.run("--source", "pi", "--json").stdout)
    assert row["id"] == ID_A
    assert row["session"] == SESS_A
    assert row["transcript_match"] == "native-handle"
    assert row["status"] == "ok"
    assert row["size"] == "known" and row["reason"] is None
    assert row["tokens"] == 474_211
    assert row["ceiling"] == 1_048_576 and row["pct"] == 45.2
    assert row["headroom"] == 574_365


def test_pi_cwd_join_prefers_closest_start_and_breaks_ties_by_mtime(box):
    box.agent(ID_A, "Pi seat", None, provider="pi/private/team/model", state=False)
    box.ls[-1].update(cwd="/Users/x/src/proj", createdAt="2026-12-13T14:00:00+00:00")
    older = pi_transcript(box, SESS_A, "2026-12-13T13:59:55Z", [pi_usage("a", None, 500_000)])
    newer = pi_transcript(box, SESS_B, "2026-12-13T14:00:05Z", [pi_usage("b", None, 474_211)])
    other_session = "edac0000-0000-4000-8000-00000000000d"
    distant = pi_transcript(box, other_session, "2026-12-13T14:00:10Z", [pi_usage("c", None, 700_000)])
    pi_transcript(box, ID_C, "2026-12-13T14:00:00Z", [pi_usage("d", None, 850_000)],
                  cwd="/Users/x-src/proj")  # same slug, different cwd
    for path, mtime in [(older, 100), (newer, 200), (distant, 300)]:
        os.utime(path, (mtime, mtime))

    (row,) = json.loads(box.run("--source", "paseo", "--json").stdout)
    assert row["session"] == SESS_B and row["tokens"] == 474_211
    assert row["transcript_match"] == "cwd-start"
    assert row["size"] == "known" and row["reason"] == "unknown-ceiling:pi"
    assert row["ceiling"] is None and row["pct"] is None and row["headroom"] is None
    assert "474k tokens · ceiling unknown" in box.run().stdout
    assert box.run("--min-pct", "0").stdout == ""

    models = newer.parents[2] / "models.json"
    models.write_text(json.dumps({
        "providers": {"private": {"models": [{"id": "team/model", "contextWindow": 800_000}]}},
    }))
    (configured,) = json.loads(box.run("--json").stdout)
    assert configured["ceiling"] == 800_000 and configured["pct"] == 59.3


def test_pi_without_a_local_match_is_visible(box):
    box.agent(ID_A, "Pi seat", None, provider="pi/unknown/model", state=False)
    box.ls[-1].update(cwd="/Users/x/src/proj", createdAt="2026-12-13T14:00:00Z",
                      LastUsage={"InputTokens": 7_000_000})
    pi_transcript(box, SESS_A, "2026-12-13T13:57:59Z", [pi_usage("stale", None, 500_000)])
    (row,) = json.loads(box.run("--json").stdout)
    assert row["tokens"] is None and row["size"] == "unknown"
    assert row["status"] == "no-transcript" and row["reason"] == "no-transcript:pi"
    assert "no-transcript:pi" in box.run().stdout


def test_pi_compaction_invalidates_earlier_usage(box):
    box.agent(ID_A, "Pi seat", None, provider="pi/unknown/model", state=False)
    box.ls[-1].update(cwd="/Users/x/src/proj", createdAt="2026-12-13T14:00:00Z")
    pi_transcript(box, SESS_A, "2026-12-13T14:00:00Z", [
        pi_usage("old", None, 500_000),
        {"type": "compaction", "id": "checkpoint", "parentId": "old"},
    ])
    (row,) = json.loads(box.run("--json").stdout)
    assert row["tokens"] is None and row["size"] == "unknown"
    assert row["status"] == "compacted"


def test_compact_boundary_after_the_last_usage_is_reported_as_compacted(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 260000, 0),
                            json.dumps({"type": "system", "subtype": "compact_boundary"})])
    assert box.run().stdout.splitlines() == ["aaaaaaaa x compacted"]
    assert json.loads(box.run("--json").stdout)[0]["status"] == "compacted"


def test_paseo_down_falls_back_to_transcripts_modified_in_the_last_30_minutes(box):
    box.settings(autoCompactWindow=300000)
    box.ls_fails = True
    box.transcript(SESS_A, [json.dumps({"cwd": "/Users/x/src/proj"}), assistant(1, 100000, 0)], age=60)
    box.transcript(SESS_B, [assistant(1, 200000, 0)], age=31 * 60)  # too old
    r = box.run()
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == [
        "5e5a0000 proj 100k/267k (37%) ok · wall in 167k · paseo~10%"]
    row = json.loads(box.run("--json").stdout)[0]
    assert row["source"] == "recent" and row["id"] == SESS_A
    assert [x["id"] for x in json.loads(box.run("--json", "--recent-minutes", "60").stdout)] == [SESS_B, SESS_A]


def test_recent_mode_can_be_forced(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "paseo one", SESS_A)  # would win in paseo mode
    box.transcript(SESS_A, [assistant(1, 100000, 0)], age=10)
    assert json.loads(box.run("--json", "--source", "recent").stdout)[0]["source"] == "recent"


def test_nothing_running_prints_nothing_and_exits_0(box):
    r = box.run()
    assert (r.returncode, r.stdout) == (0, "")


# --- repair round (adversary BLOCK on 5ff68da, 2026-10-28) ---

EVIL = "x\x1b]52;c;cHduZWQ=\x07\x1b[2J\nFAKE 0k/267k (0%) wall in 267k"


def test_agent_title_with_escapes_and_a_newline_prints_as_one_clean_line(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, EVIL, SESS_A)
    box.transcript(SESS_A, [assistant(1, 100000, 0)])
    out = box.run().stdout
    assert out == ("aaaaaaaa x FAKE 0k/267k (0%) wall in 267k "
                   "100k/267k (37%) ok · wall in 167k · paseo~10%\n")
    assert not any(ord(c) < 32 for c in out[:-1])


def test_recent_mode_cwd_with_escapes_prints_clean(box):
    box.settings(autoCompactWindow=300000)
    box.ls_fails = True
    box.transcript(SESS_A, [json.dumps({"cwd": "/tmp/\x1b]0;pwned\x07dir\nFAKE"}), assistant(1, 100000, 0)], age=10)
    out = box.run().stdout
    assert out == "5e5a0000 dir FAKE 100k/267k (37%) ok · wall in 167k · paseo~10%\n"
    assert not any(ord(c) < 32 for c in out[:-1])


def ceiling_of(box, *args, **kw):
    return json.loads(box.run("--json", *args, **kw).stdout)[0]["ceiling"]


def test_a_200k_model_agent_has_a_167k_ceiling_even_with_a_300k_setting(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "small", SESS_A, provider="claude/claude-haiku-5-5")
    box.agent(ID_B, "big", SESS_B)
    box.transcript(SESS_A, [assistant(1, 100000, 0)])
    box.transcript(SESS_B, [assistant(1, 100000, 0)])
    got = {r["id"]: r["ceiling"] for r in json.loads(box.run("--json").stdout)}
    assert got == {ID_A: 167000, ID_B: 267000}


def test_per_model_autocompactwindow_beats_the_top_level_one(box):
    box.settings(autoCompactWindow=300000, modelSettings={"claude-sonnet-5-5": {"autoCompactWindow": 100000}})
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 50000, 0)])
    assert ceiling_of(box) == 67000


def test_auto_window_falls_back_to_the_model_default(box):
    box.settings(autoCompactWindow="auto", model="opus[1m]")
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 50000, 0)])
    assert ceiling_of(box) == 967000


def test_env_window_overrides_settings(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 50000, 0)])
    assert ceiling_of(box, env={"CLAUDE_CODE_AUTO_COMPACT_WINDOW": "150000"}) == 117000


def test_recent_mode_uses_the_transcripts_model_for_the_ceiling(box):
    box.settings(autoCompactWindow=300000)
    box.ls_fails = True
    box.transcript(SESS_A, [assistant(1, 50000, 0).replace("claude-sonnet-5-5", "claude-haiku-5-5")], age=10)
    assert ceiling_of(box) == 167000


def test_session_id_that_is_not_a_uuid_is_never_looked_up(box):
    box.settings(autoCompactWindow=300000)
    secret = box.home / ".claude" / "outside"
    secret.mkdir()
    (secret / f"{SESS_B}.jsonl").write_text(assistant(1, 123456, 0) + "\n")
    box.transcript(SESS_A, [assistant(1, 1, 0)])  # a project dir for projects/*/ to match
    # projects/*/../../outside/<uuid>.jsonl is the planted file; the id holds a valid uuid but is not one.
    box.agent(ID_A, "x", f"../../outside/{SESS_B}")
    (row,) = json.loads(box.run("--json").stdout)
    assert row["status"] == "no-session" and row["tokens"] is None and row["transcript"] is None


def test_agent_id_that_is_not_a_uuid_is_skipped(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_B, "real", SESS_B)  # makes agents/<workspace>/ so the glob has a directory to climb from
    box.agent("../../evil", "x", SESS_A, state=False)
    planted = box.paseo_home / "evil.json"  # agents/*/../../evil.json
    planted.write_text(json.dumps({"persistence": {"sessionId": SESS_A}}))
    assert glob.glob(f"{glob.escape(str(box.paseo_home))}/agents/*/../../evil.json"), "planted file unreachable"
    box.transcript(SESS_A, [assistant(1, 1000, 0)])
    box.transcript(SESS_B, [assistant(1, 1000, 0)])
    assert [r["id"] for r in json.loads(box.run("--json").stdout)] == [ID_B]


def test_agent_id_containing_a_uuid_is_still_not_a_uuid(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_B, "real", SESS_B)
    (box.paseo_home / "x").mkdir()
    (box.paseo_home / "x" / f"{ID_A}.json").write_text(json.dumps({"persistence": {"sessionId": SESS_A}}))
    (box.paseo_home / "agents" / "Users-x-src-proj" / ID_C).mkdir()  # lets agents/*/<ID_C>/../<ID_A>.json resolve
    (box.paseo_home / "agents" / "Users-x-src-proj" / f"{ID_A}.json").write_text(
        json.dumps({"persistence": {"sessionId": SESS_A}}))
    box.agent(f"../../x/{ID_A}", "up", SESS_A, state=False)  # reaches paseo_home/x/<ID_A>.json
    box.agent(f"{ID_C}/../{ID_A}", "dotdot", SESS_A, state=False)  # reaches agents/<ws>/<ID_A>.json
    box.transcript(SESS_A, [assistant(1, 1000, 0)])
    box.transcript(SESS_B, [assistant(1, 1000, 0)])
    assert [r["id"] for r in json.loads(box.run("--json").stdout)] == [ID_B]


def test_recent_mode_lists_only_transcripts_named_exactly_by_a_uuid(box):
    box.settings(autoCompactWindow=300000)
    box.ls_fails = True
    box.transcript(SESS_A, [assistant(1, 1000, 0)], age=10)
    box.transcript(f"agent-{SESS_B}", [assistant(1, 1000, 0)], age=10)
    assert [r["id"] for r in json.loads(box.run("--json").stdout)] == [SESS_A]


def test_1m_model_without_a_configured_window_has_a_967k_ceiling(box):
    box.agent(ID_A, "x", SESS_A, provider="claude/claude-opus-5-5[1m]")  # no settings.json, no env
    box.transcript(SESS_A, [assistant(1, 50000, 0)])
    assert ceiling_of(box) == 967000


def test_a_huge_configured_window_is_ignored_not_a_traceback(box):
    box.settings(autoCompactWindow=10**400)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 50000, 0)])
    r = box.run()
    assert (r.returncode, r.stdout) == (
        0, "aaaaaaaa x 50k/267k (19%) ok · wall in 217k · paseo~5%\n"), r.stderr
    r = box.run(env={"CLAUDE_CODE_AUTO_COMPACT_WINDOW": "9" * 400})
    assert (r.returncode, r.stdout) == (
        0, "aaaaaaaa x 50k/267k (19%) ok · wall in 217k · paseo~5%\n"), r.stderr


def test_a_window_just_over_the_cap_is_ignored_and_one_at_the_cap_is_kept(box):
    box.agent(ID_A, "x", SESS_A)  # sonnet: no model window of its own
    box.transcript(SESS_A, [assistant(1, 50000, 0)])
    assert ceiling_of(box, env={"CLAUDE_CODE_AUTO_COMPACT_WINDOW": "10000001"}) == 267000  # unset: the hook's 300k fallback
    assert ceiling_of(box, env={"CLAUDE_CODE_AUTO_COMPACT_WINDOW": "10000000"}) == 9_967_000


def test_an_integral_float_window_is_accepted(box):
    box.settings(autoCompactWindow=300000.0)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 50000, 0)])
    assert ceiling_of(box) == 267000


def test_a_non_string_paseo_name_prints_as_clean_text(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, ["a\x1b[2J"], SESS_A)
    box.transcript(SESS_A, [assistant(1, 100000, 0)])
    assert box.run().stdout == "aaaaaaaa 100k/267k (37%) ok · wall in 167k · paseo~10%\n"


def test_paseo_ls_includes_background_agents_and_stdin_is_closed(box):
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 1000, 0)])
    box.run("--json", input="junk\n")
    assert (box.fake.parent / "argv.txt").read_text().split() == ["ls", "-g", "--background", "--json"]
    assert (box.fake.parent / "stdin.txt").read_text() == ""


@pytest.mark.parametrize("args", [
    ("--recent-minutes", "nan"), ("--recent-minutes", "inf"), ("--recent-minutes", "-1"),
    ("--min-pct", "nan"), ("--min-pct", "-5"), ("--min-pct", "inf")])
def test_nonsense_numbers_are_bad_usage(box, args):
    r = box.run(*args)
    assert r.returncode == 2 and r.stdout == ""


def test_vanished_transcript_is_not_a_traceback(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    d = box.home / ".claude" / "projects" / "-gone"
    d.mkdir()
    (d / f"{SESS_A}.jsonl").symlink_to(box.home / "nowhere.jsonl")  # glob lists it, stat fails
    r = box.run()
    assert r.returncode == 0 and r.stderr == "" and r.stdout == "aaaaaaaa x ?\n"


def test_home_with_glob_magic_still_works(box, tmp_path):
    weird = tmp_path / "ho[me]"
    box.home.rename(weird)
    box.home = weird
    box.paseo_home = weird / ".paseo"
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 100000, 0)])
    assert box.run().stdout == "aaaaaaaa x 100k/267k (37%) ok · wall in 167k · paseo~10%\n"


def test_the_same_agent_under_two_workspaces_resolves_deterministically(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A, state=False)
    for ws, sess in (("zzz", SESS_B), ("aaa", SESS_A)):
        d = box.paseo_home / "agents" / ws
        d.mkdir(parents=True)
        (d / f"{ID_A}.json").write_text(json.dumps({"persistence": {"sessionId": sess}}))
    assert json.loads(box.run("--json").stdout)[0]["session"] == SESS_A


def test_nothing_is_written_not_even_bytecode(box, tmp_path):
    prefix = tmp_path / "pyc"
    box.run(env={"PYTHONPYCACHEPREFIX": str(prefix), "PYTHONDONTWRITEBYTECODE": ""})
    ours = ("context_size_nudge", "fleet", "where", "nested_pty")  # the stdlib's own bytecode is not ours
    assert [p for p in prefix.rglob("*.pyc") if p.name.split(".")[0] in ours] == []


def test_headroom_under_1k_is_not_shown_as_0k(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 266799, 0)])
    assert box.run().stdout == "aaaaaaaa x 267k/267k (100%) hard · wall in <1k · paseo~27%\n"
    box.transcript(SESS_A, [assistant(1, 267300, 0)])
    assert box.run().stdout == (
        "aaaaaaaa x 267k/267k (100%) wall · wall passed by <1k · paseo~27%\n")


def test_min_pct_compares_the_unrounded_percentage(box):
    box.settings(autoCompactWindow=100000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(1, 33472, 0)])  # 33473/67000 = 49.96%, displays as 50.0
    assert box.run("--min-pct", "50").stdout == ""
    assert box.run("--min-pct", "49.9").stdout != ""


def test_source_paseo_failure_prints_nothing_and_says_why_on_stderr(box):
    box.settings(autoCompactWindow=300000)
    box.ls_fails = True
    box.transcript(SESS_A, [assistant(1, 100000, 0)], age=10)  # recent mode would list it
    r = box.run("--source", "paseo")
    assert (r.returncode, r.stdout) == (0, "")
    assert "paseo ls exited 1" in r.stderr
    assert box.run("--source", "paseo", "--json").stdout == "[]\n"


def _module():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("context_watch_mod", str(TOOL))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_clean_text_is_its_own_copy_and_strips_what_fleet_py_stripped():
    """2026-11-06 (slim-down E5): clean_text and PASEO_ID live in context-watch itself, so it no longer loads
    session-finder's fleet.py (which E3 deletes)."""
    src = TOOL.read_text()
    assert "fleet.py\"" not in src and "import fleet" not in src and "_fleet(" not in src
    cw = _module()
    t = cw.clean_text
    assert t("a\x1b[31mred\x1b[0m b") == "ared b"                       # CSI
    assert t("x\x1b]52;c;cHduZWQ=\x07y") == "xy"                      # OSC, BEL-terminated
    assert t("x\x1b]0;title\x1b\\y") == "xy"                          # OSC, ST-terminated
    assert t("a\u202eb\u2066c\u200bd\u2069") == "abcd"               # bidi override and isolates, zero-width
    assert t("a\x00b\x07c\x7fd\x85e") == "abcde"                      # C0, DEL, C1
    assert t("aㅤb⠀c️d\U000e0100e") == "abcde"          # fillers, blank braille, variation selectors
    assert t("  line one\nline\ttwo   ") == "line one\nline\ttwo"  # newline and tab kept; Zl dropped; stripped
    assert cw._plain("a\nb\t c") == "a b c"
    assert cw.PASEO_ID.fullmatch(ID_A) and not cw.PASEO_ID.fullmatch("../" + ID_A) and not cw.PASEO_ID.fullmatch(ID_A.upper())


def test_clean_text_matches_fleet_py_while_it_exists():
    fleet_py = TOOL.parent.parent / "skills" / "session-finder" / "fleet.py"
    if not fleet_py.exists():
        pytest.skip("fleet.py is gone (E3): the copy is the only one")
    import importlib.util
    spec = importlib.util.spec_from_file_location("fleet_for_parity", fleet_py)
    fleet = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fleet)
    cw = _module()
    samples = ["plain", "a\x1b[2Jb", "x\x1b]52;c;cHduZWQ=\x07\x1b[2J\nFAKE", "\u202ertl\u2069", "z\u200bw️",
               "\x00\x1f\x7f\x9f", "  \t pad \n", "\U000e01efᅟᅠ"]
    assert [cw.clean_text(x) for x in samples] == [fleet.clean_text(x) for x in samples]
    assert cw.PASEO_ID.pattern == fleet.PASEO_ID.pattern


# --- context visibility (queue Carried #3 / getpaseo/paseo#4949, 2026-11-09) ---


def test_nudge_band_ladder_matches_the_hook_against_the_real_ceiling():
    cw = _module()
    assert cw.nudge_band(50_000, 267_000) == "ok"
    assert cw.nudge_band(50_000, 267_000, growth=40_000) == "early"
    # 2026-11-21: boundary only near the wall (wall - 80k = 187k), not at a fixed 120k
    assert cw.nudge_band(130_000, 267_000) == "ok"
    assert cw.nudge_band(150_000, 267_000) == "ok"
    assert cw.nudge_band(186_999, 267_000) == "ok"
    assert cw.nudge_band(187_000, 267_000) == "boundary"
    assert cw.nudge_band(216_999, 267_000) == "boundary"
    assert cw.nudge_band(217_000, 267_000) == "hard"
    assert cw.nudge_band(220_000, 267_000) == "hard"
    # growth alone never makes the hard tier any more (ASK_GROWTH is gone)
    assert cw.nudge_band(175_000, 267_000, growth=140_000) == "early"
    assert cw.nudge_band(200_000, 267_000, growth=140_000) == "boundary"
    # a 1M-model wall (967k): boundary at 887k, hard at 917k
    assert cw.nudge_band(300_000, 967_000) == "ok"
    assert cw.nudge_band(887_000, 967_000) == "boundary"
    assert cw.nudge_band(917_000, 967_000) == "hard"
    # a small wall: the 120k floor would sit above the hard tier (117k), so boundary is capped there and hard wins
    assert cw.nudge_band(116_999, 167_000) == "ok"
    assert cw.nudge_band(117_000, 167_000) == "hard"
    # a 217k wall: boundary = wall - 80k = 137k, hard = 167k
    assert cw.nudge_band(136_999, 217_000) == "ok"
    assert cw.nudge_band(137_000, 217_000) == "boundary"
    assert cw.nudge_band(167_000, 217_000) == "hard"
    # the 120k floor binds when wall - 80k is lower: wall 200k -> boundary 120k
    assert cw.nudge_band(119_999, 200_000) == "ok"
    assert cw.nudge_band(120_000, 200_000) == "boundary"
    assert cw.nudge_band(270_000, 267_000) == "wall"
    assert cw.nudge_band(20_000, 67_000) == "ok"  # a fresh session is not hard on a tiny wall (ASK_FLOOR)
    assert cw.nudge_band(66_999, 67_000) == "ok" and cw.nudge_band(67_000, 67_000) == "wall"
    # queue #98: floor-clamped wall (117k -> ask 80k) requires ASK_MIN_GROWTH before hard
    assert cw.nudge_band(85_000, 117_000) == "ok"
    assert cw.nudge_band(85_000, 117_000, growth=0) == "ok"
    assert cw.nudge_band(79_999, 117_000, growth=30_000) == "ok"
    assert cw.nudge_band(80_000, 117_000, growth=16_000) == "hard"


def test_paseo_meter_window_is_the_manifest_not_autocompact():
    cw = _module()
    assert cw.paseo_meter_window("claude-haiku-5-5") == 200_000
    assert cw.paseo_meter_window("claude-sonnet-5-5") == 1_000_000
    assert cw.paseo_meter_window("claude-opus-5-5[1m]") == 1_000_000


def test_nudge_state_baseline_yields_early_and_growth(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A)
    box.transcript(SESS_A, [assistant(0, 80000, 0)])  # 80k total
    state = box.home / ".claude" / "state"
    state.mkdir(parents=True)
    (state / "context-nudges.json").write_text(json.dumps({
        SESS_A: {"baseline": 40_000, "level": 1, "last": 80_000}}))
    row = json.loads(box.run("--json").stdout)[0]
    assert (row["nudge_band"], row["nudge_growth"], row["nudge_level"]) == ("early", 40_000, 1)
    assert box.run().stdout.splitlines() == [
        "aaaaaaaa x 80k/267k (30%) early · wall in 187k · paseo~8%"]


def test_min_band_hides_quieter_agents_and_unknown_sizes(box):
    two_agents(box)
    box.agent(ID_C, "gone", "no-such-session")
    r = box.run("--min-band", "boundary")
    assert r.returncode == 0
    assert r.stdout.splitlines() == [
        "bbbbbbbb big one 214k/267k (80%) boundary · wall in 53k · paseo~21%"]
    assert box.run("--min-band", "hard").stdout == ""
    bad = box.run("--min-band", "loud")
    assert bad.returncode == 2 and bad.stdout == ""


def test_haiku_paseo_meter_uses_200k_not_1m(box):
    box.settings(autoCompactWindow=300000)
    box.agent(ID_A, "x", SESS_A, provider="claude/claude-haiku-5-5")
    box.transcript(SESS_A, [assistant(1, 100000, 0)])
    row = json.loads(box.run("--json").stdout)[0]
    assert (row["ceiling"], row["paseo_window"], row["paseo_pct"], row["nudge_band"]) == (
        167000, 200_000, 50.0, "ok")
    assert box.run().stdout.splitlines() == [
        "aaaaaaaa x 100k/167k (60%) ok · wall in 67k · paseo~50%"]


def test_ceiling_and_bands_are_the_hooks_own_functions_one_copy(box, monkeypatch):
    """2026-11-21: the readout calls the hook's compaction_wall and _tiers; it keeps no second copy of the
    window logic, so it cannot disagree with the nudges the hook sends."""
    cw = _module()
    hook = cw._hook()
    monkeypatch.delenv("CLAUDE_CODE_AUTO_COMPACT_WINDOW", raising=False)
    cases = [({"autoCompactWindow": 300_000}, "claude-opus-5-5"), ({}, "claude-opus-5-5[1m]"),
             ({"model": "opus[1m]"}, None), ({}, None), ({"autoCompactWindow": 150_000}, "claude-haiku-5-5"),
             ({"modelSettings": {"m": {"autoCompactWindow": 500_000}}}, "m")]
    for settings, model in cases:
        wall = cw.ceiling(settings, model)
        assert wall == hook.compaction_wall(settings, model)
        tiers = hook._tiers(wall)
        for growth in (0, hook.ASK_MIN_GROWTH):
            for total in range(0, wall + 5_000, 1_000):
                band = cw.nudge_band(total, wall, growth=growth)
                level = hook._level(total, growth, tiers)
                if total >= wall:
                    assert band == "wall", (settings, model, total, growth)
                else:
                    assert (band == "hard") == (level >= 2), (settings, model, total, growth)
                if band == "boundary":
                    assert level < 2 and total >= tiers.boundary_total
                if total < tiers.boundary_total and growth < hook.EARLY_GROWTH:
                    assert band == "ok"
    assert not hasattr(cw, "_window") and not hasattr(cw, "MAX_WINDOW")


def _account_projects(home):
    """`<config_dir>/projects` of the first named Claude account in config/claude-accounts.toml, under `home`."""
    import tomllib
    cfg = tomllib.loads((TOOL.parent.parent / "config" / "claude-accounts.toml").read_text())
    acct = cfg["account"][0]
    raw = acct["config_dir"]
    assert raw.startswith("~/"), raw
    return acct["paseo_provider"], home / raw[2:] / "projects"


def test_profile_provider_transcript_is_read_from_its_own_config_dir(box):
    """A profile provider (claude-mit) writes under its CLAUDE_CONFIG_DIR, never ~/.claude (2026-12-20: every such agent
    read no-transcript and the lifecycle evaluator saw unmeasured context)."""
    box.settings(autoCompactWindow=300000)
    provider, projects = _account_projects(box.home)
    box.agent(ID_A, "profile lead", SESS_A, provider=f"{provider}/claude-opus-5-5")
    d = projects / "-Users-x-src-proj"
    d.mkdir(parents=True)
    (d / f"{SESS_A}.jsonl").write_text(assistant(1000, 50000, 9000) + "\n")
    rows = json.loads(box.run("--json").stdout)
    assert (rows[0]["status"], rows[0]["tokens"], rows[0]["pct"]) == ("ok", 60000, 22.5)
    recent = json.loads(box.run("--json", "--source", "recent").stdout)
    assert [r["session"] for r in recent] == [SESS_A]


def test_failed_sibling_import_is_not_left_in_sys_modules(tmp_path):
    """_import registers before exec (for @dataclass); a module whose exec raises must not stay registered."""
    cw = _module()
    broken = tmp_path / "cw_broken_sibling.py"
    broken.write_text("raise RuntimeError('boom')\n")
    with pytest.raises(RuntimeError):
        cw._import("cw_broken_sibling", broken)
    assert "cw_broken_sibling" not in sys.modules
    assert "cw_broken_sibling" not in cw._loaded


def _agy_transcript(box, session, lines):
    path = box.home / ".gemini/antigravity-cli/brain" / session / ".system_generated/logs/transcript.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in lines))
    return path


def test_1842_pi_cursor_cache_ceiling_and_cumulative_usage(box):
    """#1842: pi/cursor reads ~/.pi/agent/cursor-models-cache.json, falls back to unknown, and flags cursor-cli."""
    box.agent(ID_A, "Cursor seat", SESS_A, provider="pi/cursor/grok-4.7-high")
    box.ls[-1].update(createdAt="2026-12-21T00:00:00Z")
    # 1. Non-cumulative usage without cache -> ceiling unknown (no prefix guess).
    path = pi_transcript(box, SESS_A, "2026-12-21T00:00:00Z", [pi_usage("u1", None, 80_000)])
    state_file = next((box.paseo_home / "agents").glob(f"*/{ID_A}.json"))
    state = json.loads(state_file.read_text())
    state["persistence"]["nativeHandle"] = str(path)
    state_file.write_text(json.dumps(state))

    (row,) = json.loads(box.run("--json").stdout)
    assert row["ceiling"] is None and row["pct"] is None and row["reason"] == "unknown-ceiling:pi"

    # 2. With fixture cursor-models-cache.json -> ceiling populated from cache.
    cache = box.home / ".pi/agent/cursor-models-cache.json"
    cache.write_text(json.dumps({"models": [{"id": "grok-4.7-high", "contextWindow": 200_000}]}))
    (row,) = json.loads(box.run("--json").stdout)
    assert row["status"] == "ok" and row["ceiling"] == 200_000 and row["pct"] == 40.0 and row["reason"] is None

    # 3. cursor-cli API usage (even 1518% cumulative or <100%) -> unknown with cumulative-usage:cursor-cli.
    for total in (3_036_000, 50_000):
        pi_transcript(box, SESS_A, "2026-12-21T00:00:00Z", [{
            "type": "message", "id": "u1", "parentId": None,
            "message": {
                "role": "assistant", "api": "cursor-cli", "provider": "cursor", "model": "grok-4.7-high",
                "stopReason": "toolUse",
                "usage": {"input": 1000, "cacheRead": total - 1000, "totalTokens": total},
            },
        }])
        (row,) = json.loads(box.run("--json").stdout)
        assert row["size"] == "unknown"
        assert row["status"] == "cumulative-usage"
        assert row["reason"] == "cumulative-usage:cursor-cli"
        assert row["tokens"] is None and row["pct"] is None and row["headroom"] is None
        assert row["ceiling"] == 200_000
        assert "cumulative-usage:cursor-cli" in box.run().stdout
        assert "%" not in box.run().stdout
        assert box.run("--min-pct", "0").stdout == ""


def test_1842_over_100_pct_readings_are_unknown_across_providers(box):
    """#1842: any model-window reading above 100% reports unknown with a reason code, never >100%."""
    # Pi over-ceiling
    box.agent(ID_A, "Pi big", SESS_A, provider="pi/opencode-go/minimax-m2.7")  # 204_800
    path = pi_transcript(box, SESS_A, "2026-12-21T00:00:00Z", [pi_usage("u1", None, 250_000)])
    state_file = next((box.paseo_home / "agents").glob(f"*/{ID_A}.json"))
    state = json.loads(state_file.read_text())
    state["persistence"]["nativeHandle"] = str(path)
    state_file.write_text(json.dumps(state))

    # Antigravity over-ceiling
    box.agent(ID_B, "Agy big", SESS_B, provider="antigravity/gemini-4-neon")
    _agy_transcript(box, SESS_B, [
        {"source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
         "input_tokens": 20_000, "cache_read_tokens": 500_000},
    ])

    # Claude over its 200k Haiku model window (distinct from autoCompact wall)
    box.settings(autoCompactWindow=300000)
    box.agent(ID_C, "Haiku huge", "5e5c0000-0000-4000-8000-00000000000c", provider="claude/claude-haiku-5-5")
    box.transcript("5e5c0000-0000-4000-8000-00000000000c", [assistant(1, 250_000, 0)])

    rows = {r["id"]: r for r in json.loads(box.run("--json").stdout)}
    assert rows[ID_A]["size"] == "unknown" and rows[ID_A]["reason"] == "over-ceiling:pi" and rows[ID_A]["pct"] is None
    assert rows[ID_B]["size"] == "unknown" and rows[ID_B]["reason"] == "over-ceiling:antigravity" and rows[ID_B]["pct"] is None
    assert rows[ID_C]["size"] == "unknown" and rows[ID_C]["reason"] == "over-ceiling:claude" and rows[ID_C]["pct"] is None
    out = box.run().stdout
    assert "over-ceiling:pi" in out and "over-ceiling:antigravity" in out and "over-ceiling:claude" in out
    assert "%" not in out


def test_1842_antigravity_context_watch_reads_transcript_and_provider_models(box):
    """#1842: context-watch measures Antigravity agents using Paseo provider models or the dated table."""
    box.agent(ID_A, "Agy seat", SESS_A, provider="antigravity/gemini-4-neon")
    # Wrap sessionId in the live Paseo plugin persistence envelope.
    state_file = next((box.paseo_home / "agents").glob(f"*/{ID_A}.json"))
    state = json.loads(state_file.read_text())
    state["persistence"]["sessionId"] = "plugin:" + json.dumps({"version": 1, "data": {"sessionId": SESS_A}})
    state_file.write_text(json.dumps(state))
    _agy_transcript(box, SESS_A, [
        {"source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
         "input_tokens": 4_638, "cache_read_tokens": 193_503},
    ])

    # Default dated table: 512k ceiling -> 38.7%.
    (row,) = json.loads(box.run("--json").stdout)
    assert row["status"] == "ok" and row["size"] == "known" and row["reason"] is None
    assert row["tokens"] == 198_141 and row["ceiling"] == 512_000 and row["pct"] == 38.7
    assert "Antigravity model window" in box.run().stdout

    # Paseo provider models with explicit contextWindow overrides the dated table.
    box.provider_models["antigravity"] = [{"id": "gemini-4-neon", "contextWindow": 1_000_000}]
    (row,) = json.loads(box.run("--json").stdout)
    assert row["ceiling"] == 1_000_000 and row["pct"] == 19.8

    # Unknown explicit Antigravity model ID -> ceiling unknown, tokens still shown.
    box.provider_models["antigravity"] = []
    box.ls[0]["provider"] = "antigravity/future-unlisted-model"
    (row,) = json.loads(box.run("--json").stdout)
    assert row["status"] == "ok" and row["size"] == "known"
    assert row["tokens"] == 198_141 and row["ceiling"] is None and row["pct"] is None
    assert row["reason"] == "unknown-ceiling:antigravity"
    assert "198k tokens · ceiling unknown" in box.run().stdout
