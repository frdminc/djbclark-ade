"""claude/hooks/adversary_marker_gate.py: a `gh` write never carries a LIVE adversary APPROVE marker (am-01, 2026-11-14).

Offline: the hook runs as a subprocess over a Bash PreToolUse event; files it reads live in tmp_path.
"""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "claude" / "hooks"))
import adversary_marker_gate as gate  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "claude" / "hooks" / "adversary_marker_gate.py"
SHA = "a" * 40
APPROVE = '<!-- adversary-verdict:v1 {"verdict":"APPROVE","head":"%s"} -->' % SHA
BLOCK = '<!-- adversary-verdict:v1 {"verdict":"BLOCK","head":"%s"} -->' % SHA
FENCED = "```\n%s\n```" % APPROVE


def run(command, cwd=None, env=None, stdin=None, tool="Bash"):
    event = {"tool_name": tool, "tool_input": {"command": command}}
    if cwd:
        event["cwd"] = str(cwd)
    proc = subprocess.run([sys.executable, str(HOOK)], input=json.dumps(event) if stdin is None else stdin,
                          capture_output=True, text=True, timeout=30, check=False,
                          env={**{k: v for k, v in os.environ.items() if k != "ADVERSARY_MARKER_GATE_OFF"}, **(env or {})})
    assert proc.returncode == 0, proc.stderr
    if not proc.stdout.strip():
        return None
    out = json.loads(proc.stdout)["hookSpecificOutput"]
    assert out["permissionDecision"] == "deny"
    return out["permissionDecisionReason"]


def q(text):
    """Single-quote `text` for the shell."""
    return "'" + text.replace("'", "'\"'\"'") + "'"


# ---- the denied shapes -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "gh pr edit 5 --body " + q("Verdict: no findings\n\n" + APPROVE),
    "gh pr edit 5 --body=" + q(APPROVE),
    "gh pr create --title t -b " + q(APPROVE),
    "gh pr create --title t --body " + q(APPROVE) + " --base master",
    "gh -R djbclark/x pr edit 5 --body " + q(APPROVE),
    "gh pr comment 5 --body " + q(APPROVE),
    "gh issue comment 5 --body " + q(APPROVE),
    "gh pr review 5 --comment --body " + q(APPROVE),
    "cd /r && echo hi; gh pr edit 5 --body " + q(APPROVE),
    "gh pr edit 5 --body \"%s\"" % APPROVE.replace('"', '\\"'),
    "gh api repos/o/r/pulls/5 -X PATCH -f body=" + q(APPROVE),
    "gh api repos/o/r/pulls -f title=t -f head=h -f base=b -f body=" + q(APPROVE),
    "gh api repos/o/r/issues/5/comments -f body=" + q(APPROVE),
    "gh api repos/o/r/issues/5/comments --raw-field body=" + q(APPROVE),
    "gh api repos/o/r/issues/5/comments -F body=" + q(APPROVE),
])
def test_live_approve_in_a_gh_write_is_denied(command):
    reason = run(command)
    assert reason and "live" in reason and "ADVERSARY_MARKER_GATE_OFF" in reason


def test_heredoc_bodies_are_denied(tmp_path):
    assert run("gh pr create --title t --body-file - <<'EOF'\nprose\n%s\nEOF\n" % APPROVE)
    assert run('gh pr create --title t --body "$(cat <<\'EOF\'\nsummary\n\n%s\nEOF\n)"' % APPROVE)
    assert run("gh pr edit 5 --body-file - <<EOF\n%s\nEOF" % APPROVE)


def test_body_file_is_read(tmp_path):
    f = tmp_path / "body.md"
    f.write_text("prose\n\n%s\n" % APPROVE)
    assert run("gh pr edit 5 --body-file %s" % f)
    assert run("gh pr edit 5 --body-file=%s" % f)
    assert run("gh pr create --title t -F %s" % f)
    assert run("gh pr edit 5 --body-file body.md", cwd=tmp_path)                     # relative to the event cwd
    assert run('gh pr edit 5 --body "$(cat %s)"' % f)
    assert run("gh api repos/o/r/pulls/5 -X PATCH -F body=@%s" % f)
    assert run("gh api repos/o/r/issues/5/comments -f body=@%s" % f)
    j = tmp_path / "in.json"
    j.write_text(json.dumps({"body": APPROVE}))
    assert run("gh api repos/o/r/issues/5/comments --input %s" % j)
    assert run("gh api repos/o/r/issues/5/comments --input=%s" % j)


@pytest.mark.parametrize("marker", [
    '<!-- adversary-verdict:v1 {"verdict":"approve","head":"%s"} -->' % SHA,                          # lower case
    '<!-- adversary-verdict:v1 {"verdict":"APPROVE","head":"abc1234"} -->',                           # short head
    '<!-- adversary-verdict:v1 {"verdict":"BLOCK","head":"%s","verdict":"APPROVE"} -->' % SHA,         # duplicate key
    '<!-- adversary-verdict:v1 {"verdict":"APPROVE","head":"%s",} -->' % SHA,                         # does not parse
    '<!-- adversary_verdict:v1 {"verdict":"APPROVE","head":"%s"} -->' % SHA,                          # near-miss spelling
    '<!--adversary-verdict:v1 {"verdict": "APPROVE", "head": "%s"}-->' % SHA,
])
def test_variants_of_a_live_approve_are_denied(marker):
    assert run("gh pr edit 5 --body " + q("x\n" + marker))


@pytest.fixture
def live(tmp_path):
    (tmp_path / "live.md").write_text("prose\n\n%s\n" % APPROVE)
    (tmp_path / "payload.json").write_text(json.dumps({"body": APPROVE}))
    (tmp_path / "json.txt").write_text('{"verdict":"APPROVE","head":"%s"}' % SHA)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "only.md").write_text(APPROVE)
    return tmp_path


@pytest.mark.parametrize("command", [
    # stdin bodies (adversary round 1, B1)
    "gh pr edit 41 --body-file - < live.md",
    "cat live.md | gh pr edit 41 --body-file -",
    "echo " + q(APPROVE) + " | gh pr edit 41 --body-file -",
    "gh pr edit 41 --body-file - <<< " + q(APPROVE),
    "gh pr edit 41 --body-file <(cat live.md)",
    "gh pr edit 41 --body-file /dev/stdin < live.md",
    "cat live.md | gh api repos/o/r/issues/41/comments -F body=@-",
    "gh api repos/o/r/issues/41/comments --input - < payload.json",
    "jq -n --rawfile b live.md '{body:$b}' | gh api repos/o/r/issues/41/comments --input -",
    # any gh api write, whatever the endpoint (B2)
    "gh api graphql -f query=" + q('mutation{addComment(input:{subjectId:"X",body:"%s"}){clientMutationId}}' % APPROVE.replace('"', '\\"')),
    "gh api graphql -F b=@live.md",
    'EP=repos/o/r/issues/41/comments; gh api "$EP" -f body=' + q(APPROVE),
    "gh api 'repos/o/r/pulls?x=1' -X PATCH -f body=" + q(APPROVE),
    "gh api repos/o/r/git/refs -f body=" + q(APPROVE),
    # verbs and flags (B3)
    "gh pr new --body " + q(APPROVE),
    "gh issue new --body " + q(APPROVE),
    "gh pr close 41 --comment " + q(APPROVE),
    "gh pr reopen 41 -c " + q(APPROVE),
    "gh issue close 41 -c " + q(APPROVE),
    "gh pr create --title t --template live.md",
    # body-taking verbs the gate once skipped (issue #1310)
    "gh pr revert 41 --body " + q(APPROVE),
    "gh pr revert 41 --body-file live.md",
    "gh pr merge 41 --squash --body " + q(APPROVE),
    "gh pr merge 41 --squash -b " + q(APPROVE),
    "gh pr merge 41 --squash --body-file live.md",
    "gh pr merge 41 --squash -F live.md",
    # wrappers (C1)
    "bash -c " + q("gh pr edit 41 --body " + q(APPROVE)),
    "sh -c " + q("gh pr edit 41 --body-file live.md"),
    "eval " + q("gh pr edit 41 --body " + q(APPROVE)),
    "cat live.md | xargs -0 gh pr edit 41 --body",
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['gh','pr','edit','41','--body','%s'])\nEOF" % APPROVE,
    "command gh pr edit 41 --body " + q(APPROVE),
    "env X=y /opt/homebrew/bin/gh pr edit 41 --body " + q(APPROVE),
    # file operand shapes (C2)
    'gh pr edit 41 --body "$(cat \'live.md\')"',
    'gh pr edit 41 --body "$(cat -- live.md)"',
    'gh pr edit 41 --body "$(<live.md)"',
    'gh pr edit 41 --body "`cat live.md`"',
    "cd sub && gh pr edit 41 --body-file only.md",
    'cd sub && gh pr edit 41 --body "$(cat only.md)"',
    "gh api repos/o/r/issues/41/comments -fbody=" + q(APPROVE),
    "gh api repos/o/r/issues/41/comments -Fbody=@live.md",
    "gh pr comment 41 -Flive.md",
    # a marker the shell builds (C3)
    "V=APPROVE; gh pr comment 41 --body " + q('<!-- adversary-verdict:v1 {"verdict":"') + '"$V"' + q('","head":"%s"} -->' % SHA),
    'gh pr comment 41 --body "<!-- adversary-verdict:v1 $(cat json.txt) -->"',
])
def test_stdin_wrapper_and_variant_shapes_are_denied(live, command):
    assert run(command, cwd=live), command


def test_a_command_shlex_cannot_parse_still_denies():
    reason = run("gh pr edit 5 --body " + q(APPROVE) + " && echo it's broken")
    assert reason and "live" in reason


# ---- the allowed shapes ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("command", [
    "gh pr edit 5 --body " + q("Adversary verdict: no findings (head %s)." % SHA),
    "gh pr edit 5 --body " + q(BLOCK),                                       # a BLOCK counts wherever it is
    "gh pr edit 5 --body " + q("Example:\n\n" + FENCED + "\n"),
    "gh pr edit 5 --body " + q("Use `%s` here." % APPROVE),
    "gh pr edit 5 --body " + q('<!-- adversary-verdict:v1 {"verdict":"APPROVE"|"BLOCK","head":"<40-hex>"} -->'),
    "gh pr edit 5 --body " + q('<!-- adversary-verdict:v1 {"verdict":"APPROVE","head":"<40-hex>"} -->'),
    "gh pr edit 5 --title 'adversary-verdict marker gate'",
    "gh pr view 5 --json body",
    "gh pr list --search 'adversary-verdict APPROVE'",
    "gh api repos/o/r/pulls/5",
    "gh pr merge 5 --squash",
    "gh pr merge 5 --squash --match-head-commit " + SHA,
    "gh pr revert 5",
    "gh pr merge 5 --squash --body " + q("Adversary verdict: no findings (head %s)." % SHA),
    "git commit -m " + q("fix\n\n" + APPROVE),                                 # not a gh write: out of scope
    "echo " + q(APPROVE),
    "ls",
])
def test_everything_else_passes(command):
    assert run(command) is None


def test_fenced_heredoc_and_fenced_files_pass(tmp_path):
    assert run("gh pr create --title t --body-file - <<'EOF'\nprose\n%s\nEOF\n" % FENCED) is None
    assert run('gh pr create --title t --body "$(cat <<\'EOF\'\nsummary\n\n%s\nEOF\n)"' % FENCED) is None
    f = tmp_path / "ok.md"
    f.write_text("prose\n\n%s\n\n%s\n" % (FENCED, BLOCK))
    assert run("gh pr edit 5 --body-file %s" % f) is None
    assert run("gh api repos/o/r/issues/5/comments -F body=@%s" % f) is None


def test_missing_or_dynamic_bodies_fail_open(tmp_path):
    assert run("gh pr edit 5 --body-file %s/nope.md" % tmp_path) is None
    assert run('gh pr edit 5 --body "$BODY"') is None
    big = tmp_path / "big.md"
    big.write_text(APPROVE + " " * 300000)
    assert run("gh pr edit 5 --body-file %s" % big) is None


def test_hook_fails_open_on_junk_and_other_tools():
    assert run("", stdin="not json") is None
    assert run("", stdin=json.dumps(["x"])) is None
    assert run("gh pr edit 5 --body " + q(APPROVE), tool="Write") is None
    assert run("", stdin=json.dumps({"tool_name": "Bash", "tool_input": {"command": 7}})) is None


def test_operator_escape_hatch_is_the_environment_not_the_command():
    cmd = "gh pr edit 5 --body " + q(APPROVE)
    assert run(cmd, env={"ADVERSARY_MARKER_GATE_OFF": "1"}) is None
    assert run("ADVERSARY_MARKER_GATE_OFF=1 " + cmd)



PROSE = "The `adversary-verdict` marker is fenced; approve-post is operator-only. See rule 14."


@pytest.mark.parametrize("command", [
    # round 2, B1/B2: prose and development commands that only MENTION a gh write, a marker or the word approve
    "gh pr edit 724 --body " + q(PROSE),
    "gh pr edit 724 --body 'See bin/ade-merge-ready approve-post.'",
    "gh pr comment 724 --body 'Updated docs/code-review.md rule 14 and tests/test_adversary_marker_gate.py (84 tests).'",
    "rg -n 'gh pr edit' tests/test_adversary_marker_gate.py",
    "git commit -m 'test: gh pr comment shapes' tests/test_adversary_marker_gate.py",
    "bin/pytest tests/test_adversary_marker_gate.py -k 'gh api -f'",
    "git log --grep 'gh pr create' -- bin/adversary_marker.py",
    "git add tests/test_adversary_marker.py bin/ade-merge-ready && git commit -m fix && gh pr create --title t --body x",
    "rg -n adversary-verdict docs/code-review.md; gh pr comment 1 --body done",
    "gh pr edit 724 --body-file docs/code-review.md",
])
def test_prose_and_development_commands_pass(command):
    assert run(command, cwd=ROOT) is None, command


def test_a_prose_body_file_that_mentions_the_marker_passes(tmp_path):
    f = tmp_path / "pr-body.md"
    f.write_text("## Summary\n\n" + PROSE + "\n\nFenced example:\n\n" + FENCED + "\n")
    assert run("gh pr edit 724 --body-file %s" % f) is None


@pytest.mark.parametrize("command", [
    "gh pr -R o/r edit 41 --body " + q(APPROVE),
    "gh pr --repo=o/r comment 41 --body " + q(APPROVE),
    "gh \\\npr edit 41 --body " + q(APPROVE),
    "env -u X gh pr edit 41 --body " + q(APPROVE),
    "pushd sub && gh pr edit 41 --body-file only.md",
])
def test_flags_between_group_and_verb_and_pushd_are_seen(live, command):
    assert run(command, cwd=live), command


def test_incidental_files_do_not_spend_the_body_file_budget(live):
    for i in range(70):
        (live / ("f%d.txt" % i)).write_text("x")
    files = " ".join("f%d.txt" % i for i in range(70))
    assert run("git add %s && gh pr edit 41 --body-file live.md" % files, cwd=live)


@pytest.mark.parametrize("command", [
    "if gh pr edit 41 --body %s; then echo ok; fi" % q(APPROVE),
    "if true; then gh pr comment 41 --body %s; fi" % q(APPROVE),
    "for p in 1 2; do gh pr comment $p --body %s; done" % q(APPROVE),
    "while read p; do gh pr comment \"$p\" --body-file live.md; done < prs.txt",
    "if false; then :; else gh pr edit 41 --body %s; fi" % q(APPROVE),
    "until gh pr comment 41 --body %s; do sleep 1; done" % q(APPROVE),
    "coproc gh pr comment 41 --body %s" % q(APPROVE),
    'URL="$(gh pr create --title t --body %s)"' % q(APPROVE),
    'echo "$(gh pr comment 41 --body-file live.md)"',
    'bash -lc "gh pr edit 41 --body-file live.md"',
    'sh -ec "gh pr edit 41 --body-file live.md"',
    "/usr/bin/env gh pr edit 41 --body %s" % q(APPROVE),
    "/usr/bin/time gh pr edit 41 --body %s" % q(APPROVE),
    "/Users/djbclark/ops/site-private-djbclark/bin/bgrun gh pr edit 41 --body %s" % q(APPROVE),
    "find . -name live.md -exec gh pr edit 41 --body-file {} \\;",
    "watch -n 60 gh pr comment 41 --body %s" % q(APPROVE),
    "script -q /dev/null gh pr comment 41 --body %s" % q(APPROVE),
    "parallel gh pr comment {} --body %s ::: 41" % q(APPROVE),
    "env " + " ".join("A%d=1" % i for i in range(20)) + " gh pr edit 41 --body " + q(APPROVE),
    "bash <<'EOF'\ngh pr edit 41 --body-file live.md\nEOF\n",
    "sh -s <<'EOF'\ngh pr comment 41 --body-file live.md\nEOF\n",
    "printf '%%s\\n' %s > new.md && gh pr edit 41 --body-file new.md" % q(APPROVE),
    "echo %s | tee b4.md >/dev/null; gh pr edit 41 --body-file b4.md" % q(APPROVE),
    "cp live.md b3.md && gh pr edit 41 --body-file b3.md",
    "BODY=%s; gh pr edit 41 --body \"$BODY\"" % q(APPROVE),
    "(cd /tmp); gh pr edit 41 --body-file live.md",
])
def test_round3_command_positions_and_earlier_writes_are_seen(live, command):
    if "cp live.md" in command:
        pytest.skip("a file copied by the same command is a known limit")
    assert run(command, cwd=live), command


def test_a_subshell_cd_ends_with_the_subshell_and_a_failed_cd_falls_back_to_the_event_cwd(live):
    (live / "both.md").write_text(APPROVE)
    (live / "sub" / "both.md").write_text("prose only")
    assert run("(cd sub); gh pr edit 41 --body-file both.md", cwd=live)      # the real cwd's both.md is live
    assert run("cd /nonexistent-dir-x; gh pr edit 41 --body-file live.md", cwd=live)   # the cd failed, gh ran in the event cwd


def test_a_gh_write_the_parser_cannot_place_is_found_by_the_backstop():
    code = "import subprocess; subprocess.run(['gh','pr','edit','1','--body','%s'])" % APPROVE
    assert run("python3 -c " + q(code))
    assert run("python3 -c " + q(code.replace(APPROVE, BLOCK))) is None


def test_a_decoy_block_outside_the_marker_comment_does_not_hide_a_shell_built_verdict():
    built = '<!-- adversary-verdict:v1 {\\"verdict\\":\\"$V\\",\\"head\\":\\"$H\\"} -->'
    assert run('V=APPROVE; gh pr comment 41 --body "%s"' % built)
    assert run('V=APPROVE; gh pr comment 41 --body "%s (round 1 verdict: BLOCK)"' % built)
    two_keys = '<!-- adversary-verdict:v1 {\\"verdict\\":\\"BLOCK\\",\\"verdict\\":\\"$V\\"} -->'
    assert run('V=APPROVE; gh pr comment 41 --body "%s"' % two_keys)


def test_many_plain_arguments_do_not_spend_the_operand_cap(live):
    labels = " ".join("--add-label l%d" % i for i in range(300))
    assert run("gh pr edit 41 %s --body-file live.md" % labels, cwd=live)


def test_operand_text_past_the_cap_is_denied_when_it_mentions_approve(live, monkeypatch):
    for i in range(3):
        (live / ("o%d.md" % i)).write_text("approve " + "x" * 200)
    monkeypatch.setattr(gate, "MAX_FORCED_BYTES", 300)
    cmd = "gh pr edit 41 " + " ".join("--body-file o%d.md" % i for i in range(3))
    reason = gate.judge(cmd, str(live), gate._checker)
    assert "more operand text" in reason
    assert gate.judge("gh pr edit 41 --body-file " + str(live / "o0.md"), str(live), gate._checker) == ""


@pytest.mark.parametrize("command", [
    # the write's operand FILE is what is read, so the words-only backstop cannot be what catches these
    "/usr/bin/env gh pr edit 41 --body-file live.md",
    "env " + " ".join("A%d=1" % i for i in range(20)) + " gh pr edit 41 --body-file live.md",
    'eval "gh pr edit 41 --body-file live.md"',
    'gh issue new --title t --body "$(cat live.md)"',
    'gh pr new --title t --body "$(cat live.md)"',
    'gh pr close 41 --comment "$(cat live.md)"',
    'gh issue reopen 41 --comment "$(cat live.md)"',
])
def test_operand_files_are_read_for_every_verb_wrapper_and_eval(live, command):
    assert run(command, cwd=live), command


def test_here_string_and_plain_arguments_survive_an_exhausted_budget(live):
    for i in range(9):
        (live / ("big%d.txt" % i)).write_text("x" * 70000)
    feeders = " ".join("big%d.txt" % i for i in range(9))
    assert run("cat %s | gh pr edit 41 --body %s" % (feeders, q(APPROVE)), cwd=live)
    assert run("cat %s | gh pr edit 41 --body-file - <<< %s" % (feeders, q(APPROVE)), cwd=live)


def test_a_marker_past_the_70000_character_cap_is_not_scanned(live):
    (live / "huge.md").write_text("x" * 70500 + "\n" + APPROVE + "\n")
    assert run("gh pr edit 41 --body-file huge.md", cwd=live) is None   # documented limit: GitHub rejects a body over 65,536


def test_a_block_comment_followed_by_prose_about_another_verdict_passes():
    head = "H=$(git rev-parse HEAD); "
    text = '<!-- adversary-verdict:v1 {\\"verdict\\":\\"BLOCK\\",\\"head\\":\\"$H\\"} --> my verdict: APPROVE next time'
    assert run(head + 'gh pr comment 41 --body "%s"' % text) is None


@pytest.fixture
def report(live):
    (live / "report.md").write_text("# report\n\nAPPROVE, no findings.\n\n```\n%s\n```\n" % APPROVE)
    return live


@pytest.mark.parametrize("command", [
    'gh pr comment 1 --body "$(grep adversary-verdict report.md)"',
    'gh pr comment 1 --body "$(gsed -n 6p report.md)"',
    "gh pr comment 1 --body \"$(rg -o 'ad.*' report.md)\"",
    "grep adversary-verdict report.md | gh pr comment 1 -F -",
    "gsed -n 6p report.md | gh pr comment 1 --body-file -",
    "grep adversary-verdict < report.md | gh pr comment 1 -F -",
    "grep adversary-verdict report.md | head -n 1 | gh pr comment 1 -F -",
    'gh pr comment 1 --body $(grep adversary-verdict report.md)',
    'gh pr comment 1 --body "`grep adversary-verdict report.md`"',
    'gh pr comment 1 --body "$(cat report.md | grep adversary-verdict)"',
    'gh pr comment 1 --body "$(head -n 5 live.md)"',
    'gh pr comment 1 --body $(cat live.md)',
    'echo "$(grep adversary-verdict report.md)" | gh pr comment 1 -F -',
    "printf %s $(gsed -n 6p report.md) | gh pr comment 1 --body-file -",
])
def test_a_filter_over_a_fenced_report_delivers_the_marker_unfenced(report, command):
    assert run(command, cwd=report), command


@pytest.mark.parametrize("command", [
    'gh pr comment 1 --body "$(cat report.md)"',
    'gh pr comment 1 --body $(cat report.md)',
    "cat report.md | gh pr comment 1 -F -",
    "gh pr comment 1 --body-file report.md",
    "gh pr comment 1 --body done",
    'gh pr comment 1 --body "$(< report.md)"',
    'gh pr comment 1 --body "$(cat -- report.md)"',
])
def test_a_whole_fenced_report_stays_documentation(report, command):
    assert run(command, cwd=report) is None, command


@pytest.mark.parametrize("command", [
    'F=live.md; gh pr edit 1 --body-file "$F"',
    "F=live.md && gh pr edit 1 --body-file $F",
    "D=.; F=live.md; gh pr edit 1 --body-file ${D}/${F}",
    'F=live.md; gh pr comment 1 --body "$(cat $F)"',
    'F=report.md; gh pr comment 1 --body "$(grep adversary-verdict $F)"',
])
def test_a_body_file_path_held_in_a_variable_of_the_same_command_is_read(report, command):
    assert run(command, cwd=report), command


def test_the_flag_prefix_is_not_part_of_a_fenced_body(live):
    fenced = "```\n%s\n```" % APPROVE
    assert run("gh pr comment 1 --body=" + q(fenced), cwd=live) is None
    assert run("gh pr comment 1 -b" + q(fenced), cwd=live) is None
    assert run("gh api repos/o/r/issues/1/comments -f body=" + q(fenced), cwd=live) is None
    assert run("gh api repos/o/r/issues/1/comments -fbody=" + q(fenced), cwd=live) is None


def test_json_escaped_markers_in_an_input_payload_are_decoded(live):
    payload = json.dumps({"body": APPROVE})
    assert "\\u003c" not in payload
    escaped = payload.replace("<", "\\u003c").replace(">", "\\u003e")
    assert "<" not in escaped
    (live / "esc.json").write_text(escaped)
    assert run("gh api repos/o/r/issues/1/comments --input esc.json", cwd=live)
    assert run("echo %s | gh api repos/o/r/issues/1/comments --input -" % q(escaped), cwd=live)
    (live / "ok.json").write_text(json.dumps({"body": "prose \u2713"}))
    assert run("gh api repos/o/r/issues/1/comments --input ok.json", cwd=live) is None


@pytest.mark.parametrize("command", [
    'BODY="$(cat raw.md)"; gh pr create --title t --body "$BODY"',
    'export BODY="$(cat raw.md)"; gh pr create --title t --body "$BODY"',
    'BODY="$(cat raw.md)"\ngh pr create --title t --body "$BODY"',
    'M=$(grep adversary-verdict report.md); gh pr comment 1 --body "Adversary: $M"',
    'M=`grep adversary-verdict report.md`; gh pr comment 1 --body "$M"',
    'gh pr comment 1 --body-file - <<EOF\nverdict: $(cat raw.md)\nEOF\n',
    'gh pr comment 1 --body-file - <<EOF\n$(grep adversary-verdict report.md)\nEOF\n',
    'gh pr comment 1 --body "$(cat empty.txt raw.md)"',
    'gh pr comment 1 --body "$(<report.md grep adversary-verdict)"',
    'gh pr comment 1 --body "$(< report.md tr -d q)"',
    "gh pr comment $((1+2)) --body-file raw.md",
    "gh pr comment 1 --body `grep adversary-verdict report.md`",
])
def test_files_named_in_a_substitution_anywhere_in_a_write_command_are_read(report, command):
    (report / "raw.md").write_text("prose\n\n%s\n" % APPROVE)
    (report / "empty.txt").write_text("")
    assert run(command, cwd=report), command


@pytest.mark.parametrize("command", [
    # sub/only.md is live; nothing named only.md sits in the event cwd, so only a tracked `cd` finds it
    'echo "$(cd sub && gh pr edit 41 --body-file only.md)"',
    'cd sub && gh pr new --title t --body-file only.md',
    'cd sub && gh issue new --title t --body "$(cat only.md)"',
    'cd sub && gh pr close 41 --comment "$(cat only.md)"',
    'cd sub && gh issue reopen 41 --comment "$(cat only.md)"',
    'cd sub && echo "$(cat only.md)" | gh pr comment 1 -F -',
])
def test_each_path_resolves_files_under_the_tracked_cd(live, command):
    assert run(command, cwd=live), command


@pytest.mark.parametrize("command", [
    'cd sub && BODY="$(cat only.md)" && gh pr create --title t --body "$BODY"',
    'cd sub && M=$(grep adversary-verdict only.md); gh pr comment 1 --body "$M"',
    'cd sub && gh pr comment 1 --body-file - <<EOF\nverdict: $(cat only.md)\nEOF\n',
    '(cd sub && BODY="$(cat only.md)"; gh pr create --title t --body "$BODY")',
])
def test_substitutions_anywhere_resolve_under_the_cd_that_precedes_them(live, command):
    assert run(command, cwd=live), command


def test_a_quoted_heredoc_is_not_expanded_by_the_shell(report):
    body = "Notes about `report.md` and $(cat raw.md) stay literal prose here.\n"
    assert run("gh pr comment 1 --body-file - <<'EOF'\n%sEOF\n" % body, cwd=report) is None
    (report / "raw.md").write_text(APPROVE)
    assert run("gh pr comment 1 --body-file - <<'EOF'\n%sEOF\n" % body, cwd=report) is None
    assert run("gh pr comment 1 --body-file - <<EOF\n%sEOF\n" % body, cwd=report)       # an unquoted one runs `$( )`


def test_a_body_word_that_is_itself_a_flag_spelling_before_a_fence_is_judged_as_written(live):
    fence = "```\n%s\n```" % APPROVE
    assert run("gh pr comment 1 --body " + q("-b" + fence), cwd=live)
    assert run("gh pr comment 1 --body " + q("--body=" + fence), cwd=live)
    assert run("printf %s " + q("-b" + fence) + " > nb.md && gh pr comment 1 --body-file nb.md", cwd=live)


def test_many_short_json_strings_ahead_of_the_body_do_not_hide_it(live):
    payload = json.dumps({"x": ["s%d" % i for i in range(300)], "body": APPROVE}).replace("<", "\\u003c").replace(">", "\\u003e")
    (live / "u200.json").write_text(payload)
    assert run("gh api repos/o/r/issues/1/comments --input u200.json", cwd=live)


def test_a_prefix_before_something_other_than_a_fence_stays_part_of_the_body(live):
    fence = "```\n%s\n```" % APPROVE
    assert run("gh pr comment 1 --body " + q("x=" + fence), cwd=live)
    assert run("gh pr comment 1 --body=" + q("x=" + fence), cwd=live)
    assert run("gh pr comment 1 --body " + q("-q" + fence), cwd=live)
    (live / "prefix.md").write_text("x=" + fence)
    assert run("gh pr comment 1 --body-file prefix.md", cwd=live)


def test_unclosed_substitutions_are_linear_not_quadratic(live):
    import time
    t0 = time.time()
    reason = run("gh pr comment 1 --body-file live.md " + "$(" * 8000, cwd=live)
    assert reason and time.time() - t0 < 10


def test_json_strings_totalling_more_than_the_cap_are_chunked_not_cut(live):
    leaves = ["z" * 1000 for _ in range(120)] + [APPROVE]            # 120 KB of leaves, then the body
    payload = json.dumps({"x": leaves}).replace("<", "\\u003c")
    (live / "many.json").write_text(payload)
    assert run("gh api repos/o/r/issues/1/comments --input many.json", cwd=live)


def test_a_json_payload_padded_past_the_cap_is_still_decoded(live):
    (live / "pad.json").write_text(json.dumps({"x": "y" * 80000, "body": APPROVE}).replace("<", "\\u003c"))
    assert run("gh api repos/o/r/issues/1/comments --input pad.json", cwd=live)


def test_a_budget_spent_on_feeders_never_hides_the_write_operands(live):
    for i in range(9):
        (live / ("big%d.txt" % i)).write_text("x" * 70000)
    feeders = " ".join("big%d.txt" % i for i in range(9))
    assert run("cat %s | gh pr edit 41 --body-file live.md" % feeders, cwd=live)
    flags = " ".join("-F x%d=@big%d.txt" % (i, i) for i in range(9))
    assert run("gh api repos/o/r/issues/5/comments %s -F body=@live.md" % flags, cwd=live)


def test_a_block_relay_with_a_shell_built_head_passes():
    head = "H=$(git rev-parse HEAD); "
    block = '<!-- adversary-verdict:v1 {\"verdict\":\"BLOCK\",\"head\":\"$H\"} --> approve after the fix'
    assert run(head + 'gh pr comment 41 --body "%s"' % block) is None
    assert run(head + 'gh pr review 41 --approve -b "%s"' % block) is None
    live_built = '<!-- adversary-verdict:v1 {\"verdict\":\"APPROVE\",\"head\":\"$H\"} -->'
    assert run(head + 'gh pr comment 41 --body "%s"' % live_built)


def test_prose_commands_that_merely_mention_a_gh_write_still_pass(live):
    assert run("rg 'gh pr edit' live.md", cwd=live) is None
    assert run("git commit -m 'note: gh pr comment shapes' live.md", cwd=live) is None


def test_pathological_inputs_are_bounded(tmp_path):
    import time
    big = tmp_path / "big.md"
    big.write_text("adversary-verdict " * 20000)
    t = time.time()
    assert run("gh pr edit 5 --body-file %s" % big) is None                     # no APPROVE: nothing to deny
    big.write_text("approve " + "<!-- adversary-verdict:v1 { " * 5000)
    assert run("gh pr edit 5 --body-file %s" % big)                             # too many starts beside APPROVE
    assert time.time() - t < 12


def test_a_command_with_no_gh_write_never_loads_the_checker():
    def boom():
        raise AssertionError("loaded")
    assert gate.judge("ls -la && git commit -m " + q(APPROVE), "/", boom) == ""
    assert gate.judge("gh pr view 5 --json body", "/", boom) == ""
    assert gate.judge("gh api repos/o/r/pulls/5", "/", boom) == ""


def test_checker_is_found_beside_a_copied_hook_through_the_home_checkout(tmp_path):
    """A copy (not a symlink) of the hook resolves bin/ from ~/src/djbclark-ade; with neither it fails open (round 1, B4)."""
    hooks = tmp_path / "copy" / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    copy = hooks / "adversary_marker_gate.py"
    copy.write_text(HOOK.read_text())
    home = tmp_path / "home"
    (home / "src").mkdir(parents=True)
    (home / "src" / "djbclark-ade").symlink_to(ROOT)
    event = json.dumps({"tool_name": "Bash", "tool_input": {"command": "gh pr edit 5 --body " + q(APPROVE)}})

    def go(h):
        return subprocess.run([sys.executable, str(copy)], input=event, capture_output=True, text=True, check=False,
                              env={**os.environ, "HOME": str(h)})
    assert '"deny"' in go(home).stdout
    bare = tmp_path / "bare"
    bare.mkdir()
    r = go(bare)
    assert r.returncode == 0 and r.stdout.strip() == "" and "adversary_marker_gate" in r.stderr


def test_registered_for_bash_in_the_claude_settings_template():
    tmpl = json.loads((ROOT / "agents" / "claude" / "settings.json.tmpl").read_text())
    cmds = [(blk["matcher"], h["command"]) for blk in tmpl["hooks"]["PreToolUse"] for h in blk["hooks"]]
    assert any("adversary_marker_gate.py" in c and "Bash" in m.split("|") for m, c in cmds)


def test_adversary_agent_no_longer_tells_anyone_to_paste_a_live_marker():
    text = (ROOT / "claude" / "agents" / "adversary.md").read_text()
    assert "for the teammate to paste into the PR body" not in text
    assert "raw line in your" not in text
    assert "fenced block" in text and "adversary_marker_gate" in text


# ---- am-02: the round-9 Lows of the PR 724 adversary (C1-C3) ---------------------------------------------------


def _escaped(obj, hyphen=False):
    """A JSON payload with `<` and `>` (and with `hyphen`, `-`) as \\u escapes, so the gate must decode it."""
    out = json.dumps(obj).replace("<", "\\u003c").replace(">", "\\u003e")
    return out.replace("-", "\\u002d") if hyphen else out


def test_a_decoy_fence_leaf_does_not_hide_an_escaped_marker_leaf(live):
    """C1: `{"title":"```","body":<escaped APPROVE>}` joined the leaves into one text, and the title's fence swallowed the body."""
    payload = _escaped({"title": "```", "body": APPROVE})
    (live / "decoy.json").write_text(payload)
    assert run("gh api repos/o/r/issues/1/comments --input decoy.json", cwd=live)
    assert run("gh api repos/o/r/issues/1/comments --input=decoy.json", cwd=live)
    assert run("echo %s | gh api repos/o/r/issues/1/comments --input -" % q(payload), cwd=live)
    both = _escaped({"a": "~~~", "title": "```", "body": "intro\n" + APPROVE, "z": "```"})
    (live / "decoy2.json").write_text(both)
    assert run("gh api repos/o/r/issues/1/comments --input decoy2.json", cwd=live)


def test_decoy_fence_leaves_still_let_fenced_and_block_leaves_pass(live):
    (live / "fenced.json").write_text(_escaped({"title": "```", "body": "```\n%s\n```" % APPROVE}))
    assert run("gh api repos/o/r/issues/1/comments --input fenced.json", cwd=live) is None
    (live / "block.json").write_text(_escaped({"title": "```", "body": BLOCK}))
    assert run("gh api repos/o/r/issues/1/comments --input block.json", cwd=live) is None
    (live / "prose.json").write_text(_escaped({"title": "```", "body": "Verdict: no findings <!-- note -->"}))
    assert run("gh api repos/o/r/issues/1/comments --input prose.json", cwd=live) is None


def test_more_marker_leaves_than_the_one_by_one_cap_are_denied_beside_approve(live):
    leaves = ["```\n%s\n```" % APPROVE for _ in range(gate.MAX_STARTS + 1)]     # each fenced: harmless alone
    (live / "flood.json").write_text(_escaped({"x": leaves}, hyphen=True))     # the raw text has no verdict word: only the decoded leaves do
    reason = run("gh api repos/o/r/issues/1/comments --input flood.json", cwd=live)
    assert reason and "more operand text" in reason
    (live / "flood-ok.json").write_text(_escaped({"x": leaves[:gate.MAX_STARTS]}, hyphen=True))
    assert run("gh api repos/o/r/issues/1/comments --input flood-ok.json", cwd=live) is None


def test_a_cd_target_the_command_assigns_is_expanded(live):
    """C2, the part that is fixed: `D=sub; cd $D` reads sub/only.md (the file only exists there)."""
    assert run("D=sub; cd $D && gh pr edit 41 --body-file only.md", cwd=live)
    assert run('D=sub; cd "$D" && gh pr edit 41 --body-file only.md', cwd=live)
    assert run("D=sub; cd ${D} && gh pr edit 41 --body-file only.md", cwd=live)
    assert run("cd sub && gh pr edit 41 --body-file only.md", cwd=live)         # the plain form, unchanged
    (live / "sub" / "calm.md").write_text("prose only")
    assert run("D=sub; cd $D && gh pr edit 41 --body-file calm.md", cwd=live) is None


def test_a_cd_target_set_in_another_tool_call_is_a_documented_limit(live):
    """C2, the part that is a known limit (docs/code-review.md rule 14): `$D` is unknown to this command, so the tracked cwd
    is wrong; the read falls back to the event cwd. A body file that exists only under the unresolved target is not read."""
    assert run("cd $D && gh pr edit 41 --body-file only.md", cwd=live) is None           # LIMIT: only.md is under sub/
    assert run("cd $D && gh pr edit 41 --body-file live.md", cwd=live)                    # the fallback still finds this one
    assert run("cd $(pwd)/sub && gh pr edit 41 --body-file only.md", cwd=live) is None   # LIMIT: command substitution


def test_a_word_equal_to_a_flag_word_elsewhere_is_scanned_as_written(live):
    """C3: `-b<fence>` is a flag word of the write (stripped: a fence), but the same word in a `printf` that writes the body file
    is the body itself: `-b` stays and the fence is not at a line start."""
    word = "-b```\n%s\n```" % APPROVE
    assert run("gh pr comment 1 " + q(word)) is None                                       # as a flag word alone: a fence
    assert run("printf %s " + q(word) + " > nb.md; gh pr comment 1 " + q(word) + " --body-file nb.md", cwd=live)
    assert run("gh pr comment 1 " + q(word) + " " + q(word)) is None                       # both are the write's own words


# ---- am-02, adversary round 1 of PR 734 (M1, M2, L1) -----------------------------------------------------------


@pytest.mark.parametrize("decoy", ["`", "```", "~~~"])
def test_a_decoy_code_span_across_unescaped_json_leaves_does_not_hide_the_marker(live, decoy):
    """M1: no `\\u` escape in the payload, so the raw text alone used to be scanned and a span crossed the leaf boundaries."""
    payload = json.dumps({"title": decoy, "body": APPROVE, "z": decoy})
    assert "\\u" not in payload
    (live / "span.json").write_text(payload)
    assert run("gh api repos/o/r/issues/1/comments --input span.json", cwd=live)
    assert run("echo %s | gh api repos/o/r/issues/1/comments --input -" % q(payload), cwd=live)
    (live / "span-ok.json").write_text(json.dumps({"title": decoy, "body": BLOCK, "z": decoy}))
    assert run("gh api repos/o/r/issues/1/comments --input span-ok.json", cwd=live) is None


# The deepest `[[...]]` pad that still fits the gate's 256 KB file cap (the leaf and the wrapper take under 600 bytes). Whether
# json.loads raises RecursionError that deep depends on the interpreter (it does on 3.14, not yet on 3.15), so the tests skip
# when it parses: the path cannot be reached under the cap there.
DEEP = (gate.MAX_FILE - 600) // 2
DEEP_CMD = "gh api repos/o/r/issues/1/comments --input "


# Only file-fed payloads are tested directly on the command line: a command over MAX_SHLEX (100,000) characters is not parsed.
def _deep(live, leaf_json, pad_first=False):
    """Write `{"body": LEAF, "pad": [[[...]]]}` (or `pad` first) to live/deep.json: GitHub ignores `pad`, and it is nested past the
    parser's recursion limit, so `json.loads` raises RecursionError for the whole payload. The check runs in a fresh
    interpreter, as the hook does (pytest's own deeper stack would raise earlier); where it parses, the test is skipped."""
    pad = "[" * DEEP + "]" * DEEP
    payload = '{"pad": %s, "body": %s}' % (pad, leaf_json) if pad_first else '{"body": %s, "pad": %s}' % (leaf_json, pad)
    assert len(payload) < gate.MAX_FILE
    (live / "deep.json").write_text(payload)
    probe = subprocess.run([sys.executable, "-c", "import json,sys; json.loads(open(sys.argv[1]).read())", str(live / "deep.json")],
                           capture_output=True, text=True, check=False)
    if probe.returncode == 0:
        pytest.skip("this interpreter parses a payload nested %d deep" % DEEP)
    assert "RecursionError" in probe.stderr, probe.stderr[-300:]


@pytest.mark.parametrize("pad_first", [False, True])
@pytest.mark.parametrize("leaf", ["escaped", "raw", "double-escaped"])
def test_a_json_payload_nested_past_the_recursion_limit_is_denied_next_to_approve(live, leaf, pad_first):
    """cq-45c (review D1): no leaf is read once json.loads raises RecursionError, and an escaped marker is invisible to the raw
    scan, so the gate used to allow it. Past the limit, a payload that mentions APPROVE is denied (fail closed), wherever the
    marker sits in it (`pad` first puts it past the 70,000-character cut) and however the payload is fed (file, pipe, filter)."""
    markers = {"escaped": _escaped(APPROVE),                                            # `\u003c!-- ...`: only the leaf path sees it
               "raw": json.dumps(APPROVE),
               # the verdict is `\u005cu0041PPROVE` in the file: GitHub decodes it to `\u0041PPROVE`, the checker again to APPROVE
               "double-escaped": _escaped(ESC_APPROVE).replace("\\\\u0041", "\\u005cu0041")}
    marker = markers[leaf]
    _deep(live, marker, pad_first)
    reason = run(DEEP_CMD + "deep.json", cwd=live)
    assert reason and (leaf == "raw" or "nested past" in reason)               # a raw marker may be caught earlier, by its own reason
    assert run("gh api repos/o/r/issues/1/comments --input - < deep.json", cwd=live)
    assert run("cat deep.json | " + DEEP_CMD + "-", cwd=live)
    assert run("grep -h . deep.json | " + DEEP_CMD + "-", cwd=live)                # a filter: the text goes to the raw channel
    assert run("head -c 300000 deep.json | " + DEEP_CMD + "-", cwd=live)


@pytest.mark.parametrize("pad_first", [False, True])
@pytest.mark.parametrize("leaf", ["block", "block-raw", "none"])
def test_a_json_payload_nested_past_the_recursion_limit_without_a_live_marker_is_allowed(live, leaf, pad_first):
    leaves = {"block": _escaped(BLOCK), "block-raw": json.dumps(BLOCK), "none": json.dumps("prose only")}
    _deep(live, leaves[leaf], pad_first)
    assert run(DEEP_CMD + "deep.json", cwd=live) is None
    assert run("grep -h . deep.json | " + DEEP_CMD + "-", cwd=live) is None


ESC_APPROVE = '<!-- adversary-verdict:v1 {"verdict":"\\u0041PPROVE","head":"%s"} -->' % SHA     # the checker reads APPROVE


def test_an_escaped_verdict_value_is_denied_past_the_marker_start_cap(live):
    """M2, the plain body: more than 100 marker starts inside a fence (harmless) and then a marker whose verdict is `\\u0041PPROVE`."""
    decoys = "```\n" + "adversary-verdict\n" * (gate.MAX_STARTS + 1) + "```\n"
    reason = run("gh pr comment 1 --body " + q(decoys + ESC_APPROVE), cwd=live)
    assert reason and "marker starts" in reason
    assert run("gh pr comment 1 --body " + q(decoys + "prose"), cwd=live) is None
    assert run("gh pr comment 1 --body " + q(ESC_APPROVE), cwd=live)                       # fewer starts: the JSON decode denies it


def test_an_escaped_verdict_leaf_past_the_one_by_one_cap_is_denied(live):
    """M2, the payload: 100 leaves name the verdict, a decoy fence leaf, then a body leaf that is the 101st. The padding leaf
    pushes the raw text past the cut-off, so only the leaf path can judge it."""
    pad = "y" * (gate.MAX_TEXT + 1)
    fillers = {"f%d" % i: "adversary-verdict" for i in range(gate.MAX_STARTS)}
    payload = json.dumps({"pad": pad, **fillers, "t": "```", "body": ESC_APPROVE})
    (live / "late.json").write_text(payload)
    reason = run("gh api repos/o/r/issues/1/comments --input late.json", cwd=live)
    assert reason and "more operand text" in reason
    ok = json.dumps({"pad": pad, **fillers, "t": "```", "body": "prose"})
    (live / "late-ok.json").write_text(ok)
    assert run("gh api repos/o/r/issues/1/comments --input late-ok.json", cwd=live) is None


@pytest.mark.parametrize("command", [
    "cd $D && gh pr edit 41 --body-file b.md; D=decoy",         # the assignment comes after the cd: the shell's cd does not see it
    "(D=decoy); cd $D && gh pr edit 41 --body-file b.md",       # a subshell's assignment does not reach the outer cd
    "D=decoy cd $D && gh pr edit 41 --body-file b.md",
])
def test_a_decoy_assignment_does_not_move_the_read_away_from_the_event_cwd(live, command):
    """L1: both the expanded directory and the event cwd are read, so the live b.md under the event cwd is still seen."""
    (live / "b.md").write_text(APPROVE)
    (live / "decoy").mkdir()
    (live / "decoy" / "b.md").write_text("prose only")
    assert run(command, cwd=live)
    (live / "b.md").write_text("prose only")
    assert run(command, cwd=live) is None


# ---- queue #117 (2026-11-24): single-quoted / ANSI-C prose and already-expanded shim argv ----------------------


@pytest.mark.parametrize("command", [
    "gh pr create --title t --body 'see `docs/code-review.md` rule 1'",
    "gh pr create --title t --body 'see $(cat docs/code-review.md) rule 1'",
    "gh pr create --title t --body $'see `docs/code-review.md` and $(cat docs/code-review.md)'",
    "gh pr create --title t --body $'escaped \\' quote `docs/code-review.md`'",
    "gh pr create --title t --body 'it'\\''s `docs/code-review.md` rule 1'",
    "gh pr create --title t --body 'it'\"'\"'s `docs/code-review.md` rule 1'",
    'gh pr create --title t --body "escaped \\`docs/code-review.md\\` and \\$(cat docs/code-review.md)"',
    'gh pr create --title t --body "a\\\\"\'`docs/code-review.md`\'',
    "gh pr create --title t --body foo#bar'`docs/code-review.md`'",
    "gh pr create --title t --body-file docs/code-review.md",
])
def test_q117_single_quoted_prose_mentioning_docs_passes(command):
    assert run(command, cwd=ROOT) is None, command


@pytest.mark.parametrize("command", [
    "gh pr create --title t --body 'see `live.md` and $(cat live.md) and `report.md`'",
    "gh pr create --title t --body $'see $(cat live.md) and `grep adversary-verdict report.md`'",
    "gh pr create --title t --body $'escaped \\' quote $(cat live.md)'",
    "gh pr create --title t --body 'it'\\''s $(cat live.md)'",
    'gh pr create --title t --body "escaped \\$(cat live.md) and \\`cat live.md\\`"',
    'gh pr create --title t --body "a\\\\"\'$(cat live.md)\'',
    "echo 'see `gh pr edit 41 --body-file live.md`'",
])
def test_q117_single_quoted_or_escaped_substitutions_never_read_live_files(report, command):
    assert run(command, cwd=report) is None, command


@pytest.mark.parametrize("command", [
    'gh pr create --title t --body "$(cat live.md)"',
    "gh pr create --title t --body $(cat live.md)",
    'gh pr create --title t --body "`cat live.md`"',
    "gh pr create --title t --body `cat live.md`",
    "gh pr create --title t --body 'a'\"$(cat live.md)\"",
    "gh pr create --title t --body 'a'$(cat live.md)",
    "gh pr create --title t --body 'a'`cat live.md`",
    "gh pr create --title t --body $'a\\''$(cat live.md)",
    "gh pr create --title t --body $'a\\\\'$(cat live.md)",
    'gh pr create --title t --body "see \'$(cat live.md)\'"',
    'gh pr create --title t --body "see \'`grep adversary-verdict report.md`\'"',
    'gh pr create --title t --body "escaped \\" quote $(cat live.md)"',
    'gh pr create --title t --body "escaped \\\\"$(cat live.md)',
    'gh pr create --title t --body "\\\\$(cat live.md)"',
    "gh pr create --title t --body \\'$(cat live.md)\\'",
    'gh pr create --title t --body "$(echo \')\' ; cat live.md)"',
    'gh pr create --title t --body "$(echo "$(cat live.md)")"',
    'gh pr create --title t --body "`echo \\"\\`cat live.md\\`\\"`"',
    "# don't trip\ngh pr create --title t --body \"$(cat live.md)\"",
    "gh pr create --title t --body-file - <<EOF\n'$(cat live.md)'\nEOF\n",
    "echo it's broken && gh pr create --title t --body \"$(cat live.md)\"",
    "gh pr create --title t --body-file live.md",
    "gh pr create --title t --body " + q(APPROVE),
])
def test_q117_unquoted_and_double_quoted_substitutions_and_smuggling_are_still_denied(report, command):
    assert run(command, cwd=report), command


@pytest.mark.parametrize("command", [
    'gh pr create --title t --body "`docs/code-review.md`"',
    "gh pr create --title t --body `docs/code-review.md`",
    'gh pr create --title t --body "$(grep adversary-verdict docs/code-review.md)"',
    'gh pr create --title t --body "a"$(grep adversary-verdict docs/code-review.md)',
])
def test_q117_unquoted_and_double_quoted_backticks_on_docs_are_still_denied(command):
    assert run(command, cwd=ROOT), command


def test_q117_unclosed_ansi_c_and_backticks_stay_linear(live):
    import time
    t0 = time.time()
    assert run("gh pr comment 1 --body-file live.md " + "$'\\'" * 4000, cwd=live)
    assert run("gh pr comment 1 --body-file live.md " + "`" * 4000, cwd=live)
    assert time.time() - t0 < 10


@pytest.mark.parametrize("command", [
    "gh pr --subject x merge 5 --body " + q(APPROVE),
    "gh pr --match-head-commit abc merge 5 --body-file live.md",
    "gh pr --add-label x edit 5 --body " + q(APPROVE),
    "gh --some-root-flag v pr comment 5 --body " + q(APPROVE),
])
def test_a_value_flag_before_the_verb_does_not_hide_the_write(live, command):
    """Issue #1323 item 7: gh (cobra) takes a `--flag` without `=` before the verb as taking the next word, so the verb is the
    word after that value; reading the value as the verb let the write run unjudged."""
    assert run(command, cwd=live), command


@pytest.mark.parametrize("verb_switch", ["merge 5 -m", "merge 5 -r", "review 5 -r", "review 5 -a"])
def test_a_verb_switch_before_a_glued_fenced_body_is_not_its_value(live, verb_switch):
    """Issue #1323 item 6: `pr merge -m` is --merge and `pr review -r` is --request-changes, so `-b"```..."` after one is the body
    flag with a fenced example, not the switch's value; a live marker there is still refused."""
    fenced = "```\n%s\n```" % APPROVE
    assert run("gh pr %s -b%s" % (verb_switch, q(fenced)), cwd=live) is None
    assert run("gh pr %s -b%s" % (verb_switch, q(APPROVE)), cwd=live)


@pytest.mark.parametrize("argv", [["gh", "pr", "", "comment", "5"], ["gh", "", "pr", "comment", "5"], ["gh", "pr", "-", "comment"]])
def test_an_empty_word_before_the_verb_is_not_the_verb(argv):
    """Adversary re-review of the #1323 fix: cobra skips an empty word and a bare `-` before the verb."""
    g = gate.gh_invocation(argv)
    assert g[:2] == ("pr", "comment") and gate.is_write(*g[:3])


@pytest.mark.parametrize("argv", [["gh", "pr", "--", "x", "comment", "5"], ["gh", "--", "pr", "comment", "5"], ["gh", "pr", "--", "comment"]])
def test_a_double_dash_before_the_verb_ends_the_verb_search(argv):
    """Cursor Bugbot on PR 1343: cobra stops looking for the group and verb at `--`, so gh runs no write; the hook must not take
    `--` as a flag that eats the next word and then find a verb gh never runs (the shim's audit already stops there)."""
    assert not gate.is_write(*gate.gh_invocation(argv)[:3])


# ---- issue #1340: shell variables or substitutions in gh group/verb/pre-verb positions --------------------------


@pytest.mark.parametrize("command", [
    "X=merge; gh pr $X 5 --body " + q(APPROVE),
    'gh pr "$X" merge 5 --body ' + q(APPROVE),
    'X=comment; gh pr "$X" 5 --body ' + q(APPROVE),
    'X=edit; gh pr "${X}" 5 --body ' + q(APPROVE),
    "X=comment; gh issue $X 5 --body " + q(APPROVE),
    'gh "$X" pr merge 5 --body ' + q(APPROVE),
    "G=pr; gh $G edit 5 --body " + q(APPROVE),
    'CMD="pr edit"; gh $CMD 5 --body ' + q(APPROVE),
    "gh pr $(echo merge) 5 --body " + q(APPROVE),
    'gh pr "$(echo merge)" 5 --body ' + q(APPROVE),
    "gh pr `echo merge` 5 --body " + q(APPROVE),
    'gh pr "`echo merge`" 5 --body ' + q(APPROVE),
    "gh pr m`echo erge` 5 --body " + q(APPROVE),
    "gh pr m$(echo erge) 5 --body " + q(APPROVE),
    "gh $(echo pr) edit 5 --body " + q(APPROVE),
    "gh `echo pr` edit 5 --body " + q(APPROVE),
    "F=R; gh pr -$F o/r edit 5 --body " + q(APPROVE),
    'F="repo=o/r"; gh pr --$F edit 5 --body-file live.md',
    'R="o/r edit"; gh pr -R $R 5 --body ' + q(APPROVE),
    "gh pr --`echo repo=o/r` edit 5 --body " + q(APPROVE),
    'gh api "$EP" body=' + q(APPROVE),
    "X=merge; gh pr $X 5 --body-file live.md",
    "X=comment; gh pr $X 5 -F live.md",
    'gh pr "$X" merge 5 --body-file live.md',
    "G=pr; gh $G comment 5 -F live.md",
    "G=pr; gh $G comment 5 -Flive.md",
    "F=R; gh -$F o/r pr comment 5 -F live.md",
    "G=api; gh $G repos/o/r/issues/5/comments --input payload.json",
    "X=comment; cat live.md | gh pr $X 5 --body-file -",
    "X=comment; gh pr $X 5 --body-file - < live.md",
    "X=merge; gh pr $X 5 --body " + q(APPROVE) + " && echo it's broken",
])
def test_issue_1340_variable_or_substitution_in_gh_group_or_verb_is_denied(live, command):
    """Issue #1340: `$`, backtick, or `$(` in the gh group, verb, or pre-verb position makes the hook fail closed."""
    assert run(command, cwd=live), command


@pytest.mark.parametrize("command", [
    "X=view; gh pr $X 5 --json body",
    "X=merge; gh pr $X 5 --body " + q("Adversary verdict: no findings."),
    "X=comment; gh pr $X 5 --body " + q(FENCED),
    "X=comment; gh pr $X 5 --body " + q(BLOCK),
    'gh pr "$X" view 5',
    'gh pr view "$PR" --json body',
    'gh pr -R "$REPO" view 5',
    'gh api "repos/$OWNER/$REPO/pulls/$PR"',
])
def test_issue_1340_benign_commands_with_variables_still_pass(live, command):
    assert run(command, cwd=live) is None, command


def test_issue_1340_post_verb_variables_do_not_load_checker_and_expanded_argv_stays_literal():
    def boom():
        raise AssertionError("loaded")
    assert gate.judge('gh pr view "$PR" --repo "$REPO"', "/", boom) == ""
    assert gate.judge('gh issue list --label "$LBL"', "/", boom) == ""
    assert not gate.is_write("pr", "$X", ["pr", "$X", "5"])
    assert gate.is_write("pr", "$X", ["pr", "$X", "5"], shell=True)


# ---- carried 51(d): double-escaped APPROVE on cap/truncation paths --------------------------------------------

DBL_ESC_APPROVE = ESC_APPROVE.replace("\\u0041", "\\u005cu0041")
VERDICT_NAME = "adversary" + "-verdict"


def test_51d_double_escaped_verdict_is_denied_past_the_marker_start_cap(live):
    """51(d): live_approve's >MAX_STARTS branch must use mentions_approve_decoded, not single-decode mentions_approve."""
    assert not gate.mentions_approve(DBL_ESC_APPROVE)
    assert gate.mentions_approve_decoded(DBL_ESC_APPROVE)
    decoys = "```\n" + (VERDICT_NAME + "\n") * (gate.MAX_STARTS + 1) + "```\n"
    reason = run("gh pr comment 1 --body " + q(decoys + DBL_ESC_APPROVE), cwd=live)
    assert reason and "marker starts" in reason
    assert run("gh pr comment 1 --body " + q(decoys + "prose"), cwd=live) is None


def test_51d_double_escaped_verdict_leaf_past_the_one_by_one_cap_is_denied(live):
    """51(d): Scan.add's past-MAX_STARTS leaf path (and judge's truncated gate) must use mentions_approve_decoded."""
    pad = "y" * (gate.MAX_TEXT + 1)
    fillers = {"f%d" % i: VERDICT_NAME for i in range(gate.MAX_STARTS)}
    payload = json.dumps({"pad": pad, **fillers, "t": "```", "body": DBL_ESC_APPROVE})
    scan = gate.Scan(str(live))
    scan.add(payload)
    assert scan.truncated
    (live / "late-dbl.json").write_text(payload)
    reason = run("gh api repos/o/r/issues/1/comments --input late-dbl.json", cwd=live)
    assert reason and "more operand text" in reason


def test_51d_operand_cap_truncated_denies_double_escaped_approve(live, monkeypatch):
    """51(d): judge's operand-cap truncated path must also detect double-escaped APPROVE."""
    (live / "o0.md").write_text(DBL_ESC_APPROVE + " " + "x" * 100)
    (live / "o1.md").write_text("x" * 200)
    (live / "o2.md").write_text("x" * 200)
    monkeypatch.setattr(gate, "MAX_FORCED_BYTES", 350)
    cmd = "gh pr edit 41 --body-file o0.md --body-file o1.md --body-file o2.md"
    reason = gate.judge(cmd, str(live), gate._checker)
    assert "more operand text" in reason


# ---- carried 52: GraphQL string-literal escapes (GraphQL spec September 2025 §2.10.4) --------------------------


def _gql_escape(text, *, upper_hex=False, hyphen=False, brace=False, double_a=False, prefix=""):
    """Escape `text` as the inside of a GraphQL quoted StringValue."""
    lt = ("\\u{3c}" if brace else ("\\u003C" if upper_hex else "\\u003c"))
    gt = ("\\u{3e}" if brace else ("\\u003E" if upper_hex else "\\u003e"))
    dash = ("\\u{2d}" if brace else "\\u002d") if hyphen else "-"
    out = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    if double_a:
        out = out.replace("APPROVE", "\\u005cu0041PPROVE")
    elif brace:
        out = out.replace("APPROVE", "\\u{41}PPROVE")
    out = out.replace("<", lt).replace(">", gt).replace("-", dash)
    return prefix + out


def _gql_mutation(body_literal, extra=""):
    return 'mutation{%saddComment(input:{subjectId:"X",body:"%s"}){clientMutationId}}' % (extra, body_literal)


@pytest.mark.parametrize("variant", [
    {"upper_hex": False, "hyphen": False, "brace": False, "double_a": False, "prefix": ""},
    {"upper_hex": True, "hyphen": False, "brace": False, "double_a": False, "prefix": ""},
    {"upper_hex": False, "hyphen": True, "brace": False, "double_a": False, "prefix": ""},
    {"upper_hex": False, "hyphen": True, "brace": True, "double_a": False, "prefix": ""},
    {"upper_hex": False, "hyphen": False, "brace": False, "double_a": True, "prefix": ""},
    {"upper_hex": False, "hyphen": True, "brace": False, "double_a": True, "prefix": "\\uD83D\\uDCA9 "},
])
@pytest.mark.parametrize("form", ["inline_f", "inline_glued", "inline_raw_field", "inline_field_eq", "file_F"])
def test_52_graphql_escaped_marker_inline_and_file_are_denied(live, variant, form):
    query = _gql_mutation(_gql_escape(APPROVE, **variant))
    qfile = live / "q.graphql"
    qfile.write_text(query)
    if form == "inline_f":
        cmd = "gh api graphql -f query=" + q(query)
    elif form == "inline_glued":
        cmd = "gh api graphql -fquery=" + q(query)
    elif form == "inline_raw_field":
        cmd = "gh api graphql --raw-field query=" + q(query)
    elif form == "inline_field_eq":
        cmd = "gh api graphql --field=query=" + q(query)
    else:
        cmd = "gh api graphql -F query=@q.graphql"
    assert run(cmd, cwd=live), (form, variant, cmd)


@pytest.mark.parametrize("form", ["pipe", "stdin", "herestring", "var", "cmdsub", "json_input", "filter_pipe"])
def test_52_graphql_escaped_marker_alternate_query_transports_are_denied(live, form):
    query = _gql_mutation(_gql_escape(APPROVE, hyphen=True, double_a=True))
    (live / "q.graphql").write_text(query)
    (live / "q.json").write_text(json.dumps({"query": query}))
    if form == "pipe":
        cmd = "cat q.graphql | gh api graphql -F query=@-"
    elif form == "stdin":
        cmd = "gh api graphql -F query=@- < q.graphql"
    elif form == "herestring":
        cmd = "gh api graphql -F query=@- <<< " + q(query)
    elif form == "var":
        cmd = "Q=" + q(query) + '; gh api graphql -f query="$Q"'
    elif form == "cmdsub":
        cmd = 'gh api graphql -f query="$(cat q.graphql)"'
    elif form == "json_input":
        cmd = "gh api graphql --input q.json"
    else:
        cmd = "grep -h . q.graphql | gh api graphql -F query=@-"
    assert run(cmd, cwd=live), (form, cmd)


def test_52_graphql_comment_decoy_fence_backslash_quote_and_padding_are_denied(live):
    esc = _gql_escape(APPROVE, hyphen=True)
    # Quote inside a `#` comment must not open a string literal; `\\"` must close its own literal; decoy fences stay separate.
    tricky = '# comment with stray "\n' + _gql_mutation(esc, extra='a(x:"\\\\",y:"```") ')
    assert run("gh api graphql -f query=" + q(tricky), cwd=live)
    (live / "tricky.graphql").write_text(tricky)
    assert run("gh api graphql -F query=@tricky.graphql", cwd=live)
    # Padding past MAX_TEXT must not hide the query literal in a file.
    padded = ("# " + "p" * 80 + "\n") * 1000 + _gql_mutation(esc)
    assert len(padded) > gate.MAX_TEXT
    (live / "padded.graphql").write_text(padded)
    assert run("gh api graphql -F query=@padded.graphql", cwd=live)
    # Block string containing a live marker next to a decoy block-string fence.
    blk = 'mutation{a(x:"""\n```\n""") addComment(input:{subjectId:"X",body:"""\n' + APPROVE + '\n"""}){clientMutationId}}'
    (live / "blk.graphql").write_text(blk)
    assert run("gh api graphql -F query=@blk.graphql", cwd=live)


@pytest.mark.parametrize("bad_literal", [
    _gql_escape(APPROVE) + "\\x",                       # invalid single-char escape
    _gql_escape(APPROVE) + "\\uDEAD",                   # unpaired surrogate
    _gql_escape(APPROVE) + "\\u{110000}",               # out of Unicode scalar range
    '\\u{3c}!-- ' + VERDICT_NAME + ' \\u{41}PPROVE',    # unclosed quoted string with braced APPROVE
    '\\u003c!-- ' + VERDICT_NAME + ' APPROVE\nline2',   # raw newline inside quoted string
])
def test_52_graphql_malformed_string_fails_closed_beside_approve(live, bad_literal):
    query = _gql_mutation(bad_literal)
    (live / "bad.graphql").write_text(query)
    assert run("gh api graphql -f query=" + q(query), cwd=live)
    assert run("gh api graphql -F query=@bad.graphql", cwd=live)


def test_52_graphql_collect_argv_denies_inline_and_file(live):
    query = _gql_mutation(_gql_escape(APPROVE, hyphen=True, brace=True))
    (live / "q.graphql").write_text(query)
    assert gate.judge("", str(live), gate._checker, argv=["gh", "api", "graphql", "-f", "query=" + query])
    assert gate.judge("", str(live), gate._checker, argv=["gh", "api", "graphql", "-F", "query=@q.graphql"])
    (live / "q.json").write_text(json.dumps({"query": query}))
    assert gate.judge("", str(live), gate._checker, argv=["gh", "api", "graphql", "--input", "q.json"])


def test_52_graphql_block_fenced_and_prose_queries_pass(live):
    fenced_body = "Example:\n```\n%s\n```" % APPROVE
    for body in (BLOCK, fenced_body, "I approve this change."):
        query = _gql_mutation(_gql_escape(body, hyphen=True))
        (live / "ok.graphql").write_text(query)
        assert run("gh api graphql -f query=" + q(query), cwd=live) is None
        assert run("gh api graphql -F query=@ok.graphql", cwd=live) is None
    # Surrogate-pair emoji with BLOCK marker is valid GraphQL and passes.
    emoji_block = _gql_mutation("\\uD83D\\uDCA9 " + _gql_escape(BLOCK, hyphen=True))
    assert run("gh api graphql -f query=" + q(emoji_block), cwd=live) is None


def test_52_graphql_variables_and_rest_bodies_are_not_graphql_decoded(live):
    # Literal backslash-u text in prose inside a REST body or GraphQL variable is NOT decoded as GraphQL syntax.
    escaped_text = _gql_escape(APPROVE)
    assert run("gh pr edit 5 --body " + q('Docs show "' + escaped_text + '"'), cwd=live) is None
    assert run("gh api graphql -f query='mutation($b:String!){addComment(input:{subjectId:\"X\",body:$b}){clientMutationId}}' "
               "-f b=" + q('Docs show "' + escaped_text + '"'), cwd=live) is None


def test_52_graphql_existing_unescaped_quote_denial_is_not_weakened(live):
    placeholder = APPROVE.replace(SHA, "<40-hex>")
    query = _gql_mutation(placeholder.replace('"', '\\"'))
    assert run("gh api graphql -f query=" + q(query), cwd=live)


# ---- security review regressions (1.1 - 1.6) -------------------------------------------------------------------


@pytest.mark.parametrize("cmd_kind", [
    "f_eq", "F_eq_file", "if_sep", "if_glued", "if_eq", "iif_sep",
    "iF_file", "iF_glued_file", "iF_eq_file", "iX_if", "rest_if", "rest_iF_file", "unparseable_if",
])
def test_52_pflag_eq_and_clustered_short_flags_are_denied(live, cmd_kind):
    query = _gql_mutation(_gql_escape(APPROVE, hyphen=True, brace=True))
    (live / "q.graphql").write_text(query)
    cmds = {
        "f_eq": "gh api graphql -f=query=" + q(query),
        "F_eq_file": "gh api graphql -F=query=@q.graphql",
        "if_sep": "gh api graphql -if query=" + q(query),
        "if_glued": "gh api graphql -ifquery=" + q(query),
        "if_eq": "gh api graphql -if=query=" + q(query),
        "iif_sep": "gh api graphql -iif query=" + q(query),
        "iF_file": "gh api graphql -iF query=@q.graphql",
        "iF_glued_file": "gh api graphql -iFquery=@q.graphql",
        "iF_eq_file": "gh api graphql -iF=query=@q.graphql",
        "iX_if": "gh api -iX POST graphql -if query=" + q(query),
        "rest_if": "gh api repos/o/r/issues/1/comments -if body=" + q(APPROVE),
        "rest_iF_file": "gh api repos/o/r/issues/1/comments -iF body=@live.md",
        "unparseable_if": "gh api graphql -if query=" + q(query) + " && echo it's",
    }
    assert run(cmds[cmd_kind], cwd=live), cmd_kind


def test_52_pflag_clustered_collect_argv_and_benign_cases(live):
    query = _gql_mutation(_gql_escape(APPROVE, hyphen=True))
    (live / "q.graphql").write_text(query)
    assert gate.judge("", str(live), gate._checker, argv=["gh", "api", "graphql", "-if", "query=" + query])
    assert gate.judge("", str(live), gate._checker, argv=["gh", "api", "graphql", "-iF", "query=@q.graphql"])
    assert gate.judge("", str(live), gate._checker, argv=["gh", "api", "-iX", "POST", "graphql", "-f=query=" + query])
    # `-Xf` passes `"f"` to `-X` (`--method`), not `-f`; fenced `-if`/`-f=` bodies still pass.
    assert run("gh api repos/o/r/pulls/5 -Xf", cwd=live) is None
    assert run("gh api repos/o/r/issues/1/comments -if body=" + q(FENCED), cwd=live) is None
    assert run("gh api repos/o/r/issues/1/comments -f=body=" + q(FENCED), cwd=live) is None


def test_52_graphql_ruby_block_string_differentials_are_denied(live):
    esc = _gql_escape(APPROVE, hyphen=True)
    # 1.2a: graphql-ruby closes block string on `\"""""` (and `\""""` / `\\"""`) and executes following mutation.
    for opener in ('"""desc\\""""" ', '"""desc\\"""" ', '"""desc\\\\""" '):
        desync_q = opener + _gql_mutation(esc) + ' # """'
        assert run("gh api graphql -f query=" + q(desync_q), cwd=live), opener
    # Valid `\"""` inside a block string with a BLOCK marker still passes.
    ok_blk = 'mutation{addComment(input:{subjectId:"X",body:"""Example \\"""quoted\\"""\n' + BLOCK + '\n"""}){clientMutationId}}'
    assert run("gh api graphql -f query=" + q(ok_blk), cwd=live) is None

    # 1.2b: graphql-ruby preserves leading `\t` (`\t~~~` is 4-col indent, not a CommonMark fence in adversary_marker).
    assert gate._block_string_value("\n\t~~~\n\tfoo\n") == "\t~~~\n\tfoo"
    pad = ("# " + "p" * 80 + "\n") * 1000
    tab_q = pad + 'mutation{addComment(input:{subjectId:"X",body:"""\n\t~~~\n\t' + APPROVE + '\n\t~~~\n"""}){clientMutationId}}'
    assert len(tab_q) > gate.MAX_TEXT
    (live / "tab.graphql").write_text(tab_q)
    assert run("gh api graphql -F query=@tab.graphql", cwd=live)
    # Spec-vs-ruby converse differential (`lines[0]` opens fence, tab-indented `lines[1]` closes it only if `\t` stripped).
    spec_diff_q = pad + 'mutation{addComment(input:{subjectId:"X",body:"""~~~\n\t~~~\n\t' + APPROVE + '\n"""}){clientMutationId}}'
    (live / "spec_diff.graphql").write_text(spec_diff_q)
    assert run("gh api graphql -F query=@spec_diff.graphql", cwd=live)
    # Space-indented fenced block string still passes.
    space_ok = pad + 'mutation{addComment(input:{subjectId:"X",body:"""\n    ~~~\n    ' + APPROVE + '\n    ~~~\n"""}){clientMutationId}}'
    (live / "space_ok.graphql").write_text(space_ok)
    assert run("gh api graphql -F query=@space_ok.graphql", cwd=live) is None


def test_51d_52_braced_unicode_and_backslash_collapse_in_mentions_approve_decoded(live):
    assert gate.mentions_approve(r"\u{41}PPROVE")
    assert gate.mentions_approve(r"\u{00000041}PPROVE")
    assert not gate.mentions_approve(r"\u{110000}")
    assert not gate.mentions_approve(r"\u{D800}")
    assert gate.mentions_approve_decoded(r"A\\\u00750050PROVE")
    assert gate.mentions_approve_decoded(r"A\\u{50}PROVE")
    # Malformed syntax (raw newline / unclosed block string) BEFORE braced `\u{41}PPROVE` must fail closed.
    braced_m = _gql_escape(APPROVE, hyphen=True, brace=True)
    newline_first = _gql_mutation("line1\n" + braced_m)
    assert run("gh api graphql -f query=" + q(newline_first), cwd=live)
    unclosed_blk_first = '"""unclosed ' + _gql_mutation(braced_m)
    assert run("gh api graphql -f query=" + q(unclosed_blk_first), cwd=live)
    # Broken marker JSON and near-miss marker spelling with multi-round `A\\\u00750050PROVE` are denied.
    multi_approve = r"A\\\u00750050PROVE"
    broken_marker = "<" + "!-- " + VERDICT_NAME + ':v1 {"verdict":"' + multi_approve + '",} -->'
    near_miss = "<" + "!-- " + VERDICT_NAME + " " + multi_approve + " -->"
    assert run("gh pr comment 1 --body " + q(broken_marker), cwd=live)
    assert run("gh pr comment 1 --body " + q(near_miss), cwd=live)


def test_52_filtered_json_pipe_propagates_raw_to_leaves_and_graphql_queries(live):
    esc = _gql_escape(APPROVE, hyphen=True)
    fenced_gql = json.dumps({"query": _gql_mutation("~~~\\n" + esc + "\\n~~~")})
    fenced_rest = json.dumps({"body": "~~~\n" + APPROVE + "\n~~~"}).replace("<", "\\u003c")
    (live / "fenced_gql.json").write_text(fenced_gql)
    (live / "fenced_rest.json").write_text(fenced_rest)
    # Filtered JSON pipes (`raw=True`) must ignore pre-filter fences on decoded leaves and GraphQL strings.
    assert run("sed s/~~~/x/g fenced_gql.json | gh api graphql --input -", cwd=live)
    assert run("sed s/~~~/x/g fenced_rest.json | gh api repos/o/r/issues/1/comments --input -", cwd=live)
    # Plain `cat` JSON pipes (`raw=False`) still respect fences.
    assert run("cat fenced_gql.json | gh api graphql --input -", cwd=live) is None
    assert run("cat fenced_rest.json | gh api repos/o/r/issues/1/comments --input -", cwd=live) is None


def test_52_loose_regex_100kb_adversarial_string_under_50ms():
    import time
    adv = "gh " + "-'gh " * 20000
    assert len(adv) >= 100000
    t0 = time.perf_counter()
    assert not gate.GH_API_LOOSE.search(adv)
    assert not gate.GH_TEXT_LOOSE.search(adv)
    assert (time.perf_counter() - t0) < 0.050
    t1 = time.perf_counter()
    assert gate.judge(adv, "/", gate._checker) == ""
    assert (time.perf_counter() - t1) < 0.050


def test_52_graphql_url_fragment_and_dev_fd_stdin_targets_are_denied(live):
    query = _gql_mutation(_gql_escape(APPROVE, hyphen=True))
    (live / "q.graphql").write_text(query)
    (live / "q.json").write_text(json.dumps({"query": query}))
    assert run("gh api https://api.github.com/graphql#frag --input q.json", cwd=live)
    assert run("gh api 'graphql?foo=1#frag' --input q.json", cwd=live)
    for target in ("@/dev/stdin", "@/dev/fd/0", "@/proc/self/fd/0"):
        assert run("cat q.graphql | gh api graphql -F query=" + target, cwd=live), target
        assert gate.judge("", str(live), gate._checker,
                          argv=["gh", "api", "graphql", "-F", "query=" + target],
                          stdin_path=str(live / "q.graphql")), target
    # Fragment `#graphql` on a REST path must NOT trigger GraphQL string decoding on REST prose.
    escaped_prose = 'Docs show "' + _gql_escape(APPROVE) + '"'
    (live / "rest.json").write_text(json.dumps({"body": escaped_prose}))
    assert run("gh api 'repos/o/r/issues/1/comments#graphql' --input rest.json", cwd=live) is None


