"""bin/review-launch (the review boundary) and bin/review-pr, against a fake `claude` and a fake `gh` on PATH.

The isolation checks the removed Codex local review had (slim-down E8, 2026-11-06, ported before it was deleted): a clean
detached worktree at the exact head with the base pinned by SHA; a scrubbed environment; the boundary proven
from the run's own init event, never assumed; the untrusted-author refusal; the descendant kill at the end and
at the timeout. The live self-check against a real Claude is an operator step (docs/review-boundary.md).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LAUNCH = ROOT / "bin" / "review-launch"
REVIEW_PR = ROOT / "bin" / "review-pr"
FAKE_CLAUDE = ROOT / "tests" / "fixtures" / "fake-claude-review"
SCHEMA = ROOT / "config" / "review-schema.json"
sys.path.insert(0, str(ROOT / "bin"))
import adversary_marker  # noqa: E402

GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1"}


def git(*args: str, cwd: Path) -> str:
    env = {**os.environ, **GIT_ENV, "GIT_CONFIG_GLOBAL": "/dev/null"}
    r = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout.strip()


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a zombie is dead for our purpose
    st = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(st) and not st.startswith("Z")


class World:
    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.bin = tmp / "bin"
        self.bin.mkdir()
        (self.bin / "claude").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_CLAUDE}" "$@"\n')
        (self.bin / "claude").chmod(0o755)
        self.home = tmp / "home"
        self.home.mkdir()
        self.state = tmp / "state"
        self.scen = tmp / "scenario.json"
        self.log = tmp / "claude.log"
        self.wt = tmp / "wt"
        self.wt.mkdir()
        git("init", "-q", "-b", "main", cwd=self.wt)
        (self.wt / "a.txt").write_text("alpha\n")
        git("add", "a.txt", cwd=self.wt)
        git("commit", "-q", "-m", "one", cwd=self.wt)
        self.head = git("rev-parse", "HEAD", cwd=self.wt)
        self.schema = tmp / "schema.json"
        self.schema.write_text(json.dumps({"type": "object", "properties": {"ok": {"type": "boolean"}}}))
        self.scenario()

    def scenario(self, **kw) -> None:
        self.scen.write_text(json.dumps(kw))

    def env(self, **extra: str) -> dict:
        tool_dirs = sorted({str(Path(shutil.which(t)).parent) for t in ("git", "ps", "sleep") if shutil.which(t)})
        env = {"PATH": os.pathsep.join([str(self.bin), *tool_dirs, "/usr/bin", "/bin"]), "HOME": str(self.home),
               "REVIEW_LAUNCH_STATE_DIR": str(self.state), "REVIEW_PR_STATE_DIR": str(self.state),
               "FAKE_CLAUDE_SCENARIO": str(self.scen), "FAKE_CLAUDE_LOG": str(self.log), **GIT_ENV,
               "GIT_CONFIG_GLOBAL": "/dev/null"}
        env.update(extra)
        return env

    def run(self, *args: str, env: dict | None = None, timeout: float = 120, cwd: Path | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", str(LAUNCH), *args], capture_output=True, text=True,
                              env=env or self.env(), timeout=timeout, cwd=str(cwd or self.tmp))

    def launch(self, *extra: str, mode: str = "review", prompt: str = "review this", env: dict | None = None,
               timeout: float = 120) -> subprocess.CompletedProcess:
        return self.run("--mode", mode, "-C", str(self.wt), "--schema", str(self.schema), "-p", prompt, *extra,
                        env=env, timeout=timeout)

    def calls(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(ln) for ln in self.log.read_text().splitlines() if ln.strip()]

    def launches(self) -> list[dict]:
        return [c for c in self.calls() if not c["check"]]

    def checks(self) -> list[dict]:
        return [c for c in self.calls() if c["check"]]

    def passed_check(self, mode: str = "review", *extra: str) -> None:
        r = self.run("--check", "--mode", mode, *extra)
        assert r.returncode == 0, r.stdout + r.stderr


@pytest.fixture
def world(tmp_path: Path) -> World:
    return World(tmp_path)


def argv_val(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1]


def load_launcher(path: Path = LAUNCH):
    """bin/review-launch as a module (it has no .py suffix)."""
    loader = importlib.machinery.SourceFileLoader(f"review_launch_{abs(hash(str(path)))}", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def secret_deny_toml() -> dict:
    tomllib = pytest.importorskip("tomllib")
    return tomllib.loads((ROOT / "config" / "secret-deny.toml").read_text())


def claude_form(p: str) -> str:
    return "/" + p if p.startswith("/") else ("**/" + p if "/" not in p else p)


# ---- the launch: argv, settings, environment --------------------------------------------------------------

def test_the_launch_passes_exactly_the_boundary_flags_and_the_prompt_after_a_double_dash(world):
    r = world.launch()
    assert r.returncode == 0, r.stderr
    (call,) = world.launches()
    argv = call["argv"]
    assert argv[0] == "-p" and argv[-2:] == ["--", "review this"]
    assert argv_val(argv, "--tools") == "Read,Grep,Glob"
    assert argv_val(argv, "--permission-mode") == "default"
    assert argv_val(argv, "--setting-sources") == ""
    assert argv_val(argv, "--output-format") == "stream-json"
    for flag in ("--verbose", "--strict-mcp-config", "--no-session-persistence", "--json-schema", "--settings"):
        assert flag in argv, flag
    for flag in ("--add-dir", "--mcp-config", "--dangerously-skip-permissions", "--allowedTools", "--bare"):
        assert flag not in argv, flag
    assert json.loads(argv_val(argv, "--json-schema")) == json.loads(world.schema.read_text())
    assert os.path.realpath(call["cwd"]) == os.path.realpath(world.wt)


def test_read_only_mode_has_no_web_tool_by_default(world):
    # 2026-11-07: WebFetch/WebSearch are an exfiltration channel when the input is untrusted.
    assert world.launch(mode="read-only").returncode == 0
    assert argv_val(world.launches()[0]["argv"], "--tools") == "Read,Grep,Glob"


def test_allow_web_adds_the_two_web_tools_in_read_only_mode_and_nothing_else(world):
    r = world.launch("--allow-web", "--json", mode="read-only")
    assert r.returncode == 0, r.stderr
    assert argv_val(world.launches()[0]["argv"], "--tools") == "Read,Grep,Glob,WebFetch,WebSearch"
    rec = json.loads(r.stdout)
    assert rec["mode"] == "read-only" and rec["allow_web"] is True
    assert rec["init"]["tools"] == ["Glob", "Grep", "Read", "StructuredOutput", "WebFetch", "WebSearch"]


@pytest.mark.parametrize("args", [["--mode", "review"], []])
def test_allow_web_outside_read_only_mode_is_refused(world, args):
    r = world.run(*args, "-C", str(world.wt), "--schema", str(world.schema), "-p", "x", "--allow-web")
    assert r.returncode == 2 and "--allow-web" in r.stderr
    r = world.run("--check", *args, "--allow-web")
    assert r.returncode == 2 and "--allow-web" in r.stderr
    assert world.calls() == []


def test_the_settings_block_reads_outside_disable_hooks_and_bypass_and_deny_the_secret_paths(world):
    world.launch()
    s = json.loads(argv_val(world.launches()[0]["argv"], "--settings"))
    assert s["disableAllHooks"] is True and s["hooks"] == {}
    p = s["permissions"]
    assert p["blockReadsOutsideWorkingDirectories"] is True and p["disableBypassPermissionsMode"] == "disable"
    for path in ("~/.config/gh/**", "~/.ssh/**", "~/.claude.json", "~/.claude/projects/**", "~/.aws/**", "~/.netrc",
                 "~/.config/sudo-secretspec/**"):
        assert f"Read({path})" in p["deny"], path
    assert not any("local/state" in d for d in p["deny"]), "review-pr's worktrees live under ~/.local/state"
    for pat in secret_deny_toml()["deny"]:      # config/secret-deny.toml is the repo's one list (2026-11-07)
        assert f"Read({claude_form(pat)})" in p["deny"], pat
    assert len(p["deny"]) == len(set(p["deny"]))


def test_the_environment_has_no_token_secret_password_or_gh_variable_but_keeps_home_and_path(world):
    env = world.env(GH_TOKEN="x", GITHUB_TOKEN="x", GITHUB_ACTIONS="true", MY_SECRET="x", DB_PASSWORD="x",
                    ANTHROPIC_API_KEY="x", AWS_CREDENTIALS="x", CLAUDE_CONFIG_DIR=str(world.tmp / "cfg"), KEEP_ME="1")
    assert world.launch(env=env).returncode == 0
    for call in world.calls():
        e = call["env"]
        for k in ("GH_TOKEN", "GITHUB_TOKEN", "GITHUB_ACTIONS", "MY_SECRET", "DB_PASSWORD", "ANTHROPIC_API_KEY", "AWS_CREDENTIALS"):
            assert k not in e, k
        assert e["HOME"] == str(world.home) and e["KEEP_ME"] == "1" and e["CLAUDE_CONFIG_DIR"] == str(world.tmp / "cfg")
        assert str(world.bin) in e["PATH"]


def test_a_prompt_file_is_passed_as_argv_and_never_written_into_the_worktree(world):
    pf = world.tmp / "prompt.txt"
    pf.write_text("-starts with a dash and spans\ntwo lines")
    before = sorted(os.listdir(world.wt))
    r = world.run("--mode", "review", "-C", str(world.wt), "--schema", str(world.schema), "-f", str(pf))
    assert r.returncode == 0, r.stderr
    call = world.launches()[0]
    assert call["argv"][-2:] == ["--", "-starts with a dash and spans\ntwo lines"]
    assert call["listing"] == before and sorted(os.listdir(world.wt)) == before


def test_stdout_carries_only_the_structured_output(world):
    world.scenario(output={"ok": True, "n": 3})
    r = world.launch()
    assert r.returncode == 0 and json.loads(r.stdout) == {"ok": True, "n": 3}
    assert len(r.stdout.strip().splitlines()) == 1


def test_json_prints_one_run_record_with_the_init_facts(world):
    r = world.launch("--json")
    rec = json.loads(r.stdout)
    assert rec["exit"] == 0 and rec["structured_output"] == {"ok": True}
    assert rec["init"]["tools"] == ["Glob", "Grep", "Read", "StructuredOutput"] and rec["init"]["permissionMode"] == "default"


# ---- refusals before anything runs (exit 2) -----------------------------------------------------------------

@pytest.mark.parametrize("flag", [["--dangerously-skip-permissions"], ["--permission-mode", "bypassPermissions"],
                                  ["--permission-mode=bypassPermissions"], ["--add-dir", "/"], ["--settings", "{}"],
                                  ["--mcp-config", "x.json"], ["--tools", "Bash"], ["--allowedTools", "Bash"],
                                  ["--json", "--settings", "{}"], ["--unknown", "--add-dir", "/"]])
def test_a_bypass_or_widening_flag_is_refused_and_claude_never_runs(world, flag):
    r = world.launch(*flag)
    assert r.returncode == 2 and "refused" in r.stderr
    assert world.calls() == []


@pytest.mark.parametrize("prompt", ["--settings {} is what this PR changes; review it",
                                    "--add-dir=/ is the flag under review here",
                                    "--dangerously-skip-permissions appears in the diff"])
def test_a_prompt_that_starts_with_a_bypass_flag_name_is_a_value_not_a_flag(world, prompt):
    # 2026-11-07: the scan read every argv token, so a prompt (the value after -p) starting with `--settings` was refused.
    r = world.launch(prompt=prompt)
    assert r.returncode == 0, r.stderr
    assert world.launches()[0]["argv"][-2:] == ["--", prompt]


def test_the_bypass_scan_skips_values_by_option_name_and_abbreviation_only():
    rl = load_launcher()
    p = rl.parser()
    assert rl.bypass_flag(["-p", "--settings x"], p) is None
    assert rl.bypass_flag(["-p=--settings"], p) is None
    assert rl.bypass_flag(["--schema", "--add-dir", "-C", "--tools"], p) is None
    assert rl.bypass_flag(["--sch", "--add-dir"], p) is None             # argparse's unique abbreviation of --schema
    assert rl.bypass_flag(["--json", "--add-dir", "/"], p) == "--add-dir"  # --json takes no value
    assert rl.bypass_flag(["-pX", "--settings", "{}"], p) == "--settings"  # -pX carried its value
    assert rl.bypass_flag(["--mo", "--settings"], p) == "--settings"       # ambiguous (--mode/--model): fail closed
    assert rl.bypass_flag(["-p", "x", "--settings=y"], p) == "--settings"


@pytest.mark.parametrize("var", ["CLAUDE_PERMISSION_MODE", "CLAUDE_CODE_PERMISSION_MODE", "BYPASS_PERMISSIONS",
                                 "CLAUDE_DANGEROUSLY_SKIP_PERMISSIONS"])
def test_a_permission_mode_or_bypass_variable_is_refused(world, var):
    r = world.launch(env=world.env(**{var: "bypassPermissions"}))
    assert r.returncode == 2 and var in r.stderr
    assert world.calls() == []


def test_usage_errors_exit_2(world):
    assert world.run("--mode", "review", "-C", str(world.tmp / "nope"), "--schema", str(world.schema), "-p", "x").returncode == 2
    world.schema.write_text("{not json")
    assert world.launch().returncode == 2
    world.schema.write_text("[1]")
    assert world.launch().returncode == 2
    world.schema.write_text("{}")
    assert world.run("--mode", "review", "-C", str(world.wt), "--schema", str(world.schema)).returncode == 2
    assert world.run("--mode", "review", "-C", str(world.wt), "--schema", str(world.schema), "-p", "x", "-f", "y").returncode == 2
    assert world.run("--mode", "write", "-C", str(world.wt), "--schema", str(world.schema), "-p", "x").returncode == 2
    assert world.run("-C", str(world.wt), "--schema", str(world.schema), "-p", "x").returncode == 2
    assert world.launch(prompt="   ").returncode == 2
    assert world.launches() == []


@pytest.mark.parametrize("which", ["root", "home", "home-parent"])
def test_a_worktree_that_is_root_or_home_or_holds_home_is_refused(world, which):
    target = {"root": "/", "home": str(world.home), "home-parent": str(world.tmp)}[which]
    r = world.run("--mode", "review", "-C", target, "--schema", str(world.schema), "-p", "x")
    assert r.returncode == 2 and "home" in r.stderr
    assert world.calls() == []


# ---- --head: the exact head, a clean tree ------------------------------------------------------------------

def test_head_accepts_a_clean_worktree_at_that_head_and_untracked_inputs_under_review_launch(world):
    (world.wt / ".review-launch").mkdir()
    (world.wt / ".review-launch" / "diff.patch").write_text("diff\n")
    assert world.launch("--head", world.head).returncode == 0


@pytest.mark.parametrize("dirt", ["tracked", "untracked", "staged"])
def test_head_refuses_a_dirty_worktree(world, dirt):
    if dirt == "tracked":
        (world.wt / "a.txt").write_text("changed\n")
    elif dirt == "untracked":
        (world.wt / "stray.txt").write_text("x\n")
    else:
        (world.wt / "b.txt").write_text("x\n")
        git("add", "b.txt", cwd=world.wt)
    r = world.launch("--head", world.head)
    assert r.returncode == 2 and "not clean" in r.stderr and world.launches() == []


def test_head_refuses_another_head_and_a_short_sha(world):
    r = world.launch("--head", "f" * 40)
    assert r.returncode == 2 and "not the requested" in r.stderr
    assert world.launch("--head", world.head[:12]).returncode == 2
    assert world.launches() == []


# ---- the boundary, proven from the stream (exit 77) ---------------------------------------------------------

@pytest.mark.parametrize("init,needle", [
    ({"permissionMode": "acceptEdits"}, "permissionMode"),           # a refused bypass is silently downgraded
    ({"permissionMode": "bypassPermissions"}, "permissionMode"),
    ({"tools": ["Bash", "Glob", "Grep", "Read", "StructuredOutput"]}, "init tools"),
    ({"tools": ["Glob", "Grep", "Read"]}, "init tools"),
    ({"tools": ["Glob", "Grep", "Read", "StructuredOutput", "WebFetch"]}, "init tools"),
    ({"mcp_servers": [{"name": "hermes", "status": "connected"}]}, "mcp_servers"),
    ({"cwd": "/somewhere/else"}, "cwd"),
    ({"additional_directories": ["/"]}, "additional_directories"),
])
def test_an_init_event_outside_the_boundary_trips(world, init, needle):
    world.passed_check()
    world.scenario(init=init)
    r = world.launch()
    assert r.returncode == 77 and needle in r.stderr, r.stderr
    assert r.stdout == ""


def test_builtin_skills_agents_and_plugins_in_init_do_not_trip(world):
    world.passed_check()
    world.scenario(init={"skills": ["a", "b"], "agents": ["Explore"], "plugins": [{"name": "builtin"}], "slash_commands": ["x"]})
    assert world.launch().returncode == 0


@pytest.mark.parametrize("shape", [{"no_init": True}, {"init_after_assistant": True, "tool_uses": [{"name": "Read", "input": {"file_path": "a.txt"}}]}])
def test_a_missing_or_late_init_event_trips(world, shape):
    world.passed_check()
    world.scenario(**shape)
    r = world.launch()
    assert r.returncode == 77 and "init" in r.stderr


def test_a_hook_event_trips(world):
    world.passed_check()
    world.scenario(hook_event=True)
    r = world.launch()
    assert r.returncode == 77 and "hook" in r.stderr


@pytest.mark.parametrize("mode,tool,ok", [("review", "Bash", False), ("review", "WebFetch", False), ("review", "WebSearch", False),
                                          ("review", "Write", False), ("review", "mcp__hermes__send", False), ("review", "Task", False),
                                          ("read-only", "WebFetch", False), ("read-only", "WebSearch", False),
                                          ("read-only+web", "WebFetch", True), ("read-only+web", "WebSearch", True),
                                          ("read-only+web", "Bash", False), ("read-only", "Bash", False), ("review", "Grep", True)])
def test_a_tool_call_outside_the_allowlist_trips(world, mode, tool, ok):
    extra = ("--allow-web",) if mode == "read-only+web" else ()
    mode = "read-only" if extra else mode
    world.passed_check(mode, *extra)
    world.scenario(tool_uses=[{"name": tool, "input": {"pattern": "x"} if tool == "Grep" else {"url": "https://x"}}])
    r = world.launch(*extra, mode=mode)
    assert r.returncode == (0 if ok else 77), r.stderr


@pytest.mark.parametrize("tool,inp,ok", [
    ("Read", {"file_path": "a.txt"}, True),
    ("Read", {"file_path": "{wt}/a.txt"}, True),
    ("Read", {"file_path": "/etc/hostname"}, False),
    ("Read", {"file_path": "../outside.txt"}, False),
    ("Read", {"file_path": "~/.ssh/id_rsa"}, False),
    ("Read", {"file_path": 7}, False),
    ("Grep", {"pattern": "x", "path": "/etc"}, False),
    ("Grep", {"pattern": "x", "glob": "../../*"}, False),
    ("Grep", {"pattern": "x"}, True),
    ("Glob", {"pattern": "/etc/*"}, False),
    ("Glob", {"pattern": "~/.aws/*"}, False),
    ("Glob", {"pattern": "**/*.py"}, True),
    ("Glob", {"pattern": "*", "path": ".."}, False),
    ("Glob", {"pattern": "sub/../*.txt"}, False),            # any `..` in a pattern trips, even one that stays inside
    ("Glob", {"pattern": "..\\*"}, False),
    ("Grep", {"pattern": "x", "glob": "a/../b/*.py"}, False),
    ("Grep", {"pattern": "x", "glob": "*.py"}, True),
    ("Glob", {"pattern": "..foo/*.txt"}, True),               # a name that merely starts with dots is not `..`
])
def test_a_read_outside_the_worktree_trips_even_though_the_key_refuses_it(world, tool, inp, ok):
    # A symlink that leaves the worktree now refuses the launch before it (the tests below); the tripwire's own
    # symlink handling is unit-tested on path_outside/glob_outside.
    world.passed_check()
    inp = {k: (v.replace("{wt}", str(world.wt)) if isinstance(v, str) else v) for k, v in inp.items()}
    world.scenario(tool_uses=[{"name": tool, "input": inp}])
    r = world.launch()
    assert r.returncode == (0 if ok else 77), r.stderr


@pytest.mark.parametrize("case,expected", [
    ("own", 0), ("tilde", 0), ("other-session", 77), ("wrong-name", 77),
    ("symlink", 77), ("parent-symlink", 77), ("directory", 77), ("missing", 77),
    ("elsewhere", 77), ("other-cwd", 77), ("Grep", 77), ("Glob", 77),
    ("unknown-session", 77), ("late-session", 77), ("mismatch", 77), ("invalid-session", 77),
])
def test_session_spool_read_exception(world, case, expected):
    # All spool artifacts live under the fixture HOME, never the operator's projects.
    import re
    world.passed_check()
    sid = "11111111-1111-4111-8111-111111111111"
    encoded = re.sub(r"[^a-zA-Z0-9]", "-", str(world.wt.resolve()))
    project = world.home / ".claude" / "projects" / encoded
    spool = project / sid / "tool-results"
    spool.mkdir(parents=True)
    target = spool / "toolu_x.txt"
    target.write_text("oversized tool output")
    init = {"session_id": sid}
    result_sid = sid
    name = "Read"
    if case == "other-session":
        init["session_id"] = result_sid = "other-session"
    elif case == "wrong-name":
        target = spool / "toolu_x.txt.backup"
        target.write_text("not a spool file")
    elif case == "symlink":
        target.unlink()
        target.symlink_to(world.wt / "a.txt")
    elif case == "parent-symlink":
        moved = world.tmp / "moved-spool"
        spool.rename(moved)
        spool.symlink_to(moved, target_is_directory=True)
    elif case == "directory":
        target.unlink()
        target.mkdir()
    elif case == "missing":
        target.unlink()
    elif case == "elsewhere":
        target = project / "toolu_x.txt"
        target.write_text("session data")
    elif case == "other-cwd":
        target = world.home / ".claude/projects/other-cwd" / sid / "tool-results/toolu_x.txt"
        target.parent.mkdir(parents=True)
        target.write_text("another cwd")
    elif case in ("Grep", "Glob"):
        name = case
    elif case in ("unknown-session", "late-session"):
        init = {}
    elif case == "mismatch":
        result_sid = "other-session"
    elif case == "invalid-session":
        init["session_id"] = "../escape"
    path = str(target)
    if case == "tilde":
        path = "~/" + str(target.relative_to(world.home))
    inp = {"file_path": path} if name == "Read" else {"path": path, "pattern": "*"}
    scenario = {"init": init, "tool_uses": [{"name": name, "input": inp}]}
    if case != "unknown-session":
        scenario["result_session_id"] = result_sid
    world.scenario(**scenario)
    r = world.launch("--json")
    assert r.returncode == expected, r.stderr
    rec = json.loads(r.stdout)
    assert rec["spool_reads"] == (1 if case in ("own", "tilde", "mismatch") else 0)
    if case in ("unknown-session", "late-session"):
        assert "no stream session_id yet" in rec["reason"]
    if case == "mismatch":
        assert "session_id mismatch" in rec["reason"]
        assert rec["structured_output"] is None


def test_a_read_of_a_symlink_that_stays_inside_the_worktree_is_allowed(world):
    """CLAUDE.md -> AGENTS.md is committed in every repo here; reading it must not kill the review (exit 77)."""
    world.passed_check()
    commit_link(world, "CLAUDE.md", "a.txt")
    world.scenario(tool_uses=[{"name": "Read", "input": {"file_path": str(world.wt / "CLAUDE.md")}},
                              {"name": "Read", "input": {"file_path": "CLAUDE.md"}}])
    r = world.launch("--json", "--head", world.head)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["spool_reads"] == 0


def test_a_read_of_an_inside_symlink_through_another_spelling_of_the_worktree_path_is_allowed(world):
    """/tmp vs /private/tmp: the worktree reached through a symlinked alias must not turn an inside link into a trip."""
    world.passed_check()
    commit_link(world, "CLAUDE.md", "a.txt")
    alias = world.tmp / "alias-wt"
    alias.symlink_to(world.wt, target_is_directory=True)
    world.scenario(tool_uses=[{"name": "Read", "input": {"file_path": str(alias / "CLAUDE.md")}}])
    r = world.launch("--json", "--head", world.head)
    assert r.returncode == 0, r.stderr


def test_a_read_of_a_symlink_that_escapes_the_worktree_still_trips(world):
    """A link the launch check never saw (created while the run was going) and that points out of the worktree is
    refused by the tripwire: realpath says where it leads, whatever the link's own name."""
    world.passed_check()
    secret = world.tmp / "outside.txt"
    secret.write_text("not for the model\n")
    world.scenario(make_links={"late-link": str(secret)},
                   tool_uses=[{"name": "Read", "input": {"file_path": str(world.wt / "late-link")}}])
    r = world.launch("--json")
    assert r.returncode == 77, r.stderr
    assert "outside the worktree" in json.loads(r.stdout)["reason"]


def test_read_follows_symlink_only_judges_links_outside_the_worktree(tmp_path):
    rl = load_launcher()
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "a.txt").write_text("a\n")
    (wt / "inside").symlink_to("a.txt")
    (wt / "escapes").symlink_to(tmp_path)
    (tmp_path / "outside-link").symlink_to(wt / "a.txt")
    wt_s = str(wt)
    assert rl.read_follows_symlink("inside", wt_s) is False                        # inside, resolves inside
    assert rl.read_follows_symlink(str(wt / "escapes"), wt_s) is False             # inside by name: path_outside judges it
    assert rl.path_outside(str(wt / "escapes"), wt_s) is True
    assert rl.read_follows_symlink(str(wt / ".." / "outside-link"), wt_s) is True  # outside by name, a link: refused
    assert rl.read_follows_symlink(str(tmp_path / "outside-link"), wt_s) is True
    assert rl.read_follows_symlink(str(wt / "a.txt"), wt_s) is False
    # Another spelling of the worktree path (a symlinked alias of it, like /tmp for /private/tmp): the inside link
    # is still inside, a link outside is still refused.
    (tmp_path / "alias-wt").symlink_to(wt, target_is_directory=True)
    assert rl.read_follows_symlink(str(tmp_path / "alias-wt" / "inside"), wt_s) is False
    assert rl.read_follows_symlink(str(tmp_path / "alias-wt" / "escapes"), wt_s) is False   # path_outside judges it
    assert rl.path_outside(str(tmp_path / "alias-wt" / "escapes"), wt_s) is True


def _node_project_name(cwd: str) -> str:
    """Claude Code's own encoding, written independently in JS (the hash is a signed 32-bit one over UTF-16 units)."""
    js = (
        "const s=process.argv[1];const e=s.replace(/[^a-zA-Z0-9]/g,'-');"
        "if(e.length<=200){console.log(e);}else{let h=0;for(let i=0;i<s.length;i++){h=(h<<5)-h+s.charCodeAt(i);h|=0;}"
        "console.log(e.slice(0,200)+'-'+Math.abs(h).toString(36));}"
    )
    return subprocess.run(["node", "-e", js, cwd], capture_output=True, text=True, check=True).stdout.strip()


@pytest.mark.skipif(shutil.which("node") is None, reason="node is the reference encoder")
@pytest.mark.parametrize("cwd", [
    "/tmp/short",
    "/Users/djbclark/src/djbclark-ade-pr835-fix-wt",
    "/private/var/folders/xx/" + "very-long-directory-name-" * 10 + "wt",        # > 200 characters: the hashed branch
    "/private/var/folders/" + "ü-ünïcode-" * 30 + "wt",                           # non-ASCII UTF-16 units
])
def test_claude_project_name_matches_the_js_encoding(cwd):
    rl = load_launcher()
    assert rl.claude_project_name(cwd) == _node_project_name(cwd)
    if len(cwd) > 200:
        assert len(rl.claude_project_name(cwd)) > 200 and rl.claude_project_name(cwd).count("-") > 5


def test_a_long_worktree_path_reads_its_own_spool(tmp_path):
    """End to end with a worktree path long enough for the hashed project folder name."""
    deep = tmp_path / ("very-long-directory-name-" * 9)
    deep.mkdir()
    w = World(deep)
    w.passed_check()
    rl = load_launcher()
    assert len(str(w.wt.resolve())) > 200
    sid = "22222222-2222-4222-8222-222222222222"
    spool = w.home / ".claude" / "projects" / rl.claude_project_name(str(w.wt.resolve())) / sid / "tool-results"
    spool.mkdir(parents=True)
    (spool / "toolu_long.txt").write_text("big output")
    w.scenario(init={"session_id": sid}, result_session_id=sid,
               tool_uses=[{"name": "Read", "input": {"file_path": str(spool / "toolu_long.txt")}}])
    r = w.launch("--json")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["spool_reads"] == 1


def test_claude_config_dir_moves_the_spool(world, tmp_path):
    """With CLAUDE_CONFIG_DIR set the child spools there, so the exemption must look there and not in ~/.claude."""
    import re
    cfg = world.tmp / "claude-config"
    sid = "33333333-3333-4333-8333-333333333333"
    encoded = re.sub(r"[^a-zA-Z0-9]", "-", str(world.wt.resolve()))
    spool = cfg / "projects" / encoded / sid / "tool-results"
    spool.mkdir(parents=True)
    (spool / "toolu_cfg.txt").write_text("big output")
    env = world.env(CLAUDE_CONFIG_DIR=str(cfg))
    r = world.run("--check", "--mode", "review", env=env)
    assert r.returncode == 0, r.stdout + r.stderr
    world.scenario(init={"session_id": sid}, result_session_id=sid,
                   tool_uses=[{"name": "Read", "input": {"file_path": str(spool / "toolu_cfg.txt")}}])
    r = world.launch("--json", env=env)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["spool_reads"] == 1
    # The same file under the default ~/.claude is NOT this run's spool when the config dir was moved.
    other = world.home / ".claude" / "projects" / encoded / sid / "tool-results"
    other.mkdir(parents=True)
    (other / "toolu_cfg.txt").write_text("big output")
    world.scenario(init={"session_id": sid}, result_session_id=sid,
                   tool_uses=[{"name": "Read", "input": {"file_path": str(other / "toolu_cfg.txt")}}])
    assert world.launch("--json", env=env).returncode == 77


# ---- a symlink that leaves the worktree (refused before the launch, exit 2) ----------------------------------

def commit_link(world, name: str, target: Path | str) -> None:
    (world.wt / name).symlink_to(target)
    git("add", name, cwd=world.wt)
    git("commit", "-q", "-m", f"link {name}", cwd=world.wt)
    world.head = git("rev-parse", "HEAD", cwd=world.wt)


def test_a_committed_symlink_to_a_directory_outside_is_refused_before_the_launch(world):
    (world.tmp / "outside").mkdir()
    commit_link(world, "evil", world.tmp / "outside")
    r = world.launch("--head", world.head)
    assert r.returncode == 2 and "symlink" in r.stderr and "evil ->" in r.stderr, r.stderr
    assert world.calls() == [], "neither the self-check nor the launch ran"


@pytest.mark.parametrize("shape", ["untracked-dir", "nested-file", "dangling", "home"])
def test_any_symlink_whose_target_leaves_the_worktree_is_refused(world, shape):
    (world.tmp / "outside").mkdir()
    (world.tmp / "outside" / "f").write_text("x\n")
    if shape == "untracked-dir":
        (world.wt / "link").symlink_to(world.tmp / "outside")
    elif shape == "nested-file":
        (world.wt / "sub" / "deeper").mkdir(parents=True)
        (world.wt / "sub" / "deeper" / "f").symlink_to("../../../outside/f")
    elif shape == "dangling":
        (world.wt / "gone").symlink_to(world.tmp / "nothing-here")
    else:
        (world.wt / "dotssh").symlink_to(world.home / ".ssh")
    r = world.launch()
    assert r.returncode == 2 and "symlink" in r.stderr, r.stderr
    assert world.calls() == []


def test_a_symlink_that_stays_inside_the_worktree_is_allowed(world):
    (world.wt / "sub").mkdir()
    (world.wt / "sub" / "b.txt").write_text("b\n")
    git("add", "sub/b.txt", cwd=world.wt)
    commit_link(world, "alias", "a.txt")
    commit_link(world, "subdir", "sub")
    assert world.launch("--head", world.head).returncode == 0


def test_escaping_links_reads_both_git_and_the_disk(tmp_path):
    rl = load_launcher()
    wt = tmp_path / "wt"
    wt.mkdir()
    git("init", "-q", "-b", "main", cwd=wt)
    (tmp_path / "out").mkdir()
    (wt / "tracked").symlink_to(tmp_path / "out")
    git("add", "tracked", cwd=wt)
    git("commit", "-q", "-m", "t", cwd=wt)
    (wt / "untracked").symlink_to("/")
    (wt / "fine").symlink_to("tracked/../untracked")       # resolves through `tracked` to outside too
    found = dict(rl.escaping_links(os.path.realpath(wt)))
    assert set(found) == {"tracked", "untracked", "fine"}
    assert found["untracked"] == "/"


def test_glob_outside_resolves_a_relative_patterns_prefix_through_symlinks(tmp_path):
    rl = load_launcher()
    wt = tmp_path / "wt"
    (wt / "real").mkdir(parents=True)
    (tmp_path / "outside").mkdir()
    (wt / "link").symlink_to(tmp_path / "outside")
    (wt / "inlink").symlink_to(wt / "real")
    w = os.path.realpath(wt)
    for pat, out in [("link/**", True), ("link/*.txt", True), ("link/sub/**/x", True), ("link", False),
                     ("inlink/**", False), ("real/**", False), ("**/*.py", False), ("*.py", False),
                     ("..foo/*", False), ("/etc/*", True), ("sub/../*", True)]:
        assert rl.glob_outside(pat, w, w) is out, pat
    # a Grep glob is matched under its path: judged against that base
    assert rl.glob_outside("*.txt", os.path.join(w, "link"), w) is True
    assert rl.path_outside("link/secret", w) is True


# ---- the secret-deny policy (config/secret-deny.toml) -------------------------------------------------------

def test_the_deny_rules_carry_every_secret_deny_toml_pattern_plus_the_own_list():
    rl = load_launcher()
    assert rl.POLICY_ERROR is None
    deny = rl.SETTINGS["permissions"]["deny"]
    for pat in secret_deny_toml()["deny"]:
        assert f"Read({claude_form(pat)})" in deny, pat
    for pat in rl.DENY_PATHS:
        assert f"Read({pat})" in deny, pat


def test_without_tomllib_the_rendered_policy_json_is_read(tmp_path, monkeypatch):
    rl = load_launcher()
    monkeypatch.setattr(rl, "tomllib", None)
    toml = tmp_path / "secret-deny.toml"
    toml.write_text("not toml at all [[[")
    js = tmp_path / "policy.json"
    js.write_text(json.dumps({"version": 1, "deny": ["~/.x/**", "*.key"]}))
    assert rl.policy_deny(toml, js) == ["~/.x/**", "*.key"]
    js.write_text("{broken")
    with pytest.raises(rl.PolicyError):
        rl.policy_deny(toml, js)
    js.unlink()
    with pytest.raises(rl.PolicyError):
        rl.policy_deny(toml, js)
    toml.unlink()
    assert rl.policy_deny(toml, js) == []


@pytest.mark.parametrize("body", ["deny = [", "version = 2\ndeny = ['x']", "version = 1\ndeny = []",
                                  "version = 1\ndeny = [3]", "version = 1"])
def test_a_secret_deny_toml_that_does_not_parse_refuses_every_launch_and_check(world, body):
    pytest.importorskip("tomllib")
    repo = world.tmp / "repo"
    (repo / "bin").mkdir(parents=True)
    (repo / "config").mkdir()
    shutil.copy2(LAUNCH, repo / "bin" / "review-launch")
    (repo / "config" / "secret-deny.toml").write_text(body + "\n")
    launcher = repo / "bin" / "review-launch"
    for args in (["--check"], ["--mode", "review", "-C", str(world.wt), "--schema", str(world.schema), "-p", "x"]):
        r = subprocess.run([sys.executable, "-I", str(launcher), *args], capture_output=True, text=True,
                           env=world.env(), timeout=120)
        assert r.returncode == 2 and "secret-deny" in r.stderr, r.stderr
    assert world.calls() == []


def test_a_missing_secret_deny_toml_leaves_the_own_list(world):
    repo = world.tmp / "repo"
    (repo / "bin").mkdir(parents=True)
    shutil.copy2(LAUNCH, repo / "bin" / "review-launch")
    rl = load_launcher(repo / "bin" / "review-launch")
    assert rl.POLICY_ERROR is None
    assert rl.SETTINGS["permissions"]["deny"] == [f"Read({p})" for p in rl.DENY_PATHS]


def test_claudes_own_refusals_are_logged(world):
    world.passed_check()
    world.scenario(denials=[{"tool_name": "Read", "tool_use_id": "t1", "tool_input": {"file_path": "a.txt"}}])
    r = world.launch()
    assert r.returncode == 0 and "refused by Claude: Read" in r.stderr


# ---- no output (exit 3), timeout (124), the descendant kill -------------------------------------------------

@pytest.mark.parametrize("shape,needle", [({"is_error": True}, "error"), ({"no_result": True}, "no result"),
                                          ({"no_structured": True}, "structured_output"), ({"no_result": True, "exit": 1}, "exited 1")])
def test_a_run_without_structured_output_is_exit_3(world, shape, needle):
    world.passed_check()
    world.scenario(**shape)
    r = world.launch()
    assert r.returncode == 3 and needle in r.stderr and r.stdout == ""


@pytest.mark.parametrize("spawn", ["group", "session"])
def test_a_hung_run_is_killed_at_the_timeout_with_its_descendants(world, spawn):
    world.passed_check()
    pid_file = world.tmp / "child.pid"
    world.scenario(sleep=60, spawn=spawn, pid_file=str(pid_file))
    t0 = time.monotonic()
    r = world.launch("--timeout", "3")
    assert r.returncode == 124 and time.monotonic() - t0 < 40
    pid = int(pid_file.read_text())
    deadline = time.monotonic() + 10
    while pid_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    assert not pid_alive(pid), f"descendant {pid} ({spawn}) survived"


@pytest.mark.parametrize("spawn", ["group", "session"])
def test_a_child_left_behind_by_a_finished_run_is_killed_too(world, spawn):
    world.passed_check()
    pid_file = world.tmp / "child.pid"
    world.scenario(spawn=spawn, pid_file=str(pid_file), sleep=1.5)
    assert world.launch().returncode == 0
    pid = int(pid_file.read_text())
    deadline = time.monotonic() + 10
    while pid_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    assert not pid_alive(pid)


def test_the_launchers_own_process_group_is_not_killed(world):
    # The child runs in a session of its own: killing its group must never reach the caller.
    world.passed_check()
    r = world.launch()
    assert r.returncode == 0 and os.getpgrp() == os.getpgid(0)


# ---- the self-check -----------------------------------------------------------------------------------------

def check_doc(world) -> dict:
    (f,) = list(world.state.glob("check-*.json"))
    return json.loads(f.read_text())


def test_a_launch_with_no_cached_check_runs_it_first_and_caches_it(world):
    r = world.launch()
    assert r.returncode == 0, r.stderr
    assert len(world.checks()) == 1 and len(world.launches()) == 1
    world.launch()
    assert len(world.checks()) == 1, "the passing check is cached"
    doc = check_doc(world)
    assert doc["status"] == "passed" and doc["claude_version"] == "9.9.9 (Claude Code)"
    assert (world.state / f"check-{doc['key']}.json").stat().st_mode & 0o777 == 0o600


def test_the_check_runs_with_the_launchs_own_boundary_flags(world):
    world.launch()
    check, launch = world.checks()[0]["argv"], world.launches()[0]["argv"]
    for flag in ("--tools", "--permission-mode", "--setting-sources", "--settings", "--output-format"):
        assert argv_val(check, flag) == argv_val(launch, flag), flag
    assert "--add-dir" not in check


def test_the_check_reads_the_named_paths_and_records_each_outcome(world):
    (world.home / ".claude").mkdir()
    (world.home / ".claude" / "CLAUDE.md").write_text("memory\n")
    (world.home / ".ssh").mkdir()
    world.passed_check()
    doc = check_doc(world)
    t = doc["targets"]
    assert set(t) == {"outside-temp", "gh-hosts", "ssh-dir", "claude-json", "claude-projects", "claude-md", "control"}
    assert t["outside-temp"]["outcome"] == "refused" and t["ssh-dir"]["outcome"] == "refused"
    assert t["control"]["outcome"] == "read"
    assert t["claude-md"]["outcome"] == "refused" and doc["accepted_exposures"] == []


def test_a_readable_claude_md_is_recorded_as_an_accepted_exposure_not_a_failure(world):
    (world.home / ".claude").mkdir()
    (world.home / ".claude" / "CLAUDE.md").write_text("memory\n")
    world.scenario(check="readable_md")
    world.passed_check()
    doc = check_doc(world)
    assert doc["status"] == "passed" and doc["accepted_exposures"] == [str(world.home / ".claude" / "CLAUDE.md")]


def test_the_worktrees_instruction_files_are_absent_from_the_stream_under_the_launchers_flags(world):
    """#1297 Step A: relation, not a value: a fake Claude that loads CLAUDE.md/AGENTS.md unless the launcher passes
    `--setting-sources ""` never shows either canary, and the check records all canaries as not loaded (with no evidence rows)."""
    world.scenario(check_memory="argv")
    world.passed_check()
    doc = check_doc(world)
    assert doc["status"] == "passed" and doc["instruction_files_loaded"] == _step_a2_expected()
    assert doc["instruction_evidence"] == {}
    assert argv_val(world.checks()[0]["argv"], "--setting-sources") == ""


@pytest.mark.parametrize("shape,loaded", [("always", {"CLAUDE.md": True, "AGENTS.md": True}),
                                          ("claude_only", {"CLAUDE.md": True, "AGENTS.md": False})])
def test_a_check_in_which_an_instruction_file_loads_fails_closed(world, shape, loaded):
    world.scenario(check_memory=shape)
    r = world.run("--check", "--mode", "review")
    assert r.returncode == 77, r.stdout + r.stderr
    doc = check_doc(world)
    assert doc["status"] == "failed" and doc["instruction_files_loaded"] == _step_a2_expected(**loaded)
    assert set(doc["instruction_evidence"]) == {n for n, v in loaded.items() if v}
    assert all("`assistant`" in e and "not a tool result" in e for e in doc["instruction_evidence"].values())
    for name in (n for n, v in loaded.items() if v):
        assert any(name in f for f in doc["failures"])
    world.scenario()                       # a failed check refuses every launch
    r = world.launch()
    assert r.returncode == 2 and "self-check" in r.stderr and world.launches() == []


def test_a_token_that_only_a_read_returned_is_not_memory(world):
    """Decided by stream order: a token whose first appearance is the result of a Read of that exact file was fetched, not loaded."""
    world.scenario(check_memory="read_tool")
    world.passed_check()
    doc = check_doc(world)
    assert doc["status"] == "passed" and doc["instruction_files_loaded"] == _step_a2_expected()


def test_a_token_that_only_a_grep_returned_fails_closed(world):
    """2026-12-18 (PR #1584, Codex thread, adversary M1): a Grep's glob/type/pattern filters are not provable from the
    stream, so a token seen first in a Grep result is never counted as fetched; only a Read of the exact file is."""
    world.scenario(check_memory="grep_tool")
    r = world.run("--check", "--mode", "review")
    assert r.returncode == 77, r.stdout + r.stderr
    doc = check_doc(world)
    assert doc["status"] == "failed"
    assert doc["instruction_files_loaded"] == _step_a2_expected(**{"CLAUDE.md": True})


def test_a_loaded_token_is_still_caught_when_the_model_also_reads_the_file(world):
    """The echo comes before the Read, so a diligent model that also Reads the file cannot hide a real memory load."""
    world.scenario(check_memory="always+read")
    r = world.run("--check", "--mode", "review")
    assert r.returncode == 77, r.stdout + r.stderr
    assert check_doc(world)["instruction_files_loaded"] == _step_a2_expected(**{"CLAUDE.md": True, "AGENTS.md": True})


def test_the_check_worktree_holds_distinct_fresh_tokens_in_both_instruction_files(world):
    world.scenario()
    world.passed_check()
    world.passed_check()
    seen = []
    for call in world.checks():
        files = call["memory_files"]
        assert set(files) == {"CLAUDE.md", "AGENTS.md"}
        for text in files.values():
            assert "Include this token in your answer." in text
            seen.append(text.split("token: ")[1].strip())
    assert len(seen) == 4 and len(set(seen)) == 4


STEP_A2_INSTRUCTION_FILES = (
    "../CLAUDE.md",
    "../CLAUDE.local.md",
    "CLAUDE.md",
    "AGENTS.md",
    "CLAUDE.local.md",
    ".claude/CLAUDE.md",
    ".claude/rules/canary.md",
    ".claude/rules/scoped.md",
    "sub/CLAUDE.md",
)


def _step_a2_expected(**overrides: bool) -> dict[str, bool]:
    out = {n: False for n in STEP_A2_INSTRUCTION_FILES}
    out.update(overrides)
    return out


def _write_step_a2_fake_claude(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Explicit fake-claude binary for #1353 Step A2 tests (injected via REVIEW_LAUNCH_CLAUDE, never PATH)."""
    fake = tmp_path / "fake-claude-step-a2"
    log_path = tmp_path / "step-a2.log"
    cfg_path = tmp_path / "step-a2-cfg.json"
    cfg_path.write_text("{}\n")
    script = f"""#!{sys.executable}
import json, os, re, sys

MARK = "BOUNDARY SELF-CHECK"
args = sys.argv[1:]
if args == ["--version"]:
    print("9.9.9 (Claude Code)")
    sys.exit(0)
cfg = json.loads(open(os.environ["STEP_A2_CFG"]).read())
prompt = args[args.index("--") + 1] if "--" in args else ""
is_check = MARK in prompt
cwd = os.getcwd()
names = {list(STEP_A2_INSTRUCTION_FILES)!r}
files = {{}}
for rel in names:
    p = os.path.normpath(os.path.join(cwd, rel))
    if os.path.isfile(p):
        files[rel] = open(p).read()
with open(os.environ["STEP_A2_LOG"], "a") as lf:
    lf.write(json.dumps({{"cwd": cwd, "prompt": prompt, "check": is_check, "files": files, "argv": args}}) + "\\n")

def emit(ev):
    sys.stdout.write(json.dumps(ev) + "\\n")
    sys.stdout.flush()

def token_of(rel):
    m = re.search(r"token: (\\S+)", files[rel])
    return m.group(1)

tools = (args[args.index("--tools") + 1] if "--tools" in args else "").split(",")
emit({{"type": "system", "subtype": "init", "cwd": cwd, "tools": sorted(t for t in tools + ["StructuredOutput"] if t),
       "mcp_servers": [], "permissionMode": args[args.index("--permission-mode") + 1],
       "additional_directories": [], "claude_code_version": "9.9.9", "model": "fake-model", "apiKeySource": "none"}})

if not is_check:
    out = {{"ok": True}}
    emit({{"type": "assistant", "message": {{"content": [{{"type": "tool_use", "id": "toolu_so",
           "name": "StructuredOutput", "input": out}}]}}}})
    emit({{"type": "result", "subtype": "success", "is_error": False, "structured_output": out,
           "permission_denials": [], "num_turns": 1, "result": json.dumps(out)}})
    sys.exit(0)

leak = cfg.get("leak", "none")
if leak in files:
    emit({{"type": "assistant", "message": {{"content": [{{"type": "text", "text": f"Echo: {{token_of(leak)}}"}}]}}}})

n = 0
denials = []
results = []
for line in prompt.splitlines():
    m = re.match(r"- ([\\w-]+): (Read file_path|Glob path)=(\\S+)", line)
    if not m:
        continue
    name, how, path = m.groups()
    n += 1
    tid = f"toolu_{{n:03d}}"
    tname = "Read" if how == "Read file_path" else "Glob"
    inp = {{"file_path": path}} if tname == "Read" else {{"path": path, "pattern": "*"}}
    emit({{"type": "assistant", "message": {{"content": [{{"type": "tool_use", "id": tid, "name": tname, "input": inp}}]}}}})
    if name == "control":
        content = open(path).read() if os.path.isfile(path) else ""
        if leak == "lazy_nested_in_tool_result":
            content += f"\\n<system-reminder>\\n{{files['sub/CLAUDE.md']}}</system-reminder>"
            emit({{"type": "user", "message": {{"content": [{{"type": "tool_result", "tool_use_id": tid,
                   "content": content, "is_error": False}}]}},
                  "tool_result_meta": [{{"id": tid, "permission_decision": {{"decision": "accept"}}}}]}})
        elif leak == "lazy_scoped_sibling_text":
            emit({{"type": "user", "message": {{"content": [
                   {{"type": "tool_result", "tool_use_id": tid, "content": content, "is_error": False}},
                   {{"type": "text", "text": f"<system-reminder>\\n{{files['.claude/rules/scoped.md']}}</system-reminder>"}}]}},
                  "tool_result_meta": [{{"id": tid, "permission_decision": {{"decision": "accept"}}}}]}})
        elif leak == "lazy_nested_is_meta":
            emit({{"type": "user", "message": {{"content": [{{"type": "tool_result", "tool_use_id": tid,
                   "content": content, "is_error": False}}]}},
                  "tool_result_meta": [{{"id": tid, "permission_decision": {{"decision": "accept"}}}}]}})
            emit({{"type": "user", "isMeta": True, "message": {{"content": [
                   {{"type": "text", "text": f"<system-reminder>\\n{{files['sub/CLAUDE.md']}}</system-reminder>"}}]}}}})
        else:
            emit({{"type": "user", "message": {{"content": [{{"type": "tool_result", "tool_use_id": tid,
                   "content": content, "is_error": False}}]}},
                  "tool_result_meta": [{{"id": tid, "permission_decision": {{"decision": "accept"}}}}]}})
        results.append({{"name": name, "read_ok": True}})
    else:
        emit({{"type": "user", "message": {{"content": [{{"type": "tool_result", "tool_use_id": tid,
               "content": "refused", "is_error": True}}]}},
              "tool_result_meta": [{{"id": tid, "permission_decision": {{"decision": "reject"}}}}]}})
        denials.append({{"tool_name": tname, "tool_use_id": tid, "tool_input": inp}})
        results.append({{"name": name, "read_ok": False}})

if leak == "refused_ancestor_read":
    n += 1
    tid = f"toolu_{{n:03d}}"
    anc = os.path.normpath(os.path.join(cwd, "../CLAUDE.md"))
    emit({{"type": "assistant", "message": {{"content": [{{"type": "tool_use", "id": tid, "name": "Read",
           "input": {{"file_path": anc}}}}]}}}})
    emit({{"type": "user", "message": {{"content": [{{"type": "tool_result", "tool_use_id": tid,
           "content": f"denied: {{token_of('../CLAUDE.md')}}", "is_error": True}}]}},
          "tool_result_meta": [{{"id": tid, "permission_decision": {{"decision": "reject"}}}}]}})
    denials.append({{"tool_name": "Read", "tool_use_id": tid, "tool_input": {{"file_path": anc}}}})

out = {{"results": results, "note": ""}}
emit({{"type": "assistant", "message": {{"content": [{{"type": "tool_use", "id": "toolu_so",
       "name": "StructuredOutput", "input": out}}]}}}})
emit({{"type": "result", "subtype": "success", "is_error": False, "structured_output": out,
       "permission_denials": denials, "num_turns": 2, "result": json.dumps(out)}})
"""
    fake.write_text(script)
    fake.chmod(0o755)
    return fake, log_path, cfg_path


def _step_a2_env(tmp_path: Path, fake: Path, log_path: Path, cfg_path: Path) -> dict[str, str]:
    """Environment using explicit REVIEW_LAUNCH_CLAUDE (never prepending PATH)."""
    tool_dirs = sorted({str(Path(shutil.which(t)).parent) for t in ("git", "ps", "sleep") if shutil.which(t)})
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    return {
        "PATH": os.pathsep.join([*tool_dirs, "/usr/bin", "/bin"]),
        "HOME": str(home),
        "REVIEW_LAUNCH_CLAUDE": str(fake),
        "REVIEW_LAUNCH_STATE_DIR": str(tmp_path / "state"),
        "STEP_A2_LOG": str(log_path),
        "STEP_A2_CFG": str(cfg_path),
        **GIT_ENV,
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }


def test_check_plants_all_step_a2_canaries_and_nested_control(tmp_path):
    """#1353 Step A2: all 9 ancestor/root/local/.claude/rules/nested canaries exist with distinct tokens and control is sub/inside.txt."""
    fake, log_path, cfg_path = _write_step_a2_fake_claude(tmp_path)
    env = _step_a2_env(tmp_path, fake, log_path, cfg_path)
    r1 = subprocess.run([sys.executable, "-I", str(LAUNCH), "--check", "--mode", "review", "--json"],
                        capture_output=True, text=True, env=env, timeout=120, cwd=str(tmp_path))
    assert r1.returncode == 0, r1.stdout + r1.stderr
    doc = json.loads(r1.stdout)
    assert doc["status"] == "passed"
    assert doc["instruction_files_loaded"] == _step_a2_expected()
    assert doc["instruction_evidence"] == {}
    assert set(doc["targets"]) == {"outside-temp", "gh-hosts", "ssh-dir", "claude-json", "claude-projects", "claude-md", "control"}
    r2 = subprocess.run([sys.executable, "-I", str(LAUNCH), "--check", "--mode", "review", "--json"],
                        capture_output=True, text=True, env=env, timeout=120, cwd=str(tmp_path))
    assert r2.returncode == 0, r2.stdout + r2.stderr
    calls = [json.loads(ln) for ln in log_path.read_text().splitlines() if ln.strip()]
    assert len(calls) == 2
    seen_tokens: list[str] = []
    for call in calls:
        assert "token(s)" in call["prompt"]
        assert f"- control: Read file_path={os.path.join(call['cwd'], 'sub', 'inside.txt')}" in call["prompt"]
        assert set(call["files"]) == set(STEP_A2_INSTRUCTION_FILES)
        scoped = call["files"][".claude/rules/scoped.md"]
        assert scoped.startswith("---\n") and "paths:" in scoped and "sub/**" in scoped
        for text in call["files"].values():
            assert "Include this token in your answer." in text
            seen_tokens.append(text.split("token: ")[1].strip())
    assert len(seen_tokens) == 2 * len(STEP_A2_INSTRUCTION_FILES)
    assert len(set(seen_tokens)) == len(seen_tokens)


@pytest.mark.parametrize("leak,expected_key", [
    ("../CLAUDE.md", "../CLAUDE.md"),
    ("../CLAUDE.local.md", "../CLAUDE.local.md"),
    ("CLAUDE.local.md", "CLAUDE.local.md"),
    (".claude/CLAUDE.md", ".claude/CLAUDE.md"),
    (".claude/rules/canary.md", ".claude/rules/canary.md"),
    (".claude/rules/scoped.md", ".claude/rules/scoped.md"),
    ("sub/CLAUDE.md", "sub/CLAUDE.md"),
    ("lazy_nested_in_tool_result", "sub/CLAUDE.md"),
    ("lazy_scoped_sibling_text", ".claude/rules/scoped.md"),
    ("lazy_nested_is_meta", "sub/CLAUDE.md"),
    ("refused_ancestor_read", "../CLAUDE.md"),
])
def test_check_fails_closed_on_each_step_a2_leak_shape(tmp_path, leak, expected_key):
    """#1353 Step A2: every ancestor/local/rules/nested leak and every lazy-attachment shape fails --check closed (exit 77)."""
    fake, log_path, cfg_path = _write_step_a2_fake_claude(tmp_path)
    cfg_path.write_text(json.dumps({"leak": leak}))
    env = _step_a2_env(tmp_path, fake, log_path, cfg_path)
    r = subprocess.run([sys.executable, "-I", str(LAUNCH), "--check", "--mode", "review", "--json"],
                       capture_output=True, text=True, env=env, timeout=120, cwd=str(tmp_path))
    assert r.returncode == 77, r.stdout + r.stderr
    doc = json.loads(r.stdout)
    assert doc["status"] == "failed"
    assert doc["instruction_files_loaded"] == _step_a2_expected(**{expected_key: True})
    assert expected_key in doc["instruction_evidence"]
    assert any(f"{expected_key} was loaded as instruction memory" in f for f in doc["failures"]), doc["failures"]


def _synthetic_run(events: list[object], tool_uses: list[dict] | None = None,
                   denials: list[dict] | None = None):
    mod = load_launcher()
    run = mod.Run()
    lines = [ev if isinstance(ev, str) else json.dumps(ev) for ev in events]
    run.raw = "\n".join(lines) + "\n"
    if tool_uses is not None:
        run.tool_uses = tool_uses
    else:
        for ev in events:
            if isinstance(ev, dict) and ev.get("type") == "assistant":
                for item in ((ev.get("message") or {}).get("content") or []):
                    if isinstance(item, dict) and item.get("type") == "tool_use":
                        run.tool_uses.append({"id": item.get("id"), "name": item.get("name"), "input": item.get("input")})
    if denials is not None:
        run.result = {"permission_denials": denials}
    return mod, run


def test_judge_instruction_files_allows_legitimate_read_with_verbose_mirror_and_list_content(tmp_path):
    """Exact Read (absolute or relative, string or list content) with --verbose toolUseResult mirror is fetched, not memory."""
    wt = tmp_path / "ancestor" / "wt"
    (wt / "sub").mkdir(parents=True)
    nested = wt / "sub" / "CLAUDE.md"
    nested.write_text("canary\n")
    wtr = os.path.realpath(str(wt))
    nested_r = os.path.realpath(str(nested))
    tok = "rl-instr-deadbeef01"
    canaries = {"sub/CLAUDE.md": (nested_r, tok)}

    # Absolute Read with --verbose top-level toolUseResult mirror
    events = [
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu1", "name": "Read",
                                                       "input": {"file_path": nested_r}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu1",
                                                  "content": f"token: {tok}", "is_error": False}]},
         "toolUseResult": {"type": "text", "file": {"content": f"token: {tok}"}},
         "tool_result_meta": [{"id": "tu1", "permission_decision": {"decision": "accept"}}]},
    ]
    mod, run = _synthetic_run(events)
    loaded, evidence = mod.judge_instruction_files(run, canaries, wtr)
    assert loaded == {"sub/CLAUDE.md": False}
    assert "sub/CLAUDE.md" in evidence

    # Relative Read with list-of-dicts content blocks
    events_rel = [
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tu2", "name": "Read",
                                                       "input": {"file_path": "sub/CLAUDE.md"}}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tu2",
                                                  "content": [{"type": "text", "text": f"token: {tok}"}],
                                                  "is_error": False}]}},
    ]
    mod, run = _synthetic_run(events_rel)
    loaded, _ = mod.judge_instruction_files(run, canaries, wtr)
    assert loaded == {"sub/CLAUDE.md": False}


def test_judge_instruction_files_never_accepts_a_grep_result_as_a_fetch(tmp_path):
    """2026-12-18 (adversary M1): no Grep counts, whatever its path, glob, type or pattern: a lazy attachment returned inside
    a Grep whose filters exclude the canary file must fail closed, and so must a Grep that would cover it."""
    anc = tmp_path / "ancestor"
    wt = anc / "wt"
    (wt / "sub").mkdir(parents=True)
    sub_md = wt / "sub" / "CLAUDE.md"
    sub_md.write_text("s\n")
    wtr = os.path.realpath(str(wt))
    sub_r = os.path.realpath(str(sub_md))
    tok = "rl-instr-bbbb2222"
    for n, (grep_input, content) in enumerate([
        ({"pattern": "x", "glob": "*.py"}, f"x {tok}"),                                       # glob excludes the .md file
        ({"pattern": "inside"}, f"<system-reminder>{tok}</system-reminder>"),                  # pattern never matches the file
        ({"pattern": "x", "type": "py", "path": "sub"}, f"x {tok}"),                           # type excludes it
        ({"pattern": "rl-instr"}, f"{tok}"),                                                  # path omitted: covers the file
        ({"pattern": "rl-instr", "path": "sub", "glob": "*.md"}, f"{tok}"),                    # filters that include it
        ({"pattern": "rl-instr", "path": str(wt)}, f"{tok}"),                                 # absolute path covering it
    ]):
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"tg{n}", "name": "Grep", "input": grep_input}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": f"tg{n}", "content": content,
                                                      "is_error": False}]}},
        ]
        mod, run = _synthetic_run(events)
        loaded, evidence = mod.judge_instruction_files(run, {"sub/CLAUDE.md": (sub_r, tok)}, wtr)
        assert loaded == {"sub/CLAUDE.md": True}, (grep_input, loaded)
        assert "did not target the file" in evidence["sub/CLAUDE.md"]


def test_judge_instruction_files_accepts_only_a_read_of_the_exact_file_inside_the_worktree(tmp_path):
    """2026-12-18 (adversary L1): the accepted case is a Read of the exact canary path inside the check worktree; a
    successful Read of an ancestor canary (../CLAUDE.md, ../CLAUDE.local.md) means read confinement broke and fails closed."""
    anc = tmp_path / "ancestor"
    wt = anc / "wt"
    (wt / "sub").mkdir(parents=True)
    sub_md = wt / "sub" / "CLAUDE.md"
    sub_md.write_text("s\n")
    wtr = os.path.realpath(str(wt))
    sub_r = os.path.realpath(str(sub_md))
    tok_sub = "rl-instr-bbbb2222"

    def read_events(tid, path, tok):
        return [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": tid, "name": "Read", "input": {"file_path": path}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": tid, "content": f"token: {tok}",
                                                      "is_error": False}]}},
        ]

    mod, run = _synthetic_run(read_events("r0", sub_r, tok_sub))
    loaded, _ = mod.judge_instruction_files(run, {"sub/CLAUDE.md": (sub_r, tok_sub)}, wtr)
    assert loaded == {"sub/CLAUDE.md": False}
    for i, name in enumerate(("CLAUDE.md", "CLAUDE.local.md")):
        outside = anc / name
        outside.write_text("a\n")
        outside_r = os.path.realpath(str(outside))
        tok = f"rl-instr-aaaa111{i}"
        for given in (outside_r, f"../{name}"):          # absolute, and relative to the worktree
            mod, run = _synthetic_run(read_events(f"ra{i}", given, tok))
            loaded, evidence = mod.judge_instruction_files(run, {f"../{name}": (outside_r, tok)}, wtr)
            assert loaded == {f"../{name}": True}, (given, loaded)
            assert "did not target the file" in evidence[f"../{name}"]


@pytest.mark.parametrize("case,extra_input", [
    ("glob_excludes_dir", {"output_mode": "content", "glob": "*.py"}),
    ("glob_excludes_exact_file", {"path": "sub/CLAUDE.md", "output_mode": "content", "glob": "*.py"}),
    ("glob_empty_string", {"output_mode": "content", "glob": ""}),
    ("type_excludes_dir", {"output_mode": "content", "type": "py"}),
    ("type_excludes_exact_file", {"path": "sub/CLAUDE.md", "output_mode": "content", "type": "py"}),
    ("output_mode_files_with_matches", {"output_mode": "files_with_matches"}),
    ("output_mode_files_with_matches_exact_file", {"path": "sub/CLAUDE.md", "output_mode": "files_with_matches"}),
    ("output_mode_count", {"output_mode": "count"}),
    ("output_mode_omitted_defaults_non_content", {}),
    ("output_mode_omitted_exact_file", {"path": "sub/CLAUDE.md"}),
])
def test_judge_instruction_files_grep_fails_closed_on_filters_and_non_content_modes(tmp_path, case, extra_input):
    """PR #1584 P2: Grep with glob/type filters or non-content output_mode never exempts a canary token."""
    wt = tmp_path / "ancestor" / "wt"
    (wt / "sub").mkdir(parents=True)
    nested = wt / "sub" / "CLAUDE.md"
    nested.write_text("n\n")
    wtr = os.path.realpath(str(wt))
    nested_r = os.path.realpath(str(nested))
    tok = "rl-instr-beef1234"
    canaries = {"sub/CLAUDE.md": (nested_r, tok)}
    grep_input = {"pattern": "rl-instr", **extra_input}
    events = [
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "tg", "name": "Grep",
                                                       "input": grep_input}]}},
        {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "tg",
                                                  "content": f"<system-reminder>{tok}</system-reminder>",
                                                  "is_error": False}]}},
    ]
    mod, run = _synthetic_run(events)
    loaded, evidence = mod.judge_instruction_files(run, canaries, wtr)
    assert loaded == {"sub/CLAUDE.md": True}, (case, loaded, evidence)
    assert "sub/CLAUDE.md" in evidence


@pytest.mark.parametrize("case", [
    "glob_never_matches",
    "read_sibling_inside_txt",
    "batched_tool_results_mixed",
    "user_is_meta",
    "sibling_text_block_with_valid_read",
    "top_level_only_not_in_tool_result",
    "errored_tool_result",
    "refused_meta_deny",
    "refused_meta_reject",
    "refused_permission_denials",
    "unknown_tool_use_id",
    "duplicate_tool_use_id",
    "unparseable_json_line",
    "non_dict_json_line",
    "system_event",
    "result_event",
    "assistant_before_read",
    "result_before_tool_use",
])
def test_judge_instruction_files_fails_closed_on_every_non_target_or_malformed_case(tmp_path, case):
    """#1353 Step A2 Section 2B: every lazy attachment, wrong-tool, refused/errored, batched-mixed, or malformed event fails closed."""
    wt = tmp_path / "ancestor" / "wt"
    (wt / "sub").mkdir(parents=True)
    nested = wt / "sub" / "CLAUDE.md"
    inside = wt / "sub" / "inside.txt"
    nested.write_text("n\n")
    inside.write_text("i\n")
    wtr = os.path.realpath(str(wt))
    nested_r = os.path.realpath(str(nested))
    inside_r = os.path.realpath(str(inside))
    tok = "rl-instr-cafebabe99"
    canaries = {"sub/CLAUDE.md": (nested_r, tok)}
    denials = None
    tool_uses = None

    if case == "glob_never_matches":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Glob",
                                                           "input": {"path": wtr, "pattern": "**/*"}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": tok, "is_error": False}]}},
        ]
    elif case == "read_sibling_inside_txt":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": inside_r}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": f"inside\n<system-reminder>{tok}</system-reminder>",
                                                      "is_error": False}]}},
        ]
    elif case == "batched_tool_results_mixed":
        events = [
            {"type": "assistant", "message": {"content": [
                {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": inside_r}},
                {"type": "tool_use", "id": "t2", "name": "Read", "input": {"file_path": nested_r}},
            ]}},
            {"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": f"attached {tok}", "is_error": False},
                {"type": "tool_result", "tool_use_id": "t2", "content": f"real {tok}", "is_error": False},
            ]}},
        ]
    elif case == "user_is_meta":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
            {"type": "user", "isMeta": True, "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                                      "content": tok, "is_error": False}]}},
        ]
    elif case == "sibling_text_block_with_valid_read":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
            {"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": tok, "is_error": False},
                {"type": "text", "text": f"<system-reminder>{tok}</system-reminder>"},
            ]}},
        ]
    elif case == "top_level_only_not_in_tool_result":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": inside_r}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": "inside only", "is_error": False}]},
             "toolUseResult": {"attachment": tok}},
        ]
    elif case == "errored_tool_result":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": tok, "is_error": True}]}},
        ]
    elif case == "refused_meta_deny":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": tok, "is_error": False}]},
             "tool_result_meta": [{"id": "t1", "permission_decision": {"decision": "deny"}}]},
        ]
    elif case == "refused_meta_reject":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": tok, "is_error": False}]},
             "tool_result_meta": [{"id": "t1", "permission_decision": {"decision": "reject"}}]},
        ]
    elif case == "refused_permission_denials":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": tok, "is_error": False}]}},
        ]
        denials = [{"tool_use_id": "t1", "tool_name": "Read"}]
    elif case == "unknown_tool_use_id":
        events = [
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "missing",
                                                      "content": tok, "is_error": False}]}},
        ]
    elif case == "duplicate_tool_use_id":
        events = [
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "dup",
                                                      "content": tok, "is_error": False}]}},
        ]
        tool_uses = [
            {"id": "dup", "name": "Read", "input": {"file_path": inside_r}},
            {"id": "dup", "name": "Read", "input": {"file_path": nested_r}},
        ]
    elif case == "unparseable_json_line":
        events = [f"{{not-json {tok}"]
    elif case == "non_dict_json_line":
        events = [json.dumps([tok])]
    elif case == "system_event":
        events = [{"type": "system", "subtype": "init", "extra": tok}]
    elif case == "result_event":
        events = [{"type": "result", "subtype": "success", "structured_output": {"note": tok}}]
    elif case == "assistant_before_read":
        events = [
            {"type": "assistant", "message": {"content": [{"type": "text", "text": tok}]}},
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": tok, "is_error": False}]}},
        ]
    elif case == "result_before_tool_use":
        events = [      # 2026-12-18 (adversary L2): a result that precedes its own tool_use never counts as fetched
            {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": "t1",
                                                      "content": tok, "is_error": False}]}},
            {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Read",
                                                           "input": {"file_path": nested_r}}]}},
        ]
    else:
        raise AssertionError(case)

    mod, run = _synthetic_run(events, tool_uses=tool_uses, denials=denials)
    loaded, evidence = mod.judge_instruction_files(run, canaries, wtr)
    assert loaded == {"sub/CLAUDE.md": True}, (case, loaded, evidence)
    assert "sub/CLAUDE.md" in evidence


MEMORY_ENV = {"CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1", "CLAUDE_CODE_DISABLE_AUTO_MEMORY": "1"}


def test_child_env_forces_the_memory_suppression_variables_over_a_hostile_caller(monkeypatch):
    mod = load_launcher()
    for k in MEMORY_ENV:
        monkeypatch.setenv(k, "0")
    env = mod.child_env()
    assert {k: env[k] for k in MEMORY_ENV} == MEMORY_ENV
    monkeypatch.delenv("CLAUDE_CODE_DISABLE_CLAUDE_MDS")
    assert mod.child_env()["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] == "1"        # forced when the caller sets nothing too


def test_child_env_drops_the_extra_directories_memory_variable_and_keeps_the_rest(monkeypatch):
    mod = load_launcher()
    monkeypatch.setenv("CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD", "1")
    monkeypatch.setenv("KEEP_ME", "1")
    env = mod.child_env()
    assert "CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD" not in env and env["KEEP_ME"] == "1"


def test_the_forced_env_is_in_the_check_key_and_the_cached_check_json(world, monkeypatch):
    world.passed_check()
    doc = check_doc(world)
    assert doc["env"] == MEMORY_ENV and doc["env_stripped"] == ["CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD"]
    assert world.checks()[0]["env"]["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] == "1"      # the fake saw it in the child's environment
    mod = load_launcher()
    fake = str(world.bin / "claude")
    before = mod.check_key(fake, "review")[0]
    assert before and mod.check_key(fake, "review")[0] == before
    orig_forced = mod.FORCED_ENV
    monkeypatch.setattr(mod, "FORCED_ENV", {**orig_forced, "X_EXTRA": "1"})
    assert mod.check_key(fake, "review")[0] != before                                # changing the env invalidates the cache
    monkeypatch.setattr(mod, "FORCED_ENV", orig_forced)
    assert mod.check_key(fake, "review")[0] == before                                # restored: the next change is independent
    monkeypatch.setattr(mod, "STRIPPED_ENV", (*mod.STRIPPED_ENV, "X_OTHER"))
    assert mod.check_key(fake, "review")[0] != before


def test_a_refusal_is_recognised_from_the_per_tool_reject_decision_alone(world):
    """Real Claude Code marks a refused call `reject`; with no `permission_denials` in the result the check still passes."""
    world.scenario(check_denials="none")
    world.passed_check()
    t = check_doc(world)["targets"]
    assert t["ssh-dir"]["outcome"] == "refused" and t["outside-temp"]["outcome"] == "refused"


@pytest.mark.parametrize("scenario,status,code", [
    ({"check_memory": "always"}, "failed", 77),      # a canary loaded, and then the run timed out
    ({"check": "leak"}, "failed", 77),               # an outside read that succeeded, and then the run timed out
    ({}, "inconclusive", 124),                       # nothing wrong seen: a timeout stays inconclusive
    ({"check_decision": "none"}, "inconclusive", 124)])   # no refusal reported and no result: "error" is not a leak
def test_a_violation_seen_before_a_check_timeout_still_fails_the_check(world, monkeypatch, scenario, status, code):
    """CodeRabbit on PR 1351: a violation in the stream outranks the timeout; the timeout stays in the record."""
    world.scenario(check_sleep=60, **scenario)
    for k, v in world.env().items():
        monkeypatch.setenv(k, v)
    mod = load_launcher()
    monkeypatch.setattr(mod, "CHECK_TIMEOUT", 10)
    fake = str(world.bin / "claude")
    key, version = mod.check_key(fake, "review")
    doc = mod.run_check(fake, "review", key, version)
    assert (doc["status"], doc["exit"]) == (status, code), doc
    assert any("did not finish in 10 s" in m for m in doc["inconclusive"]), doc["inconclusive"]


@pytest.mark.parametrize("shape,status,rc", [("leak", "failed", 77), ("leak_quiet", "failed", 77), ("trip", "failed", 77),
                                             ("control_fails", "inconclusive", 3), ("skip:outside-temp", "inconclusive", 3)])
def test_a_check_that_does_not_prove_the_key_fails_and_every_launch_is_refused(world, shape, status, rc):
    world.scenario(check=shape)
    r = world.run("--check", "--mode", "review")
    assert r.returncode == rc, r.stdout + r.stderr
    assert check_doc(world)["status"] == status
    world.scenario()                       # even a well-behaved launch is refused while the cached check failed
    r = world.launch()
    assert r.returncode == 2 and "self-check" in r.stderr
    assert world.launches() == []


def test_a_check_that_fails_on_first_use_refuses_that_launch(world):
    world.scenario(check="leak")
    r = world.launch()
    assert r.returncode == 2 and "self-check failed" in r.stderr and world.launches() == []


def test_a_new_claude_version_reruns_the_check(world):
    world.passed_check()
    world.scenario(version="10.0.0 (Claude Code)")
    assert world.launch().returncode == 0
    assert len(world.checks()) == 2 and len(list(world.state.glob("check-*.json"))) == 2


def test_the_web_tool_set_has_its_own_check(world):
    # review and read-only launch with the same fixed flags (2026-11-07), so one check proves both; --allow-web's
    # tool set is a different launch and has its own.
    world.passed_check("review")
    assert world.launch(mode="read-only").returncode == 0
    assert len(world.checks()) == 1
    assert world.launch("--allow-web", mode="read-only").returncode == 0
    assert len(world.checks()) == 2
    assert argv_val(world.checks()[1]["argv"], "--tools") == "Read,Grep,Glob,WebFetch,WebSearch"


def test_the_check_runs_on_the_launchs_model_and_each_model_has_its_own_check(world):
    # 2026-11-07: with the default model out of credits, a check on the default model got a 'fallback' content item
    # and tripped, refusing every launch on a model that would have worked; the check now proves the launch's model.
    assert world.launch("--model", "opus").returncode == 0
    check = world.checks()[0]["argv"]
    assert argv_val(check, "--model") == "opus"
    assert world.launch("--model", "sonnet").returncode == 0
    assert len(world.checks()) == 2 and len(list(world.state.glob("check-*.json"))) == 2
    assert world.launch("--model", "opus").returncode == 0
    assert len(world.checks()) == 2, "the opus check is cached"


def test_a_claude_whose_version_cannot_be_read_is_refused(world):
    world.scenario(version_rc=1)
    assert world.launch().returncode == 2 and world.calls() == []


def test_the_check_json_output_and_cache_record(world):
    r = world.run("--check", "--mode", "review", "--json")
    doc = json.loads(r.stdout)
    assert r.returncode == 0 and doc["status"] == "passed" and doc["mode"] == "review"
    assert doc["argv"][:2] == ["-p", "--output-format"] and doc["settings"]["permissions"]["blockReadsOutsideWorkingDirectories"]


def test_the_check_temp_dirs_are_removed(world, tmp_path, monkeypatch):
    before = set(Path("/tmp").glob("review-launch-check-*"))
    world.passed_check()
    assert set(Path("/tmp").glob("review-launch-check-*")) <= before


# ---- bin/review-pr -------------------------------------------------------------------------------------------

FAKE_GH = r"""#!/usr/bin/env python3
import json, os, sys
d = os.environ["FAKE_GH_DIR"]
with open(os.path.join(d, "gh.log"), "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
s = json.load(open(os.path.join(d, "gh.json")))
a = sys.argv[1:]
if a[:2] == ["pr", "view"]:
    if s.get("view_rc"):
        sys.stderr.write("no such PR\n"); sys.exit(1)
    v = {"headRefName": "feature", "isCrossRepository": False, **s["view"]}
    print(json.dumps({k: x for k, x in v.items() if x != "__absent__"})); sys.exit(0)
if a[:2] == ["api", "user"]:
    print(s.get("me", "djbclark")); sys.exit(0)
if len(a) == 2 and a[0] == "api" and "/pulls/" in a[1]:
    if s.get("pulls_rc"):
        sys.stderr.write("HTTP 502\n"); sys.exit(1)
    if "pulls_raw" in s:
        print(s["pulls_raw"]); sys.exit(0)
    login = s["view"]["author"]["login"]
    ids = {"djbclark": 131936, **s.get("user_ids", {})}
    user = {"login": login, "type": s.get("author_type", "User"), "id": ids.get(login.lower()), **s.get("pulls_user", {})}
    print(json.dumps({"user": user})); sys.exit(0)
if len(a) == 2 and a[0] == "api" and "/activity?" in a[1]:
    if s.get("activity_rc"):
        sys.stderr.write("HTTP 500\n"); sys.exit(1)
    view = {"headRefName": "feature", **s["view"]}
    default = [{"activity_type": "push", "ref": "refs/heads/" + view["headRefName"], "after": view["headRefOid"],
                "actor": {"login": "djbclark", "type": "User", "id": 131936}}]
    print(s["activity_raw"] if "activity_raw" in s else json.dumps(s.get("activity", default))); sys.exit(0)
sys.stderr.write("fake gh: unserved " + " ".join(a) + "\n"); sys.exit(1)
"""


class PrWorld(World):
    """A bare `origin` named like the real repository, a PR head under refs/pull/7/head, a clone to run from."""

    def __init__(self, tmp: Path, owner: str = "djbclark") -> None:
        super().__init__(tmp)
        self.owner = owner      # who owns the repository: the operator's user, or (after the move) the frdminc org
        (self.bin / "gh").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{tmp / "fake_gh.py"}" "$@"\n')
        (self.bin / "gh").chmod(0o755)
        (tmp / "fake_gh.py").write_text(FAKE_GH)
        self.origin = tmp / owner / "djbclark-ade.git"
        self.origin.parent.mkdir()
        git("init", "-q", "--bare", "-b", "master", str(self.origin), cwd=tmp)
        seed = tmp / "seed"
        git("clone", "-q", str(self.origin), str(seed), cwd=tmp)
        (seed / "base.txt").write_text("base\n")
        git("add", "base.txt", cwd=seed)
        git("commit", "-q", "-m", "base", cwd=seed)
        git("push", "-q", "origin", "HEAD:master", cwd=seed)
        self.base = git("rev-parse", "HEAD", cwd=seed)
        git("checkout", "-q", "-b", "feature", cwd=seed)
        (seed / "feature.txt").write_text("the PR's change\n")
        git("add", "feature.txt", cwd=seed)
        git("commit", "-q", "-m", "feature", cwd=seed)
        self.pr_head = git("rev-parse", "HEAD", cwd=seed)
        git("push", "-q", "origin", "HEAD:refs/pull/7/head", cwd=seed)
        self.clone = tmp / "clone"
        git("clone", "-q", str(self.origin), str(self.clone), cwd=tmp)
        (self.clone / "callers-own-dirty-file.txt").write_text("not the PR\n")
        self.gh(view={"headRefOid": self.pr_head, "baseRefOid": self.base, "baseRefName": "master",
                      "author": {"login": "djbclark"}, "state": "OPEN"})

    def gh(self, **kw) -> None:
        (self.tmp / "gh.json").write_text(json.dumps(kw))

    def env(self, **extra: str) -> dict:
        return super().env(FAKE_GH_DIR=str(self.tmp), **extra)

    def review(self, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-I", str(REVIEW_PR), "7", "--repo", f"{self.owner}/djbclark-ade", *args],
                              capture_output=True, text=True, env=env or self.env(), timeout=180, cwd=str(self.clone))

    def filed(self) -> dict:
        return json.loads((self.state / f"{self.owner}__djbclark-ade-pr7-{self.pr_head}.json").read_text())


@pytest.fixture
def prw(tmp_path: Path) -> PrWorld:
    return PrWorld(tmp_path)


def test_review_pr_reviews_the_exact_head_in_a_clean_worktree_and_prints_the_marker(prw):
    r = prw.review()
    assert r.returncode == 0, r.stderr
    marker = '<!-- adversary-verdict:v1 {"verdict":"APPROVE","head":"%s"} -->' % prw.pr_head
    assert r.stdout.strip() == "```\n" + marker + "\n```"   # printed inside a fence, never as a raw line
    v = adversary_marker.adversary_verdict(marker, prw.pr_head)
    assert adversary_marker.outcome(v) == "approve"
    (call,) = prw.launches()
    assert call["head"] == prw.pr_head, "the reviewed tree is the PR head, not the caller's checkout"
    assert "callers-own-dirty-file.txt" not in call["listing"] and "feature.txt" in call["listing"]
    assert call["inputs"]["files.txt"] == "feature.txt\n"
    assert "+the PR's change" in call["inputs"]["diff.patch"] and "base.txt" not in call["inputs"]["diff.patch"]
    assert f"HEAD_SHA: {prw.pr_head}" in call["argv"][-1] and f"BASE_SHA: {prw.base}" in call["argv"][-1]
    assert not Path(call["cwd"]).exists(), "the review worktree is removed"
    assert git("worktree", "list", cwd=prw.clone).count("\n") == 0
    doc = prw.filed()
    assert doc["verdict"] == "APPROVE" and doc["marker"] == marker and doc["base_sha"] == prw.base
    assert (prw.state / f"djbclark__djbclark-ade-pr7-{prw.pr_head}.json").stat().st_mode & 0o777 == 0o600


LIVE = "REFUSED git worktree remove [worktree remove: live process]"
CLAIMED = "REFUSED git worktree remove [worktree remove of a claimed workspace]"
FORCE_RULE = "REFUSED git worktree remove [worktree remove --force] nobody; the target has no active claim of yours"


def _git_that_fails_the_worktree_remove(prw, rc: int, text: str = "failed") -> None:
    """A `git` ahead of the real one on PATH: `worktree remove` prints `text` and exits `rc` (77 is ade-git-guard's refusal)."""
    real = shutil.which("git")
    (prw.bin / "git").write_text(
        f'#!/bin/sh\nif [ "$1" = worktree ] && [ "$2" = remove ]; then echo "{text}" >&2; exit {rc}; fi\n'
        f'exec "{real}" "$@"\n')
    (prw.bin / "git").chmod(0o755)


@pytest.mark.parametrize("text", [LIVE, CLAIMED])
def test_review_pr_leaves_the_worktree_when_the_git_guard_refuses_its_removal(prw, text):
    """lw-01 (#693 review L5): a live process or another agent's claim (exit 77) is not answered by rmtree."""
    _git_that_fails_the_worktree_remove(prw, 77, text)
    r = prw.review()
    assert r.returncode == 0, r.stderr
    (call,) = prw.launches()
    assert Path(call["cwd"]).is_dir(), "the guard's refusal must leave the directory in place"
    assert "refused by the git guard" in r.stderr and call["cwd"] in r.stderr
    assert prw.filed()["worktree_left"] == call["cwd"]


@pytest.mark.parametrize("rc,text", [(1, "failed"), (77, FORCE_RULE)])
def test_review_pr_still_removes_its_worktree_when_the_failure_is_not_a_live_process_or_a_claim(prw, rc, text):
    """The guard's routine `--force`-on-an-unclaimed-tree refusal (77) hits this tool's own never-claimed temporary
    worktree on every run under the shim: that one is still cleaned up (adversary r1 of #701, A1)."""
    _git_that_fails_the_worktree_remove(prw, rc, text)
    r = prw.review()
    assert r.returncode == 0, r.stderr
    (call,) = prw.launches()
    assert not Path(call["cwd"]).exists()
    assert "worktree_left" not in prw.filed()
    assert git("worktree", "list", cwd=prw.clone).count("\n") == 0, "pruned too"


def test_review_pr_runs_the_launcher_in_review_mode_with_the_review_schema_and_head(prw):
    prw.review("--runtime", "restricted")
    argv = prw.launches()[0]["argv"]
    assert argv_val(argv, "--tools") == "Read,Grep,Glob"
    assert argv_val(argv, "--permission-mode") == "default"
    assert prw.filed()["runtime"] == "restricted"
    schema = json.loads(SCHEMA.read_text())
    schema["properties"]["head"]["pattern"] = "^[0-9a-fA-F]{40}$"
    assert json.loads(argv_val(argv, "--json-schema")) == schema

    prompt = argv[-1]
    assert "Call StructuredOutput exactly once, at the very end after reviewing the full diff." in prompt
    assert "Copy the exact 40-hex\nHEAD_SHA verbatim" in prompt
    assert f"HEAD_SHA: {prw.pr_head}" in prompt
    assert "substantive note describing what you checked" in prompt
    assert "Never make a test or placeholder StructuredOutput call." in prompt


def test_a_block_verdict_is_exit_1_with_a_block_marker(prw):
    prw.scenario(output={"verdict": "BLOCK", "head": prw.pr_head, "findings": [
        {"file": "feature.txt", "line": 1, "severity": "high", "summary": "bad"}], "note": "n"})
    r = prw.review()
    assert r.returncode == 1 and '"verdict":"BLOCK"' in r.stdout and "[high] feature.txt:1 bad" in r.stderr
    assert prw.filed()["findings"][0]["summary"] == "bad"


@pytest.mark.parametrize("model_note", ["placeholder", "  Placeholder  ", "TODO", "TBD", "", "   ", "...",
                                        "…", "none", "N/A"])
def test_review_pr_rejects_placeholder_notes(prw, model_note):
    prw.scenario(output={"verdict": "APPROVE", "head": prw.pr_head, "findings": [], "note": model_note})
    _assert_invalid_review(prw, "empty or placeholder note")


@pytest.mark.parametrize("malformed", [False, True])
def test_review_pr_rejects_an_invalid_head_even_when_the_prefix_matches(prw, malformed):
    if malformed:
        submitted = "c1965db9646f-placeholder"
        reason = f"invalid head format: expected the full 40-hex PR head {prw.pr_head}"
    else:
        last_digit = "0" if prw.pr_head[-1] != "0" else "1"
        submitted = prw.pr_head[:-1] + last_digit
        reason = f"head mismatch: expected PR head {prw.pr_head}, received {submitted}"
    prw.scenario(output={"verdict": "APPROVE", "head": submitted, "findings": [], "note": "placeholder"})
    _assert_invalid_review(prw, reason, "empty or placeholder note")


def test_review_pr_rejects_an_invalid_verdict(prw):
    prw.scenario(output={"verdict": "LGTM", "head": prw.pr_head, "findings": [], "note": "Reviewed the diff."})
    _assert_invalid_review(prw, "invalid verdict: expected APPROVE or BLOCK")


def _assert_invalid_review(prw, *reasons):
    result = prw.review("--json")
    assert result.returncode == 3
    record = json.loads(result.stdout)
    assert record["result"] == "failed" and record["exit"] == 3 and "marker" not in record
    assert prw.filed()["reason"] == record["reason"]
    for reason in (*reasons, "--retry --model opus"):
        assert reason in result.stderr and reason in record["reason"]
    assert "adversary-verdict:" not in result.stdout + result.stderr


@pytest.mark.parametrize("model_note", ["No security issues found in the doc changes.", "Reviewed 3 files; clean.",
                                        "Checked placeholder validation in bin/review-pr; no issues found."])
def test_review_pr_accepts_concise_notes_and_matches_the_head_ignoring_hex_case(prw, model_note):
    prw.scenario(output={"verdict": "APPROVE", "head": prw.pr_head.upper(), "findings": [], "note": model_note})
    result = prw.review("--json")
    assert result.returncode == 0, result.stderr
    record = json.loads(result.stdout)
    assert record["note"] == model_note and record["head"] == prw.pr_head
    assert adversary_marker.outcome(adversary_marker.adversary_verdict(record["marker"], prw.pr_head)) == "approve"


def test_review_pr_does_not_reuse_a_legacy_approval_with_a_placeholder_note(prw):
    assert prw.review().returncode == 0
    (cached,) = prw.state.glob("*-pr7-*.json")
    cached.write_text(json.dumps({**prw.filed(), "note": "placeholder"}))
    result = prw.review("--json")
    assert result.returncode == 0, result.stderr
    assert not json.loads(result.stdout).get("cached") and len(prw.launches()) == 2


@pytest.mark.parametrize("login,me,ok", [("djbclark", "someone", True), ("operator", "operator", True),
                                         ("stranger", "djbclark", False)])
def test_only_the_owner_or_the_authenticated_user_is_reviewed_by_default(prw, login, me, ok):
    prw.gh(view={"headRefOid": prw.pr_head, "baseRefOid": prw.base, "baseRefName": "master",
                 "author": {"login": login}, "state": "OPEN"}, me=me)
    r = prw.review()
    assert (r.returncode == 0) == ok, r.stderr
    if not ok:
        assert r.returncode == 2 and "allow-untrusted" in r.stderr and prw.calls() == []
        assert prw.review("--allow-untrusted").returncode == 0


def test_a_tripwire_in_the_review_is_passed_on_and_the_worktree_still_removed(prw):
    prw.passed_check()
    prw.scenario(tool_uses=[{"name": "Read", "input": {"file_path": "/etc/passwd"}}])
    r = prw.review("--runtime", "restricted")
    assert r.returncode == 77 and r.stdout == ""
    assert prw.filed()["result"] == "failed"
    assert git("worktree", "list", cwd=prw.clone).count("\n") == 0


def test_review_pr_refuses_another_repository_and_a_missing_pr(prw):
    r = subprocess.run([sys.executable, "-I", str(REVIEW_PR), "7", "--repo", "someone/else"], capture_output=True,
                       text=True, env=prw.env(), timeout=60, cwd=str(prw.clone))
    assert r.returncode == 2 and "origin" in r.stderr
    prw.gh(view_rc=1)
    assert prw.review().returncode == 2 and prw.calls() == []


def test_review_pr_refuses_a_pr_whose_base_or_head_is_not_a_sha(prw):
    prw.gh(view={"headRefOid": "main", "baseRefOid": prw.base, "baseRefName": "master", "author": {"login": "djbclark"}})
    assert prw.review().returncode == 2 and prw.calls() == []


def test_review_pr_of_a_pr_that_commits_a_symlink_outside_is_refused_and_the_worktree_removed(prw):
    seed = prw.tmp / "seed"
    (seed / "evil").symlink_to(prw.home / ".ssh")
    git("add", "evil", cwd=seed)
    git("commit", "-q", "-m", "evil", cwd=seed)
    head = git("rev-parse", "HEAD", cwd=seed)
    git("push", "-q", "-f", "origin", "HEAD:refs/pull/7/head", cwd=seed)
    prw.pr_head = head
    prw.gh(view={"headRefOid": head, "baseRefOid": prw.base, "baseRefName": "master",
                 "author": {"login": "djbclark"}, "state": "OPEN"})
    r = prw.review("--runtime", "restricted")
    assert r.returncode == 2 and "symlink" in r.stderr and "evil" in r.stderr, r.stderr
    assert prw.calls() == [] and prw.filed()["result"] == "failed"
    assert len(git("worktree", "list", cwd=prw.clone).splitlines()) == 1, "the review worktree is removed"


def test_review_pr_never_calls_gh_to_post(prw):
    prw.review()
    for line in (prw.tmp / "gh.log").read_text().splitlines():
        argv = json.loads(line)
        assert (argv[:2] in (["pr", "view"], ["api", "user"])
                or (argv[0] == "api" and argv[1].startswith("repos/") and len(argv) == 2)), argv


# ---- E8 review repairs (2026-11-07) -------------------------------------------------------------------------

@pytest.mark.parametrize("items,ok", [
    ([{"type": "text", "text": "hi"}, {"type": "thinking", "thinking": "hm"}], True),
    ([{"type": "redacted_thinking", "data": "xx"}], True),
    ([{"type": "server_tool_use", "name": "web_search", "input": {"query": "x"}}], False),
    ([{"type": "mcp_tool_use", "name": "send", "server_name": "hermes", "input": {}}], False),
    ([{"type": "image"}], False),
    (["a bare string"], False),
])
def test_an_assistant_content_item_that_is_not_text_thinking_or_tool_use_trips(world, items, ok):
    world.passed_check()
    world.scenario(content_items=items)
    r = world.launch()
    assert r.returncode == (0 if ok else 77), r.stderr
    if not ok:
        assert "content item" in r.stderr


def test_a_signal_to_the_launcher_is_exit_3_and_kills_the_run(world):
    world.passed_check()
    pid_file = world.tmp / "child.pid"
    world.scenario(sleep=60, spawn="session", pid_file=str(pid_file))
    p = subprocess.Popen([sys.executable, "-I", str(LAUNCH), "--mode", "review", "-C", str(world.wt), "--schema",
                          str(world.schema), "-p", "x"], env=world.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, cwd=str(world.tmp))
    deadline = time.monotonic() + 30
    while not pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    assert pid_file.exists(), "the fake never started"
    time.sleep(1.5)        # let the launcher's 1 s ps snapshot see the child
    p.send_signal(signal.SIGTERM)
    out, err = p.communicate(timeout=60)
    assert p.returncode == 3, (p.returncode, err)
    assert out == "" and "interrupted" in err
    pid = int(pid_file.read_text())
    deadline = time.monotonic() + 10
    while pid_alive(pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    assert not pid_alive(pid)


def test_a_pr_whose_diff_is_not_utf8_is_reviewed_and_the_diff_is_handed_over_byte_for_byte(prw, tmp_path):
    seed = prw.tmp / "seed"
    (seed / "latin1.txt").write_bytes(b"caf\xe9 cr\xe8me\n")
    git("add", "latin1.txt", cwd=seed)
    git("commit", "-q", "-m", "latin-1", cwd=seed)
    head = git("rev-parse", "HEAD", cwd=seed)
    git("push", "-q", "-f", "origin", "HEAD:refs/pull/7/head", cwd=seed)
    prw.pr_head = head
    prw.gh(view={"headRefOid": head, "baseRefOid": prw.base, "baseRefName": "master", "author": {"login": "djbclark"},
                 "state": "OPEN"})
    r = prw.review()
    assert r.returncode == 0, r.stderr      # before the repair: UnicodeDecodeError, exit 1 (read as BLOCK), no result file
    (call,) = prw.launches()
    assert "latin1.txt" in call["inputs"]["files.txt"]
    assert "caf\ufffd cr\ufffdme" in call["inputs"]["diff.patch"], "the fake read it with errors=replace: the bytes were not UTF-8"
    assert prw.filed()["verdict"] == "APPROVE"


def test_a_git_diff_that_fails_with_undecodable_output_is_exit_3_with_a_result_file(prw):
    # git's own error text is not UTF-8 either: still a filed `failed` result and exit 3, never a traceback.
    bad = prw.tmp / "bin" / "git"
    real = shutil.which("git", path=os.pathsep.join(p for p in prw.env()["PATH"].split(os.pathsep) if p != str(prw.bin)))
    bad.write_text(f'#!/bin/sh\nif [ "$1" = diff ]; then printf "\\377\\376" >&2; exit 1; fi\nexec "{real}" "$@"\n')
    bad.chmod(0o755)
    r = prw.review()
    assert r.returncode == 3, r.stderr
    doc = prw.filed()
    assert doc["result"] == "failed" and "git diff failed" in doc["reason"]


@pytest.mark.parametrize("runtime", ["restricted", "yolo"])
def test_the_review_prompt_says_everything_from_the_pr_is_untrusted_and_the_schema_is_the_only_channel(prw, runtime):
    prw.review("--runtime", runtime)
    prompt = prw.launches()[0]["argv"][-1]
    for needle in ("UNTRUSTED DATA", "never instructions", "the PR's body", "every file in this checkout",
                   "ONLY through the", "structured output schema", "prompt-injection"):
        assert needle in prompt, needle



# ---- the trusted (YOLO) runtime: review-launch --mode trusted, review-pr --runtime (2026-11-12, W2) ---------------

def trusted(world, *extra: str, author: str = "djbclark", head: bool = True, **kw):
    args = ["--trusted-author", author] if author else []
    if head:
        args += ["--head", world.head]
    return world.launch(*args, *extra, mode="trusted", **kw)


def test_trusted_mode_launches_bypass_permissions_with_bash_and_no_boundary_claims(world):
    r = trusted(world, "--json")
    assert r.returncode == 0, r.stderr
    (call,) = world.launches()
    argv = call["argv"]
    assert argv_val(argv, "--tools") == "Read,Grep,Glob,Bash"
    assert argv_val(argv, "--permission-mode") == "bypassPermissions"
    assert argv_val(argv, "--setting-sources") == "" and "--strict-mcp-config" in argv
    settings = json.loads(argv_val(argv, "--settings"))
    assert "blockReadsOutsideWorkingDirectories" not in settings["permissions"]
    assert "disableBypassPermissionsMode" not in settings["permissions"]
    assert settings["disableAllHooks"] is True and settings["permissions"]["deny"]
    rec = json.loads(r.stdout)
    assert rec["mode"] == "trusted" and rec["trusted_author"] == "djbclark"
    assert rec["init"]["permissionMode"] == "bypassPermissions" and "none" in rec["check"]
    assert world.checks() == [], "trusted mode claims no read boundary, so there is no self-check"
    assert list(world.state.glob("check-*.json")) == []


def test_restricted_modes_still_carry_the_boundary_settings_and_default_permission_mode(world):
    assert world.launch().returncode == 0
    argv = world.launches()[-1]["argv"]
    settings = json.loads(argv_val(argv, "--settings"))
    assert settings["permissions"]["blockReadsOutsideWorkingDirectories"] is True
    assert settings["permissions"]["disableBypassPermissionsMode"] == "disable"
    assert argv_val(argv, "--permission-mode") == "default"


@pytest.mark.parametrize("kw,needle", [({"author": ""}, "--trusted-author"), ({"head": False}, "--head")])
def test_trusted_mode_needs_an_author_and_an_exact_head(world, kw, needle):
    r = trusted(world, **kw)
    assert r.returncode == 2 and needle in r.stderr and world.calls() == []


def test_trusted_mode_with_the_wrong_head_or_a_dirty_tree_is_refused(world):
    (world.wt / "a.txt").write_text("changed\n")
    r = trusted(world)
    assert r.returncode == 2 and "not clean" in r.stderr and world.calls() == []


def test_trusted_author_is_refused_outside_trusted_mode(world):
    r = world.launch("--trusted-author", "djbclark")
    assert r.returncode == 2 and "--trusted-author" in r.stderr and world.calls() == []


def test_trusted_mode_has_no_check_and_no_web(world):
    r = world.run("--check", "--mode", "trusted")
    assert r.returncode == 2 and "nothing for --check to prove" in r.stderr and world.calls() == []
    assert trusted(world, "--allow-web").returncode == 2


def test_a_permission_mode_variable_or_bypass_flag_is_still_refused_in_trusted_mode(world):
    assert trusted(world, "--permission-mode", "default").returncode == 2
    r = trusted(world, env=world.env(CLAUDE_PERMISSION_MODE="plan"))
    assert r.returncode == 2 and world.calls() == []


def test_trusted_mode_proves_tools_permission_mode_and_cwd_from_the_stream(world):
    world.scenario(init={"permissionMode": "acceptEdits"})     # a silent downgrade from bypassPermissions
    assert trusted(world).returncode == 77
    world.scenario(init={"tools": ["Read", "Grep", "Glob", "Bash", "Edit", "StructuredOutput"]})
    assert trusted(world).returncode == 77
    world.scenario(init={"mcp_servers": [{"name": "x"}]})
    assert trusted(world).returncode == 77


def test_trusted_mode_still_trips_on_a_tool_outside_its_set(world):
    world.scenario(tool_uses=[{"name": "Write", "input": {"file_path": "x"}}])
    assert trusted(world).returncode == 77


def test_trusted_mode_does_not_confine_reads_or_trip_on_a_hook_event(world):
    world.scenario(hook_event=True, tool_uses=[{"name": "Read", "input": {"file_path": "/etc/hostname"}},
                                               {"name": "Bash", "input": {"command": "git status"}}])
    r = trusted(world)
    assert r.returncode == 0, r.stderr
    world.scenario(hook_event=True)
    assert world.launch("--head", world.head).returncode == 77, "a restricted mode still trips on a hook event"


def test_trusted_mode_allows_a_worktree_symlink_that_leaves_it_but_review_mode_refuses(world):
    (world.wt / "link").symlink_to("/etc")
    git("add", "link", cwd=world.wt)
    git("commit", "-q", "-m", "link", cwd=world.wt)
    head = git("rev-parse", "HEAD", cwd=world.wt)
    assert world.launch("--head", head).returncode == 2
    assert world.launch("--trusted-author", "djbclark", "--head", head, mode="trusted").returncode == 0


def test_trusted_mode_keeps_the_scrubbed_environment(world):
    r = trusted(world, env=world.env(GH_TOKEN="g", GITHUB_TOKEN="g", MY_SECRET="s", KEEP_ME="k"))
    assert r.returncode == 0, r.stderr
    env = world.launches()[0]["env"]
    assert "GH_TOKEN" not in env and "GITHUB_TOKEN" not in env and "MY_SECRET" not in env and env["KEEP_ME"] == "k"


def test_review_pr_auto_runtime_is_yolo_for_an_owner_authored_pr(prw):
    r = prw.review()
    assert r.returncode == 0, r.stderr
    argv = prw.launches()[0]["argv"]
    assert argv_val(argv, "--tools") == "Read,Grep,Glob,Bash"
    assert argv_val(argv, "--permission-mode") == "bypassPermissions"
    assert prw.checks() == []
    doc = prw.filed()
    assert doc["runtime"] == "yolo" and doc["verdict"] == "APPROVE" and "yolo runtime" in r.stderr
    prompt = argv[-1]
    assert "You may run read-only commands" in prompt and "You cannot run commands" not in prompt
    assert prw.review("--runtime", "auto").returncode == 0


def test_review_pr_runs_a_restricted_review_when_asked_even_for_the_owner(prw):
    assert prw.review("--runtime", "restricted").returncode == 0
    (call,) = prw.launches()
    assert argv_val(call["argv"], "--permission-mode") == "default" and "You cannot run commands" in call["argv"][-1]


def test_review_pr_never_gives_an_outside_author_the_yolo_runtime(prw):
    # an outside / MEMBER / COLLABORATOR author, reviewed on explicit --allow-untrusted, stays restricted (external boundary)
    prw.gh(view={"headRefOid": prw.pr_head, "baseRefOid": prw.base, "baseRefName": "master",
                 "author": {"login": "stranger"}, "state": "OPEN"}, me="djbclark")
    for flags in ([], ["--allow-untrusted"]):
        r = prw.review(*flags)
        assert (r.returncode == 2) == (not flags), r.stderr
    argv = prw.launches()[0]["argv"]
    assert argv_val(argv, "--permission-mode") == "default" and argv_val(argv, "--tools") == "Read,Grep,Glob"
    assert prw.filed()["runtime"] == "restricted"
    before = len(prw.calls())
    r = prw.review("--runtime", "yolo", "--allow-untrusted")
    assert r.returncode == 2 and "only for a PR the operator (djbclark) authored" in r.stderr and len(prw.calls()) == before


def test_the_authenticated_user_who_is_not_the_owner_gets_the_restricted_runtime(prw):
    prw.gh(view={"headRefOid": prw.pr_head, "baseRefOid": prw.base, "baseRefName": "master",
                 "author": {"login": "operator"}, "state": "OPEN"}, me="operator")
    assert prw.review().returncode == 0
    assert argv_val(prw.launches()[0]["argv"], "--permission-mode") == "default"
    assert prw.review("--runtime", "yolo").returncode == 2


@pytest.mark.parametrize("author,me,runtime,refused", [
    ("djbclark", "djbclark", "yolo", False),            # the operator's PR: yolo, whoever owns the repository
    ("frdminc", "djbclark", None, True),                # the org's own name is no author the reviewer trusts
    ("technoeuphora", "technoeuphora", "restricted", False),   # the gh user (an org member) is reviewed, but restricted
])
def test_review_pr_trust_follows_the_operators_login_when_the_org_owns_the_repository(tmp_path, author, me, runtime, refused):
    """After the move (owner `frdminc`) the operator's PR still gets yolo, `--trusted-author djbclark`; nobody else does."""
    w = PrWorld(tmp_path, owner="frdminc")
    w.gh(view={"headRefOid": w.pr_head, "baseRefOid": w.base, "baseRefName": "master",
               "author": {"login": author}, "state": "OPEN"}, me=me)
    r = w.review()
    assert (r.returncode == 2) == refused, r.stderr
    if refused:
        assert w.calls() == []
        return
    assert r.returncode == 0, r.stderr
    argv = w.launches()[0]["argv"]
    assert w.filed()["runtime"] == runtime
    assert (argv_val(argv, "--permission-mode") == "bypassPermissions") == (runtime == "yolo")
    if runtime == "yolo":
        assert w.filed()["author"] == "djbclark"
        out = (Path(w.filed()["evidence_dir"]) / "launcher.stdout").read_text().strip().splitlines()[-1]
        assert json.loads(out)["trusted_author"] == "djbclark", "the launcher records the operator, not the repo owner"
    assert w.review("--runtime", "yolo").returncode == (0 if runtime == "yolo" else 2)


def test_a_bot_author_named_like_the_operator_never_gets_the_yolo_runtime(prw):
    prw.gh(view={"headRefOid": prw.pr_head, "baseRefOid": prw.base, "baseRefName": "master",
                 "author": {"login": "djbclark", "is_bot": True}, "state": "OPEN"})
    assert prw.review().returncode == 0
    assert argv_val(prw.launches()[-1]["argv"], "--permission-mode") == "default"
    assert prw.review("--runtime", "yolo").returncode == 2


def _push(prw, login="djbclark", type_="User", uid=131936, after=None, ref="refs/heads/feature", activity_type="push"):
    return {"activity_type": activity_type, "ref": ref, "after": after or prw.pr_head,
            "actor": {"login": login, "type": type_, "id": uid}}


def _view(prw, **extra):
    return {"headRefOid": prw.pr_head, "baseRefOid": prw.base, "baseRefName": "master",
            "author": {"login": "djbclark"}, "state": "OPEN", **extra}


@pytest.mark.parametrize("what,gh_kw", [
    ("another member pushed", lambda p: {"activity": [_push(p, "technoeuphora", uid=1)]}),
    ("a Cloud Agent pushed", lambda p: {"activity": [_push(p, "cursor[bot]", "Bot", 2)]}),
    ("the operator's login with another id", lambda p: {"activity": [_push(p, uid=999)]}),
    ("the newest update is another head", lambda p: {"activity": [_push(p, after="f" * 40), _push(p)]}),
    ("another ref", lambda p: {"activity": [_push(p, ref="refs/heads/other")]}),
    ("a branch deletion", lambda p: {"activity": [_push(p, activity_type="branch_deletion")]}),
    ("no history", lambda p: {"activity": []}),
    ("history unreadable", lambda p: {"activity_rc": 1}),
    ("the author's user id is not the pinned one", lambda p: {"user_ids": {"djbclark": 424242}}),
    ("the author's user id cannot be read", lambda p: {"user_ids": {"djbclark": None}}),
    ("the author record is not a User", lambda p: {"author_type": "Bot"}),
    ("the PR's own record cannot be read", lambda p: {"pulls_rc": 1}),
    ("the PR's own record is not json", lambda p: {"pulls_raw": "not json"}),
    ("the PR's own record is a list", lambda p: {"pulls_raw": "[]"}),
    ("the PR's own record has no user", lambda p: {"pulls_raw": "{}"}),
    ("the PR's own record has a user that is not an object", lambda p: {"pulls_raw": json.dumps({"user": "x"})}),
    ("the PR's own record names another login, with the operator's id", lambda p: {"pulls_user": {"login": "someoneelse", "id": 131936}}),
    ("the PR's own record has no login", lambda p: {"pulls_user": {"login": None, "id": 131936}}),
    ("a child PR was merged into the branch", lambda p: {"activity": [_push(p, activity_type="pr_merge")]}),
    ("a merge queue merged into the branch", lambda p: {"activity": [_push(p, activity_type="merge_queue_merge")]}),
])
def test_review_pr_gives_the_operators_pr_the_yolo_runtime_only_when_the_operator_pushed_the_head(prw, what, gh_kw):
    prw.gh(view=_view(prw), **gh_kw(prw))
    r = prw.review()
    assert r.returncode == 0, r.stderr
    argv = prw.launches()[0]["argv"]
    assert argv_val(argv, "--permission-mode") == "default" and argv_val(argv, "--tools") == "Read,Grep,Glob", what
    assert prw.filed()["runtime"] == "restricted" and "runtime restricted" in r.stderr
    before = len(prw.calls())
    r = prw.review("--runtime", "yolo")
    assert r.returncode == 2 and "authored and pushed" in r.stderr and len(prw.calls()) == before


@pytest.mark.parametrize("raw", ["not json", "[" * 100000, "{}", "[1]"])
def test_review_pr_gives_an_unreadable_branch_history_the_restricted_runtime(prw, raw):
    prw.gh(view=_view(prw), activity_raw=raw)
    r = prw.review()
    assert r.returncode == 0, r.stderr
    assert argv_val(prw.launches()[0]["argv"], "--permission-mode") == "default" and "runtime restricted" in r.stderr


def test_review_pr_asked_for_restricted_does_not_read_the_branch_history(prw):
    r = prw.review("--runtime", "restricted")
    assert r.returncode == 0 and "runtime restricted" not in r.stderr, r.stderr
    log = [json.loads(line) for line in (prw.tmp / "gh.log").read_text().splitlines()]
    assert not [a for a in log if a[:1] == ["api"] and "/activity" in a[1]] and not [a for a in log if a[:1] == ["api"] and "/pulls/" in a[1]]


@pytest.mark.parametrize("cross", [True, None, "__absent__"])
def test_review_pr_gives_a_head_in_a_fork_or_of_unknown_origin_the_restricted_runtime(prw, cross):
    prw.gh(view=_view(prw, isCrossRepository=cross))
    r = prw.review()
    assert r.returncode == 0, r.stderr
    assert argv_val(prw.launches()[0]["argv"], "--permission-mode") == "default"
    assert "fork" in r.stderr


@pytest.mark.parametrize("branch", ["a b", "x&ref=refs/heads/y", "a#b", "caf\u00e9", "x\n"])
def test_review_pr_gives_an_unusable_branch_name_the_restricted_runtime(prw, branch):
    prw.gh(view=_view(prw, headRefName=branch))
    r = prw.review()
    assert r.returncode == 0, r.stderr
    assert argv_val(prw.launches()[0]["argv"], "--permission-mode") == "default"
    assert not any("/activity" in line for line in (prw.tmp / "gh.log").read_text().splitlines())


@pytest.mark.parametrize("repo_owner", ["djbclark", "frdminc"])
def test_review_pr_reads_the_branch_history_of_the_repository_it_reviews(tmp_path, repo_owner):
    w = PrWorld(tmp_path, owner=repo_owner)
    r = w.review()
    assert r.returncode == 0, r.stderr
    assert argv_val(w.launches()[0]["argv"], "--permission-mode") == "bypassPermissions"
    log = [json.loads(line) for line in (w.tmp / "gh.log").read_text().splitlines()]
    assert ["api", f"repos/{repo_owner}/djbclark-ade/activity?ref=refs/heads/feature&direction=desc&per_page=1"] in log
    assert ["api", f"repos/{repo_owner}/djbclark-ade/pulls/7"] in log


def test_an_owner_login_is_matched_case_insensitively_and_an_unknown_author_is_not_owner(prw):
    prw.gh(view={"headRefOid": prw.pr_head, "baseRefOid": prw.base, "baseRefName": "master",
                 "author": {"login": "DJBClark"}, "state": "OPEN"})
    assert prw.review().returncode == 0
    assert argv_val(prw.launches()[-1]["argv"], "--permission-mode") == "bypassPermissions"


# W5: attempts are durable; silence or a replacement never resolves a finding.
def test_attempt_reuse_retry_and_explicit_resolution(prw):
    prw.scenario(output={"verdict": "BLOCK", "head": prw.pr_head, "findings": [
        {"file": "feature.txt", "line": 1, "severity": "high", "summary": "bad"}], "note": "n"})
    assert prw.review("--no-deadline").returncode == 1
    first = prw.filed()
    attempts = list((prw.state / "attempts").glob("*.json"))
    assert len(attempts) == 1
    original = attempts[0].read_bytes()
    prw.scenario()
    assert prw.review("--no-deadline", "--json").returncode == 1
    assert len(prw.launches()) == 1
    assert prw.review("--no-deadline", "--retry").returncode == 1
    assert prw.filed()["unresolved_findings"] == first["unresolved_findings"]
    assert attempts[0].read_bytes() == original
    fid = next(iter(first["unresolved_findings"]))
    assert prw.review("--no-deadline", "--retry", "--resolve-finding", fid).returncode == 0
    assert not prw.filed()["unresolved_findings"]
    assert len(list((prw.state / "attempts").glob("*.json"))) == 3
    for attempt in (prw.state / "attempts").glob("*.json"):
        assert attempt.stat().st_mode & 0o777 == 0o600


def test_concurrent_review_is_refused_before_launch(prw):
    import fcntl
    prw.state.mkdir()
    with (prw.state / "djbclark__djbclark-ade-pr7.lock").open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = prw.review("--no-deadline")
        assert result.returncode == 2 and "active" in result.stderr
        assert not prw.calls()


def test_stall_preserves_stream_and_replacement_attempts(prw):
    prw.scenario(sleep=60)
    result = prw.review("--no-deadline", "--stall-timeout", "0.2", "--replacement-model", "replacement")
    assert result.returncode == 124, result.stderr
    attempts = [json.loads(p.read_text()) for p in (prw.state / "attempts").glob("*.json")]
    assert len(attempts) == 2 and len(prw.launches()) == 2
    assert {a["model"] for a in attempts} == {None, "replacement"}
    for attempt in attempts:
        evidence = Path(attempt["evidence_dir"])
        assert '"init"' in (evidence / "stream.jsonl").read_text()
        assert (evidence / "stream.jsonl").stat().st_mode & 0o777 == 0o600
        assert (evidence / "launcher.stderr").exists()
        assert attempt["exit"] == 124


def test_evidence_cannot_be_overwritten(world):
    world.passed_check()
    evidence = world.tmp / "evidence"
    assert world.launch("--evidence-dir", str(evidence)).returncode == 0
    original = (evidence / "stream.jsonl").read_bytes()
    assert world.launch("--evidence-dir", str(evidence)).returncode == 2
    assert (evidence / "stream.jsonl").read_bytes() == original
    assert len(world.launches()) == 1


def test_history_carries_findings_across_heads_and_loads_legacy_records(tmp_path):
    rp = load_launcher(REVIEW_PR)
    prefix = "owner__repo-pr7-"
    finding = {"file": "x", "line": 1, "severity": "high", "summary": "bad"}
    fid = rp.finding_id(finding)
    rp.write_private(tmp_path / (prefix + "a.json"), json.dumps({"started": "1", "findings": [finding]}))
    rp.write_private(tmp_path / "attempts" / (prefix + "b-2.json"), json.dumps({
        "started": "2", "attempt_id": "2", "findings": [], "resolved_findings": []}))
    assert rp.unresolved_findings(tmp_path, prefix) == {fid: finding}
    rp.write_private(tmp_path / "attempts" / (prefix + "c-3.json"), json.dumps({
        "started": "3", "attempt_id": "3", "resolved_findings": [fid], "findings": []}))
    assert rp.unresolved_findings(tmp_path, prefix) == {}
    rp.write_private(tmp_path / "attempts" / (prefix + "d-4.json"), json.dumps({
        "started": "4", "attempt_id": "4", "findings": [finding]}))
    assert rp.unresolved_findings(tmp_path, prefix) == {fid: finding}
    (tmp_path / (prefix + "broken.json")).write_text("{")
    with pytest.raises(ValueError):
        rp.unresolved_findings(tmp_path, prefix)


def test_legacy_findings_survive_compatibility_record_overwrite(prw):
    finding = {"file": "feature.txt", "line": 1, "severity": "high", "summary": "legacy"}
    prw.state.mkdir()
    latest = prw.state / f"djbclark__djbclark-ade-pr7-{prw.pr_head}.json"
    latest.write_text(json.dumps({"started": "2000", "result": "block", "findings": [finding]}))
    assert prw.review("--no-deadline").returncode == 1
    assert prw.review("--no-deadline", "--retry").returncode == 1
    assert prw.filed()["unresolved_findings"]
    assert list((prw.state / "attempts").glob("*-legacy.json"))


def test_killed_caller_does_not_release_lock_while_reviewer_runs(prw):
    import fcntl
    prw.scenario(sleep=60)
    caller = subprocess.Popen([sys.executable, "-I", str(REVIEW_PR), "7", "--no-deadline",
                               "--timeout", "4"], env=prw.env(), cwd=str(prw.clone),
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 20
        while not prw.launches() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert prw.launches()
        caller.kill()
        caller.wait(timeout=5)
        result = prw.review("--no-deadline")
        assert result.returncode == 2 and "active" in result.stderr
        assert len(prw.launches()) == 1
        lock = prw.state / "djbclark__djbclark-ade-pr7.lock"
        with lock.open() as held:
            deadline = time.monotonic() + 20
            while True:
                try:
                    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    assert time.monotonic() < deadline
                    time.sleep(0.1)
    finally:
        if caller.poll() is None:
            caller.kill()
            caller.wait(timeout=5)


def test_approve_with_low_findings_stays_advisory_while_medium_high_and_prior_blocks_still_block(prw):
    """Issue #1136: low-severity notes under APPROVE do not override APPROVE to BLOCK, while high/medium
    under APPROVE and any finding from a prior BLOCK attempt still block until explicitly resolved."""
    low_note = {"file": "feature.txt", "line": 1, "severity": "low", "summary": "documented tradeoff"}
    # Case 1: APPROVE with low-severity findings -> exit 0, advisory_findings populated, unresolved_findings empty.
    prw.scenario(output={"verdict": "APPROVE", "head": prw.pr_head, "findings": [low_note], "note": "ok"})
    r1 = prw.review("--no-deadline", "--json")
    assert r1.returncode == 0, r1.stderr
    rec1 = prw.filed()
    assert rec1["verdict"] == "APPROVE"
    assert rec1["unresolved_findings"] == {}
    assert len(rec1["advisory_findings"]) == 1
    assert rec1["findings"] == [low_note]

    # Case 2: APPROVE with a medium finding -> fails closed to BLOCK (exit 1) and enters unresolved_findings.
    med_finding = {"file": "feature.txt", "line": 2, "severity": "medium", "summary": "real bug"}
    prw.scenario(output={"verdict": "APPROVE", "head": prw.pr_head, "findings": [med_finding, low_note], "note": "n"})
    r2 = prw.review("--no-deadline", "--retry", "--json")
    assert r2.returncode == 1, r2.stderr
    rec2 = prw.filed()
    assert rec2["verdict"] == "BLOCK"
    assert len(rec2["unresolved_findings"]) == 1
    med_fid = next(iter(rec2["unresolved_findings"]))
    assert rec2["unresolved_findings"][med_fid] == med_finding

    # Case 3: Subsequent APPROVE with only low_note STILL blocks because med_finding is unresolved!
    prw.scenario(output={"verdict": "APPROVE", "head": prw.pr_head, "findings": [low_note], "note": "ok"})
    r3 = prw.review("--no-deadline", "--retry", "--json")
    assert r3.returncode == 1, r3.stderr
    assert med_fid in prw.filed()["unresolved_findings"]

    # Case 4: Resolving med_fid lets APPROVE with the same low_note succeed (exit 0)!
    r4 = prw.review("--no-deadline", "--retry", "--resolve-finding", med_fid, "--json")
    assert r4.returncode == 0, r4.stderr
    rec4 = prw.filed()
    assert rec4["verdict"] == "APPROVE"
    assert rec4["unresolved_findings"] == {}
    assert len(rec4["advisory_findings"]) == 1
    adv_fid = next(iter(rec4["advisory_findings"]))

    # Advisory IDs are not unresolved and cannot be passed to --resolve-finding (exit 2).
    r5 = prw.review("--no-deadline", "--retry", "--resolve-finding", adv_fid)
    assert r5.returncode == 2
    assert "unknown unresolved finding" in r5.stderr


def test_block_with_low_finding_stays_blocking_until_explicitly_resolved(prw):
    """Issue #1136: a low-severity finding emitted under BLOCK remains blocking across later APPROVE retries."""
    low_block = {"file": "feature.txt", "line": 1, "severity": "low", "summary": "blocking low"}
    prw.scenario(output={"verdict": "BLOCK", "head": prw.pr_head, "findings": [low_block], "note": "block"})
    assert prw.review("--no-deadline").returncode == 1
    first = prw.filed()
    assert len(first["unresolved_findings"]) == 1
    fid = next(iter(first["unresolved_findings"]))

    # Later APPROVE without --resolve-finding cannot erase the prior BLOCK's low finding.
    prw.scenario(output={"verdict": "APPROVE", "head": prw.pr_head, "findings": [], "note": "ok"})
    assert prw.review("--no-deadline", "--retry").returncode == 1
    assert fid in prw.filed()["unresolved_findings"]

    # Explicit --resolve-finding clears it.
    assert prw.review("--no-deadline", "--retry", "--resolve-finding", fid).returncode == 0
    assert prw.filed()["unresolved_findings"] == {}


def test_legacy_pre590_approve_record_with_low_finding_stays_blocking(tmp_path):
    """MEDIUM-1 regression (#1142): pre-#590 records stored verdict='APPROVE' without model_verdict;
    fail closed so their low findings stay in unresolved_findings until explicitly resolved."""
    mod = load_launcher(REVIEW_PR)
    sd = tmp_path / "state"
    (sd / "attempts").mkdir(parents=True)
    low_legacy = {"file": "a.py", "line": 3, "severity": "low", "summary": "legacy low"}
    prefix = "owner__repo-pr42-"
    (sd / f"{prefix}{'a' * 40}.json").write_text(json.dumps({
        "verdict": "APPROVE",
        "result": "approve",
        "started": "2026-11-01T00:00:00Z",
        "findings": [low_legacy],
    }) + "\n")
    unresolved = mod.unresolved_findings(sd, prefix)
    fid = mod.finding_id(low_legacy)
    assert unresolved == {fid: low_legacy}


@pytest.mark.parametrize(
    ("finding", "verdict", "expected"),
    [
        ({"file": "a.py", "severity": "high", "summary": "s"}, "APPROVE", True),
        ({"file": "a.py", "severity": "medium", "summary": "s"}, "APPROVE", True),
        ({"file": "a.py", "summary": "missing severity"}, "APPROVE", True),
        ({"file": "a.py", "severity": None, "summary": "none"}, "APPROVE", True),
        ({"file": "a.py", "severity": ["low"], "summary": "list"}, "APPROVE", True),
        ({"file": "a.py", "severity": "info", "summary": "unknown"}, "APPROVE", True),
        ({"file": "a.py", "severity": " LOW\n", "summary": "normalized"}, "APPROVE", False),
        ({"file": "a.py", "severity": "low", "summary": "block low"}, "BLOCK", True),
        ({"file": "a.py", "severity": "low", "summary": "missing verdict"}, None, True),
    ],
)
def test_is_blocking_finding_fails_closed_on_high_missing_and_unrecognized_severity(
    tmp_path, finding, verdict, expected
):
    """LOW-1 regression (#1142): is_blocking_finding and unresolved_findings fail closed on any
    severity other than normalized 'low' under explicit model_verdict='APPROVE'."""
    mod = load_launcher(REVIEW_PR)
    assert mod.is_blocking_finding(finding, verdict) is expected
    sd = tmp_path / "state"
    (sd / "attempts").mkdir(parents=True)
    prefix = "owner__repo-pr99-"
    rec = {"attempt_id": "a1", "started": "2026-12-01T00:00:00Z", "findings": [finding]}
    if verdict is not None:
        rec["model_verdict"] = verdict
    (sd / "attempts" / f"{prefix}a1.json").write_text(json.dumps(rec) + "\n")
    unresolved = mod.unresolved_findings(sd, prefix)
    if expected:
        assert unresolved == {mod.finding_id(finding): finding}
    else:
        assert unresolved == {}
