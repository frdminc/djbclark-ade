"""bin/ade-new-worktree: base resolution (main / master / unset origin/HEAD / neither), refusal, claim call."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "bin" / "ade-new-worktree"
GIT_ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}

STUB = """#!/usr/bin/env python3
import json, os, sys
open(os.environ["STUB_OUT"], "w").write(json.dumps(sys.argv[1:]))
if os.environ.get("STUB_FAIL"):
    print("boom", file=sys.stderr)
    sys.exit(4)
print("/state/claims/stub-claim-id.json")
"""


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=GIT_ENV).stdout.strip()


def make_remote(base: Path, branches: list[str], head: str | None) -> Path:
    """A bare remote holding `branches` (each one empty commit); HEAD -> refs/heads/<head> (may not exist)."""
    seed = base / "seed"
    seed.mkdir()
    git("init", "-q", "-b", branches[0], cwd=seed)
    git("commit", "-q", "--allow-empty", "-m", "init", cwd=seed)
    for b in branches[1:]:
        git("branch", b, cwd=seed)
    bare = base / "remote.git"
    git("clone", "-q", "--bare", str(seed), str(bare), cwd=base)
    if head is not None:
        git("symbolic-ref", "HEAD", f"refs/heads/{head}", cwd=bare)
    return bare


def make_clone(base: Path, bare: Path, *, unset_head: bool = False) -> Path:
    co = base / "proj"
    subprocess.run(["git", "clone", "-q", str(bare), str(co)], check=True, capture_output=True, env=GIT_ENV)
    if unset_head:
        git("remote", "set-head", "origin", "-d", cwd=co)
    return co


@pytest.fixture
def env(tmp_path, monkeypatch):
    out = tmp_path / "stub.json"
    stub = tmp_path / "stub_claims.py"
    stub.write_text(STUB)
    monkeypatch.setenv("STUB_OUT", str(out))
    monkeypatch.delenv("STUB_FAIL", raising=False)
    for k in IDENT_VARS:  # in-process main() runs read the guard identity from os.environ: fix it, whatever runs the suite
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PASEO_AGENT_ID", CALLER)
    return {"out": out, "stub": stub, "root": tmp_path / "wts"}


CALLER = "bb7b92ed-4e31-47e5-a7ae-2fb2747afccd"
IDENT_VARS = ("ADE_CLAIM_ID", "PASEO_AGENT_ID", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "ACP_RUN_AGENT")


def caller_env(paseo=CALLER, session=None):
    """The guard's identity inputs, fixed: PASEO_AGENT_ID (blank = an Agent-tool sub-agent) and the Claude session id."""
    e = {k: v for k, v in GIT_ENV.items() if k not in IDENT_VARS and not k.startswith("CODEX_")}
    if paseo is not None:
        e["PASEO_AGENT_ID"] = paseo
    if session:
        e["CLAUDE_CODE_SESSION_ID"] = session
    return e


def run_tool(env, co, *extra, name="slice", ident=None):
    env["root"].mkdir(exist_ok=True)
    return subprocess.run(
        [sys.executable, str(TOOL), "--repo", str(co), "--name", name, "--root", str(env["root"]),
         "--claims-bin", str(env["stub"]), *extra],
        capture_output=True, text=True, env={**(ident or caller_env()), "STUB_OUT": str(env["out"]),
                                             **({"STUB_FAIL": "1"} if os.environ.get("STUB_FAIL") else {})})


@pytest.mark.parametrize("default", ["main", "master"])
def test_resolves_origin_head_default(tmp_path, env, default):
    other = "master" if default == "main" else "main"
    co = make_clone(tmp_path, make_remote(tmp_path, [default, other], default))
    r = run_tool(env, co)
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["base"] == f"origin/{default}"
    assert j["path"] == str(env["root"] / "proj-slice-wt")
    assert j["branch"] == "slice" and j["claim_id"] == "stub-claim-id"
    assert j["base_sha"] == git("rev-parse", f"origin/{default}", cwd=co)
    assert git("rev-parse", "HEAD", cwd=j["path"]) == j["base_sha"]
    assert git("symbolic-ref", "--short", "HEAD", cwd=j["path"]) == "slice"


def test_unset_origin_head_uses_remote_symref(tmp_path, env):
    # both exist, remote HEAD is master: a main-first guess would be wrong
    co = make_clone(tmp_path, make_remote(tmp_path, ["main", "master"], "master"), unset_head=True)
    r = run_tool(env, co)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["base"] == "origin/master"
    # (modern git's own `fetch` recreates a missing origin/HEAD; the tool never runs `remote set-head`)


@pytest.mark.parametrize("branches,expect", [(["master"], "origin/master"), (["master", "main"], "origin/main")])
def test_no_symref_anywhere_falls_back_main_then_master(tmp_path, env, branches, expect):
    # remote HEAD names a branch that does not exist, origin/HEAD unset
    co = make_clone(tmp_path, make_remote(tmp_path, branches, "trunk"), unset_head=True)
    r = run_tool(env, co)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["base"] == expect


def test_dangling_origin_head_is_not_trusted(tmp_path, env):
    bare = make_remote(tmp_path, ["main", "master"], "master")
    co = make_clone(tmp_path, bare)
    git("update-ref", "-d", "refs/remotes/origin/master", cwd=co)  # origin/HEAD -> missing ref until fetch
    git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/gone", cwd=co)
    r = run_tool(env, co)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["base"] == "origin/master"  # the fetch refilled it; `gone` never used


def test_neither_branch_refuses_and_creates_nothing(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["trunk"], "nothere"), unset_head=True)
    r = run_tool(env, co)
    assert r.returncode == 2
    assert "cannot resolve a base branch" in r.stderr and "origin/main" in r.stderr
    assert r.stdout == ""
    assert not (env["root"] / "proj-slice-wt").exists()
    assert not env["out"].exists()
    assert "slice" not in git("branch", "--list", cwd=co)


def test_claim_call_owned_by_paseo_agent_id_default(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = run_tool(env, co)
    argv = json.loads(env["out"].read_text())
    assert r.returncode == 0
    assert argv[0] == "new" and argv[argv.index("--path") + 1] == str(env["root"] / "proj-slice-wt")
    assert argv[argv.index("--owner-agent") + 1] == CALLER and "--ownerless" not in argv


def test_empty_paseo_agent_id_owner_is_the_claude_session_id(tmp_path, env):
    """An Agent-tool sub-agent or REPL call: PASEO_AGENT_ID is empty, the guard names the Claude session id."""
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = run_tool(env, co, ident=caller_env(paseo="", session=CALLER))
    argv = json.loads(env["out"].read_text())
    assert r.returncode == 0, r.stderr
    assert argv[argv.index("--owner-session") + 1] == CALLER and "--owner-agent" not in argv and "--ownerless" not in argv


def test_paseo_agent_id_wins_over_the_session_id_as_owner(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    other = "8ec213c7-f373-4829-88a2-5a1c8fe6b8b4"
    assert run_tool(env, co, ident=caller_env(paseo=CALLER, session=other)).returncode == 0
    argv = json.loads(env["out"].read_text())
    assert argv[argv.index("--owner-agent") + 1] == CALLER


def test_non_uuid_identities_are_session_owners(tmp_path, env):
    """ADE_CLAIM_ID and a harness-label PASEO_AGENT_ID are no Paseo agent: owner.session, which is_mine accepts."""
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = run_tool(env, co, ident={**caller_env(paseo=CALLER), "ADE_CLAIM_ID": "some-claim-id"})
    assert r.returncode == 0, r.stderr
    argv = json.loads(env["out"].read_text())
    assert argv[argv.index("--owner-session") + 1] == "some-claim-id" and "--owner-agent" not in argv
    r = run_tool(env, co, name="other", ident=caller_env(paseo="codex"))
    assert r.returncode == 0, r.stderr
    argv = json.loads(env["out"].read_text())
    assert argv[argv.index("--owner-session") + 1] == "codex" and "--owner-agent" not in argv


def test_no_resolvable_identity_refuses_before_creating_anything(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = run_tool(env, co, ident=caller_env(paseo=""))
    assert r.returncode == 2
    assert "--owner-agent" in r.stderr and "bind-owner --id" in r.stderr and "ade_claims.py" in r.stderr
    assert not (env["root"] / "proj-slice-wt").exists() and not env["out"].exists()
    assert "slice" not in git("branch", "--list", cwd=co)


def test_explicit_ownerless_still_works_and_names_the_bind_owner_line(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = run_tool(env, co, "--ownerless", ident=caller_env(paseo=""))
    argv = json.loads(env["out"].read_text())
    assert r.returncode == 0, r.stderr
    assert "--ownerless" in argv and "--owner-agent" not in argv
    assert "bind-owner --id stub-claim-id --owner-agent" in r.stderr


def test_claim_call_with_owner_agent(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    agent = "8ec213c7-f373-4829-88a2-5a1c8fe6b8b4"
    r = run_tool(env, co, "--owner-agent", agent)
    argv = json.loads(env["out"].read_text())
    assert r.returncode == 0
    assert argv[argv.index("--owner-agent") + 1] == agent and "--ownerless" not in argv


def test_claim_failure_keeps_worktree_and_exits_5(tmp_path, env, monkeypatch):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    monkeypatch.setenv("STUB_FAIL", "1")
    r = run_tool(env, co)
    assert r.returncode == 5
    assert "was created but the claim failed" in r.stderr and "boom" in r.stderr
    assert (env["root"] / "proj-slice-wt" / ".git").exists()


def test_dirty_shared_checkout_is_untouched(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    (co / "scratch.txt").write_text("mine\n")
    (co / "other.txt").write_text("x\n")
    git("add", "other.txt", cwd=co)
    before = git("status", "--porcelain", cwd=co)
    head = git("rev-parse", "HEAD", cwd=co)
    r = run_tool(env, co)
    assert r.returncode == 0, r.stderr
    assert git("status", "--porcelain", cwd=co) == before
    assert git("rev-parse", "HEAD", cwd=co) == head
    assert (co / "scratch.txt").read_text() == "mine\n"


def test_linked_worktree_as_repo_names_the_main_checkout(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    first = run_tool(env, co, name="one")
    assert first.returncode == 0, first.stderr
    second = run_tool(env, Path(json.loads(first.stdout)["path"]), name="two")
    assert second.returncode == 0, second.stderr
    assert json.loads(second.stdout)["path"] == str(env["root"] / "proj-two-wt")


@pytest.mark.parametrize("extra,msg", [
    (["--name", "bad slug"], "--name must match"),
    (["--name", "../x"], "--name must match"),
    (["--name", "ok", "--branch=-evil"], "not a valid branch name"),
    (["--name", "ok", "--branch", "a b"], "not a valid branch name"),
])
def test_bad_arguments_refused(tmp_path, env, extra, msg):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = subprocess.run([sys.executable, str(TOOL), "--repo", str(co), "--root", str(env["root"]),
                        "--claims-bin", str(env["stub"]), *extra], capture_output=True, text=True, env=caller_env())
    assert r.returncode == 2 and msg in r.stderr
    assert not env["root"].exists() or not list(env["root"].iterdir())


def test_existing_path_and_branch_refused(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    assert run_tool(env, co).returncode == 0
    again = run_tool(env, co)
    assert again.returncode == 2 and "already exists" in again.stderr
    clash = run_tool(env, co, "--branch", "slice", name="other")
    assert clash.returncode == 2 and "branch 'slice' already exists" in clash.stderr


def test_not_a_repo_and_no_origin(tmp_path, env):
    plain = tmp_path / "plain"
    plain.mkdir()
    assert "not a git repository" in run_tool(env, plain).stderr
    solo = tmp_path / "solo"
    solo.mkdir()
    git("init", "-q", "-b", "main", cwd=solo)
    r = run_tool(env, solo)
    assert r.returncode == 2 and "no remote named origin" in r.stderr


def test_fetch_failure_exits_3(tmp_path, env):
    bare = make_remote(tmp_path, ["main"], "main")
    co = make_clone(tmp_path, bare)
    git("remote", "set-url", "origin", str(tmp_path / "missing.git"), cwd=co)
    r = run_tool(env, co)
    assert r.returncode == 3 and "git fetch origin failed" in r.stderr
    assert not (env["root"] / "proj-slice-wt").exists()


def test_real_claims_tool_end_to_end(tmp_path, env, monkeypatch):
    """No stub: the real ade_claims.py (state dir in tmp) records an ownerless claim for the new worktree."""
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "state"))
    env["root"].mkdir()
    r = subprocess.run([sys.executable, str(TOOL), "--repo", str(co), "--name", "e2e", "--root", str(env["root"])],
                       capture_output=True, text=True, env={**caller_env(paseo="", session=CALLER), "ADE_STATE_DIR": str(tmp_path / "state")})
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["base"] == "origin/master" and j["claim_id"]
    lst = subprocess.run([sys.executable, str(ROOT / "bin" / "ade_claims.py"), "list", "--json"],
                         capture_output=True, text=True, env={**GIT_ENV, "ADE_STATE_DIR": str(tmp_path / "state")})
    assert j["claim_id"] in lst.stdout
    # the owner is the caller: the guard's own is_mine accepts it (the bug: no owner, the claim id stood in for it)
    sys.path.insert(0, str(ROOT / "bin"))
    import ade_claims
    claim = next(c for c in json.loads(lst.stdout) if c["id"] == j["claim_id"])
    # a bare session id is owner.session, never a Paseo-shaped owner.agent the ade-claim plugin could rebind as "gone"
    assert claim["owner"]["session"] == CALLER and not claim["owner"]["agent"]
    assert ade_claims._bind_owner_shape(claim) is None and ade_claims.is_mine(claim, CALLER)


def test_renamed_remote_default_is_not_stale(tmp_path, env):
    """Remote renamed master -> main and advanced: origin/HEAD and a lingering origin/master are stale."""
    bare = make_remote(tmp_path, ["master"], "master")
    co = make_clone(tmp_path, bare)
    assert git("symbolic-ref", "--short", "refs/remotes/origin/HEAD", cwd=co) == "origin/master"
    git("branch", "-m", "master", "main", cwd=bare)
    git("symbolic-ref", "HEAD", "refs/heads/main", cwd=bare)
    tree = git("rev-parse", "main^{tree}", cwd=bare)
    new = git("commit-tree", tree, "-p", "main", "-m", "after rename", cwd=bare)
    git("update-ref", "refs/heads/main", new, cwd=bare)
    r = run_tool(env, co)
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["base"] == "origin/main" and j["base_sha"] == new
    assert "stale" in r.stderr
    assert git("rev-parse", "HEAD", cwd=j["path"]) == new


def test_ambiguous_main_and_master_warns(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master", "main"], "trunk"), unset_head=True)
    r = run_tool(env, co)
    assert r.returncode == 0 and json.loads(r.stdout)["base"] == "origin/main"
    assert "both origin/main and origin/master exist" in r.stderr


def test_relative_root_is_made_absolute_and_not_inside_checkout(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = subprocess.run([sys.executable, str(TOOL), "--repo", str(co), "--name", "rel", "--root", "relroot",
                        "--claims-bin", str(env["stub"])], cwd=tmp_path, capture_output=True, text=True,
                       env={**caller_env(), "STUB_OUT": str(env["out"])})
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["path"] == str(tmp_path.resolve() / "relroot" / "proj-rel-wt")
    assert git("status", "--porcelain", cwd=co) == ""
    inside = run_tool(env, co, "--root", str(co / "sub"), name="in")
    assert inside.returncode == 2 and "lies inside a checkout of the repository" in inside.stderr


def _load_tool():
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("ade_new_worktree_mod", str(TOOL))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_worktree_add_timeout_exits_4_naming_path(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    real = mod.git

    def slow(repo, *args, **kw):
        if args[:2] == ("worktree", "add"):
            raise subprocess.TimeoutExpired(["git"], 1)
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", slow)
    rc = mod.main(["--repo", str(co), "--name", "t", "--root", str(env["root"]), "--claims-bin", str(env["stub"])])
    err = capsys.readouterr().err
    assert rc == 4 and "timed out" in err and "proj-t-wt" in err


def test_claim_timeout_exits_5_keeping_worktree(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    real_run = subprocess.run

    def fake_run(cmd, *a, **kw):
        if cmd[0] == sys.executable:
            raise subprocess.TimeoutExpired(cmd, 60)
        return real_run(cmd, *a, **kw)
    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    env["root"].mkdir()
    rc = mod.main(["--repo", str(co), "--name", "c", "--root", str(env["root"]), "--claims-bin", str(env["stub"])])
    err = capsys.readouterr().err
    assert rc == 5 and "claim timed out" in err
    assert (env["root"] / "proj-c-wt" / ".git").exists()


def test_ls_remote_failure_after_fetch_refuses_exit_3(tmp_path, env, monkeypatch, capsys):
    """A failing remote-HEAD lookup must not fall back to the local (possibly stale) origin/HEAD."""
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    real = mod.git

    def flaky(repo, *args, **kw):
        if args and args[0] == "ls-remote":
            return subprocess.CompletedProcess(args, 128, "", "fatal: unable to access remote")
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", flaky)
    rc = mod.main(["--repo", str(co), "--name", "l", "--root", str(env["root"]), "--claims-bin", str(env["stub"])])
    err = capsys.readouterr().err
    assert rc == 3 and "ls-remote" in err and "unable to access" in err
    assert not (env["root"] / "proj-l-wt").exists()
    assert not env["out"].exists()


def test_git_location_vars_are_scrubbed(tmp_path, env):
    """GIT_DIR / GIT_WORK_TREE / GIT_COMMON_DIR exported by a hook must not redirect the child git calls."""
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    other = tmp_path / "other"
    other.mkdir()
    git("init", "-q", "-b", "elsewhere", cwd=other)
    git("commit", "-q", "--allow-empty", "-m", "other", cwd=other)
    env["root"].mkdir()
    r = subprocess.run(
        [sys.executable, str(TOOL), "--repo", str(co), "--name", "scrub", "--root", str(env["root"]),
         "--claims-bin", str(env["stub"])],
        capture_output=True, text=True,
        env={**caller_env(), "STUB_OUT": str(env["out"]), "GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other),
             "GIT_COMMON_DIR": str(other / ".git"), "GIT_INDEX_FILE": str(other / ".git" / "index")})
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["base"] == "origin/main" and j["repo"] == str(co)
    assert git("rev-parse", "HEAD", cwd=j["path"]) == git("rev-parse", "origin/main", cwd=co)
    # the unrelated repo gained no worktree and no branch
    assert git("worktree", "list", cwd=other).count("\n") == 0
    assert "scrub" not in git("branch", "--list", cwd=other)


def test_root_inside_a_linked_worktree_is_refused(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    first = run_tool(env, co, name="one")
    assert first.returncode == 0, first.stderr
    linked = Path(json.loads(first.stdout)["path"])
    for repo_arg in (co, linked):
        r = run_tool(env, repo_arg, "--root", str(linked / "nested"), name="two")
        assert r.returncode == 2 and "lies inside a checkout of the repository" in r.stderr
    assert not (linked / "nested").exists()


def test_root_inside_worktree_with_newline_in_path_is_refused(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    odd = tmp_path / "p\nq"
    git("worktree", "add", "-q", "-b", "oddbranch", str(odd), cwd=co)
    r = run_tool(env, co, "--root", str(odd / "sub"), name="nl")
    assert r.returncode == 2 and "lies inside a checkout of the repository" in r.stderr
    assert not (odd / "sub").exists()


def test_worktree_list_failure_refuses(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    real = mod.git

    def broken(repo, *args, **kw):
        if args[:2] == ("worktree", "list"):
            return subprocess.CompletedProcess(args, 1, "", "boom")
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", broken)
    rc = mod.main(["--repo", str(co), "--name", "w", "--root", str(env["root"]), "--claims-bin", str(env["stub"])])
    assert rc == 2 and "git worktree list failed" in capsys.readouterr().err
    assert not (env["root"] / "proj-w-wt").exists()


@pytest.mark.parametrize("raw,expected", [("1301", 1301), ("#1301", 1301), (" 42 ", 42)])
def test_parse_issue_valid(raw, expected):
    mod = _load_tool()
    assert mod.parse_issue(raw) == expected


@pytest.mark.parametrize("raw", ["0", "-5", "abc", "", "#", "13a", "9" * 5000])
def test_parse_issue_invalid_refuses(tmp_path, env, raw):
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    r = run_tool(env, co, "--issue", raw)
    assert r.returncode == 2 and "--issue must be a positive integer" in r.stderr
    assert not (env["root"] / "proj-slice-wt").exists()


@pytest.mark.parametrize("url,slug", [
    ("https://github.com/djbclark/djbclark-ade.git", "djbclark/djbclark-ade"),
    ("https://GITHUB.COM/djbclark/djbclark-ade/", "djbclark/djbclark-ade"),
    ("git@github.com:frdminc/aiuse.git", "frdminc/aiuse"),
    ("ssh://git@github.com/djbclark/paseo.git", "djbclark/paseo"),
    ("ssh://git@github.com:22/djbclark/paseo.git", "djbclark/paseo"),
    ("/tmp/local/remote.git", None),
    ("https://forgejo.mit.edu/djbclark/foo.git", None),
    ("https://github.com/-bad/repo.git", None),
])
def test_github_repo_slug(url, slug):
    mod = _load_tool()
    assert mod.github_repo_slug(url) == slug


@pytest.mark.parametrize("branch,issue,match", [
    ("issue-1301-context", 1301, True),
    ("origin/claude/issue-278-checkpointing", 278, True),
    ("origin/fix/approval-window-auth-1276", 1276, True),
    ("1301-guard", 1301, True),
    ("gh-42", 42, True),
    ("issue42", 42, True),
    ("issue-2026-12-08", 2026, True),
    ("feat/foo-13010", 1301, False),
    ("feat/v2-something", 2, False),
    ("feat/s9-phase2", 9, False),
    ("feat/foo-2026-12-08", 12, False),
    ("feat/foo-2026-12-08", 8, False),
    ("release_2026-12-08_snapshot", 12, False),
    ("release_2026-12-08_snapshot", 8, False),
])
def test_branch_mentions_issue(branch, issue, match):
    mod = _load_tool()
    assert mod.branch_mentions_issue(branch, issue) is match


@pytest.mark.parametrize("pr,issue,slug,match", [
    ({"headRefName": "fix/issue-1301", "title": "unrelated", "body": ""}, 1301, "o/r", True),
    ({"headRefName": "other", "title": "Fix #1301 window", "body": ""}, 1301, "o/r", True),
    ({"headRefName": "other", "title": "x", "body": "Closes 1301"}, 1301, "o/r", True),
    ({"headRefName": "other", "title": "x", "body": "See o/r#1301"}, 1301, "o/r", True),
    ({"headRefName": "other", "title": "x", "body": "See https://github.com/o/r/issues/1301"}, 1301, "o/r", True),
    ({"headRefName": "other", "title": "Fix #13010", "body": "issue 13010"}, 1301, "o/r", False),
    ({"headRefName": "other", "title": "x", "body": "See other/repo#42"}, 42, "o/r", False),
    ({"headRefName": "other", "title": "x", "body": "See https://example.com/other/issues/42"}, 42, "o/r", False),
    ({"headRefName": "other", "title": "Fix #42abc", "body": "/issues/42abc"}, 42, "o/r", False),
    ({"headRefName": "other", "title": "Fix #42_suffix", "body": "https://github.com/o/r/issues/42_suffix"}, 42, "o/r", False),
])
def test_pr_mentions_issue(pr, issue, slug, match):
    mod = _load_tool()
    assert mod.pr_mentions_issue(pr, issue, slug) is match


def test_issue_second_worktree_without_issue_in_branch_name_is_refused(tmp_path, env):
    """P1: --name parser --issue 1301 records branch.parser.ade-issue so a later --name parser-followup --issue 1301 refuses."""
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    first = run_tool(env, co, "--issue", "1301", name="parser")
    assert first.returncode == 0, first.stderr
    second = run_tool(env, co, "--issue", "1301", name="parser-followup")
    assert second.returncode == 2
    assert "parser (recorded for issue #1301)" in second.stderr
    assert not (env["root"] / "proj-parser-followup-wt").exists()


def test_issue_deleted_remote_branch_does_not_stale_block(tmp_path, env):
    """P2: ls-remote --heads sees live remote branches, so a deleted remote branch not pruned locally does not block."""
    bare = make_remote(tmp_path, ["main", "issue-1301-stale"], "main")
    co = make_clone(tmp_path, bare)
    git("branch", "-D", "issue-1301-stale", cwd=bare)
    r = run_tool(env, co, "--issue", "1301")
    assert r.returncode == 0, r.stderr


def test_issue_refuses_when_remote_branch_matches(tmp_path, env):
    bare = make_remote(tmp_path, ["main", "fix/issue-1301-window"], "main")
    co = make_clone(tmp_path, bare)
    r = run_tool(env, co, "--issue", "1301")
    assert r.returncode == 2
    assert "issue #1301 already has existing work" in r.stderr
    assert "origin/fix/issue-1301-window" in r.stderr
    assert "--allow-duplicate" in r.stderr
    assert not (env["root"] / "proj-slice-wt").exists()
    assert not env["out"].exists()


def test_issue_allow_duplicate_warns_and_proceeds(tmp_path, env):
    bare = make_remote(tmp_path, ["main", "issue-1301-window"], "main")
    co = make_clone(tmp_path, bare)
    r = run_tool(env, co, "--issue", "#1301", "--allow-duplicate")
    assert r.returncode == 0, r.stderr
    assert "warning: issue #1301 duplicate check triggered" in r.stderr
    assert "--allow-duplicate" in r.stderr
    j = json.loads(r.stdout)
    assert j["issue"] == 1301
    argv = json.loads(env["out"].read_text())
    assert "(issue #1301)" in argv[argv.index("--purpose") + 1]


def test_issue_clean_passes_and_records_issue(tmp_path, env):
    bare = make_remote(tmp_path, ["main", "issue-999-other"], "main")
    co = make_clone(tmp_path, bare)
    r = run_tool(env, co, "--issue", "1301")
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["issue"] == 1301


def test_issue_refuses_on_matching_open_github_pr_with_explicit_host(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    seen_args = tmp_path / "gh_args.json"
    gh_stub = tmp_path / "fake_gh"
    gh_stub.write_text(
        "#!/usr/bin/env python3\n"
        f"import json, sys\nopen({str(seen_args)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        "print(json.dumps([{'number': 1311, 'title': 'Window pin (#1301)', "
        "'headRefName': 'win-pin', 'body': '', 'url': 'https://github.com/djbclark/djbclark-ade/pull/1311'}]))\n"
    )
    gh_stub.chmod(0o755)
    real = mod.git

    def fake_git(repo, *args, **kw):
        if args == ("remote", "get-url", "origin"):
            return subprocess.CompletedProcess(args, 0, "https://github.com/djbclark/djbclark-ade.git\n", "")
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", fake_git)
    env["root"].mkdir()
    rc = mod.main([
        "--repo", str(co), "--name", "dup", "--root", str(env["root"]),
        "--claims-bin", str(env["stub"]), "--issue", "1301", "--gh-bin", str(gh_stub),
    ])
    err = capsys.readouterr().err
    assert rc == 2
    assert "open PR #1311 (https://github.com/djbclark/djbclark-ade/pull/1311)" in err
    assert "Window pin" not in err and "win-pin" not in err
    gh_argv = json.loads(seen_args.read_text())
    assert gh_argv[gh_argv.index("-R") + 1] == "github.com/djbclark/djbclark-ade"
    assert not (env["root"] / "proj-dup-wt").exists()


def test_issue_gh_failure_refuses_incomplete_and_reports_branches(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main", "issue-1301-branch"], "main"))
    gh_stub = tmp_path / "failing_gh"
    gh_stub.write_text("#!/usr/bin/env python3\nimport sys\nprint('rate limited', file=sys.stderr)\nsys.exit(1)\n")
    gh_stub.chmod(0o755)
    real = mod.git

    def fake_git(repo, *args, **kw):
        if args == ("remote", "get-url", "origin"):
            return subprocess.CompletedProcess(args, 0, "git@github.com:djbclark/djbclark-ade.git\n", "")
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", fake_git)
    env["root"].mkdir()
    rc = mod.main([
        "--repo", str(co), "--name", "dup", "--root", str(env["root"]),
        "--claims-bin", str(env["stub"]), "--issue", "1301", "--gh-bin", str(gh_stub),
    ])
    err = capsys.readouterr().err
    assert rc == 2
    assert "open GitHub PR check incomplete: gh pr list failed" in err
    assert "origin/issue-1301-branch" in err
    assert not (env["root"] / "proj-dup-wt").exists()


def test_issue_non_executable_gh_refuses_cleanly_and_allow_duplicate_overrides(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    gh_stub = tmp_path / "noexec_gh"
    gh_stub.write_text("#!/usr/bin/env python3\n")
    gh_stub.chmod(0o644)
    real = mod.git

    def fake_git(repo, *args, **kw):
        if args == ("remote", "get-url", "origin"):
            return subprocess.CompletedProcess(args, 0, "https://github.com/djbclark/djbclark-ade.git\n", "")
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", fake_git)
    env["root"].mkdir()
    rc = mod.main([
        "--repo", str(co), "--name", "noexec", "--root", str(env["root"]),
        "--claims-bin", str(env["stub"]), "--issue", "1301", "--gh-bin", str(gh_stub),
    ])
    err = capsys.readouterr().err
    assert rc == 2 and "cannot verify open GitHub PRs" in err
    assert not (env["root"] / "proj-noexec-wt").exists()
    rc2 = mod.main([
        "--repo", str(co), "--name", "noexec", "--root", str(env["root"]),
        "--claims-bin", str(env["stub"]), "--issue", "1301", "--gh-bin", str(gh_stub), "--allow-duplicate",
    ])
    assert rc2 == 0 and (env["root"] / "proj-noexec-wt").exists()


def test_issue_malformed_pr_row_refuses_incomplete_while_preserving_valid_match(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    real = mod.git

    def fake_git(repo, *args, **kw):
        if args == ("remote", "get-url", "origin"):
            return subprocess.CompletedProcess(args, 0, "https://github.com/djbclark/djbclark-ade.git\n", "")
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", fake_git)
    env["root"].mkdir()

    # Missing body field must be treated as malformed (incomplete scan), not clean.
    gh_missing_body = tmp_path / "missing_body_gh"
    gh_missing_body.write_text(
        "#!/usr/bin/env python3\nimport json\n"
        "print(json.dumps([{'number': 123, 'headRefName': 'parser', 'title': 'Parser', 'url': 'https://github.com/o/r/pull/123'}]))\n"
    )
    gh_missing_body.chmod(0o755)
    rc1 = mod.main([
        "--repo", str(co), "--name", "mal1", "--root", str(env["root"]),
        "--claims-bin", str(env["stub"]), "--issue", "1301", "--gh-bin", str(gh_missing_body),
    ])
    err1 = capsys.readouterr().err
    assert rc1 == 2 and "malformed PR record(s)" in err1
    assert not (env["root"] / "proj-mal1-wt").exists()

    # Valid matching PR survives alongside a malformed row.
    gh_mixed = tmp_path / "mixed_gh"
    gh_mixed.write_text(
        "#!/usr/bin/env python3\nimport json\n"
        "print(json.dumps([{}, {'number': 1311, 'headRefName': 'win-pin', 'title': 'Fix #1301', "
        "'body': '', 'url': 'https://github.com/djbclark/djbclark-ade/pull/1311'}]))\n"
    )
    gh_mixed.chmod(0o755)
    rc2 = mod.main([
        "--repo", str(co), "--name", "mal2", "--root", str(env["root"]),
        "--claims-bin", str(env["stub"]), "--issue", "1301", "--gh-bin", str(gh_mixed),
    ])
    err2 = capsys.readouterr().err
    assert rc2 == 2 and "open PR #1311 (https://github.com/djbclark/djbclark-ade/pull/1311)" in err2
    assert "Fix #1301" not in err2 and "malformed PR record(s)" in err2
    assert not (env["root"] / "proj-mal2-wt").exists()


def test_issue_config_write_failure_refuses_exit_4(tmp_path, env, monkeypatch, capsys):
    mod = _load_tool()
    co = make_clone(tmp_path, make_remote(tmp_path, ["main"], "main"))
    real = mod.git

    def fail_cfg(repo, *args, **kw):
        if args[:2] == ("config", "branch.cfgfail.ade-issue"):
            return subprocess.CompletedProcess(args, 1, "", "error: could not lock config file")
        return real(repo, *args, **kw)
    monkeypatch.setattr(mod, "git", fail_cfg)
    env["root"].mkdir()
    rc = mod.main([
        "--repo", str(co), "--name", "cfgfail", "--root", str(env["root"]),
        "--claims-bin", str(env["stub"]), "--issue", "1301",
    ])
    err = capsys.readouterr().err
    assert rc == 4 and "recording branch.cfgfail.ade-issue=1301 failed" in err


def test_issue_recorded_local_branch_matching_base_name_still_blocks(tmp_path, env):
    bare = make_remote(tmp_path, ["main"], "main")
    co = make_clone(tmp_path, bare)
    # Create a detached checkout and delete local `main`, then create `--branch main --issue 1301`.
    git("checkout", "-q", "--detach", "HEAD", cwd=co)
    git("branch", "-D", "main", cwd=co)
    first = run_tool(env, co, "--branch", "main", "--issue", "1301", name="base-one")
    assert first.returncode == 0, first.stderr
    second = run_tool(env, co, "--issue", "1301", name="base-two")
    assert second.returncode == 2
    assert "main (recorded for issue #1301)" in second.stderr
    assert not (env["root"] / "proj-base-two-wt").exists()


# --- node dependencies (2026-12-18): report by default; `--node-deps` opts in to `npm ci` with refusals ---

FAKE_NPM = """#!PYTHON
import json, os, sys
open("OUTFILE", "w").write(json.dumps({"argv": sys.argv[1:], "cwd": os.getcwd(), "env": sorted(os.environ)}))
if os.path.exists("OUTFILE.fail"):
    print("npm ERR! boom", file=sys.stderr)
    sys.exit(1)
os.makedirs("node_modules", exist_ok=True)
"""

REG = "https://registry.npmjs.org/"
LOCK_OK = json.dumps({"name": "x", "lockfileVersion": 3, "packages": {
    "": {"name": "x"}, "node_modules/a": {"version": "1.0.0", "resolved": REG + "a/-/a-1.0.0.tgz", "integrity": "sha512-AAAA"}}}) + "\n"


PKG_OK = json.dumps({"name": "x", "version": "1.0.0", "dependencies": {"a": "^1.0.0"}}) + "\n"


def lock_with(entry):
    return json.dumps({"name": "x", "lockfileVersion": 3, "packages": {"": {"name": "x"}, "node_modules/a": entry}}) + "\n"


def make_node_clone(base: Path, *, lock: str | None = LOCK_OK, files: dict | None = None) -> Path:
    """A clone whose remote HEAD carries a .gitignore, (when `lock`) a package-lock.json and any extra `files`."""
    seed = base / "seed"
    seed.mkdir()
    git("init", "-q", "-b", "main", cwd=seed)
    (seed / ".gitignore").write_text("node_modules\n")
    if lock is not None:
        (seed / "package-lock.json").write_text(lock)
    (seed / "package.json").write_text(PKG_OK)
    for name, text in (files or {}).items():
        (seed / name).write_text(text)
    git("add", "-A", cwd=seed)
    git("commit", "-q", "-m", "init", cwd=seed)
    bare = base / "remote.git"
    git("clone", "-q", "--bare", str(seed), str(bare), cwd=base)
    return make_clone(base, bare)


def npm_env() -> dict[str, str]:
    """Caller env preserving PATH (never reordering or stripping PATH shims), with secret/npm vars to check scrubbing."""
    return {**caller_env(), "SECRET_TOKEN": "s3cret", "npm_config_registry": "https://evil.invalid/"}


def make_fake_npm(tmp_path: Path, *, fail: bool = False) -> Path:
    """Write an executable fake npm at an explicit path (docs/code-review.md rule 2: never reorder PATH)."""
    npm = tmp_path / "fake-npm"
    npm.write_text(FAKE_NPM.replace("PYTHON", sys.executable, 1).replace("OUTFILE", str(tmp_path / "npm.json")))
    npm.chmod(0o755)
    if fail:
        (tmp_path / "npm.json.fail").write_text("")
    return npm


def npm_calls(tmp_path):
    p = tmp_path / "npm.json"
    return json.loads(p.read_text()) if p.exists() else None


def test_node_deps_default_installs_nothing_and_advertises_no_raw_npm_command(tmp_path, env):
    co = make_node_clone(tmp_path)
    r = run_tool(env, co, "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    nd, wt = j["node_deps"], j["path"]
    assert nd["action"] == "missing" and "command" not in nd, nd
    assert nd["next"].endswith(f"ade-new-worktree --node-deps-only --path {wt}") and nd["next"] in r.stderr
    assert "npm ci" not in r.stdout and "npm ci" not in r.stderr  # nothing a hand-run could use to skip the refusals
    assert npm_calls(tmp_path) is None and not (Path(wt) / "node_modules").exists()


@pytest.mark.parametrize("flag", [[], ["--node-deps"]])
def test_node_deps_skipped_without_lockfile(tmp_path, env, flag):
    co = make_node_clone(tmp_path, lock=None)
    r = run_tool(env, co, *flag, "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["node_deps"] == {"action": "skipped", "detail": "no package-lock.json"}
    assert npm_calls(tmp_path) is None


def test_node_deps_opt_in_runs_npm_ci_in_the_new_worktree_only(tmp_path, env):
    co = make_node_clone(tmp_path)
    (co / "node_modules").mkdir()
    (co / "node_modules" / "marker").write_text("src")
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    wt = j["path"]
    assert j["node_deps"]["action"] == "npm-ci", j
    call = npm_calls(tmp_path)
    assert call["argv"][0] == "ci" and call["argv"][call["argv"].index("--prefix") + 1] == wt
    assert "--ignore-scripts" in call["argv"] and call["cwd"] == str(Path(wt).resolve())
    assert "SECRET_TOKEN" not in call["env"] and "npm_config_registry" not in call["env"]  # scrubbed environment
    assert (Path(wt) / "node_modules").is_dir() and not (Path(wt) / "node_modules").is_symlink()
    assert (co / "node_modules" / "marker").read_text() == "src"  # the source checkout is untouched


def test_node_deps_opt_in_refuses_a_repo_npmrc(tmp_path, env):
    co = make_node_clone(tmp_path, files={".npmrc": "git=./evil.sh\n"})
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 6, r.stderr
    j = json.loads(r.stdout)  # JSON, not a traceback, and the worktree and claim stay
    assert j["node_deps"]["action"] == "refused" and j["node_deps"]["reason"] == "repo-npmrc", j
    assert j["claim_id"] == "stub-claim-id" and Path(j["path"]).is_dir()
    assert npm_calls(tmp_path) is None and "Traceback" not in r.stderr


@pytest.mark.parametrize("entry", [
    {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/y.git#abc"},
    {"version": "1.0.0", "resolved": "file:../vendored/a"},
    {"version": "1.0.0", "resolved": "packages/a", "link": True},
    {"version": "1.0.0", "resolved": "http://registry.npmjs.org/a/-/a-1.0.0.tgz"},
    {"version": "1.0.0", "resolved": "https://example.com/a-1.0.0.tgz"},
], ids=["git", "file", "link", "http", "tarball-url"])
def test_node_deps_opt_in_refuses_non_registry_dependencies(tmp_path, env, entry):
    co = make_node_clone(tmp_path, lock=lock_with(entry))
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 6, r.stderr
    j = json.loads(r.stdout)
    assert j["node_deps"]["action"] == "refused" and j["node_deps"]["reason"] == "non-registry-dependency", j
    assert npm_calls(tmp_path) is None and Path(j["path"]).is_dir()


def test_node_deps_opt_in_refuses_a_legacy_lockfile_git_spec_and_garbage(tmp_path, env):
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "github:x/y#abc"}}})
    co = make_node_clone(tmp_path, lock=v1)
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 6 and json.loads(r.stdout)["node_deps"]["reason"] == "non-registry-dependency"
    assert npm_calls(tmp_path) is None


def test_node_deps_opt_in_refuses_an_unreadable_lockfile(tmp_path):
    mod = _load_tool()
    (tmp_path / "package-lock.json").write_text("{not json")
    nd = mod.node_deps(tmp_path, install=True)
    assert nd["action"] == "refused" and nd["reason"] == "lockfile-unreadable" and "unreadable" in nd["detail"]


def test_node_deps_opt_in_npm_missing_is_refused(tmp_path, env, monkeypatch):
    co = make_node_clone(tmp_path)
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(tmp_path / "missing-npm"), ident=npm_env())
    assert r.returncode == 6, r.stderr
    assert json.loads(r.stdout)["node_deps"]["reason"] == "npm-not-found"
    mod = _load_tool()
    wt = tmp_path / "wt-missing"
    wt.mkdir()
    (wt / "package-lock.json").write_text(LOCK_OK)
    (wt / "package.json").write_text(PKG_OK)
    noexec = tmp_path / "noexec-npm"
    noexec.write_text("#!/bin/sh\n")
    noexec.chmod(0o644)
    assert mod.node_deps(wt, install=True, npm_bin=str(noexec))["reason"] == "npm-not-found"
    assert mod.node_deps(wt, install=True, npm_bin="")["reason"] == "npm-not-found"
    monkeypatch.setattr(mod.shutil, "which", lambda _cmd: None)
    nd = mod.node_deps(wt, install=True)
    assert nd["action"] == "refused" and nd["reason"] == "npm-not-found" and "on PATH" in nd["detail"]


def test_node_deps_explicit_npm_bin_module_override_and_relative_path(tmp_path, monkeypatch):
    mod = _load_tool()
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "package-lock.json").write_text(LOCK_OK)
    (wt / "package.json").write_text(PKG_OK)
    fake_npm = make_fake_npm(tmp_path)
    monkeypatch.setattr(mod, "NPM_BIN", str(fake_npm))
    nd = mod.node_deps(wt, install=True)
    assert nd["action"] == "npm-ci", nd
    assert npm_calls(tmp_path)["argv"][0] == "ci"

    # Relative npm_bin resolves against caller's cwd, never against the untrusted worktree cwd.
    wt2 = tmp_path / "wt2"
    wt2.mkdir()
    (wt2 / "package-lock.json").write_text(LOCK_OK)
    (wt2 / "package.json").write_text(PKG_OK)
    decoy = wt2 / "fake-npm"
    decoy.write_text(f"#!{sys.executable}\nimport sys; sys.exit(99)\n")
    decoy.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    nd2 = mod.node_deps(wt2, install=True, npm_bin="./fake-npm")
    assert nd2["action"] == "npm-ci", nd2


def test_node_deps_opt_in_npm_failure_is_json_and_exit_6(tmp_path, env):
    co = make_node_clone(tmp_path)
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path, fail=True)), ident=npm_env())
    assert r.returncode == 6, r.stderr
    j = json.loads(r.stdout)
    assert j["node_deps"]["action"] == "failed" and "npm ci failed (rc=1)" in j["node_deps"]["detail"], j
    assert "boom" in r.stderr and "Traceback" not in r.stderr
    assert Path(j["path"]).is_dir() and j["claim_id"] == "stub-claim-id"


def test_node_deps_timeout_kills_the_whole_process_group(tmp_path, monkeypatch):
    mod = _load_tool()
    pidfile = tmp_path / "child.pid"
    npm = tmp_path / "slow-npm"
    npm.write_text(f"#!{sys.executable}\nimport os, subprocess, sys, time\n"
                   f"c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(300)'])\n"
                   f"open({str(pidfile)!r}, 'w').write(str(c.pid))\ntime.sleep(300)\n")
    npm.chmod(0o755)
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "package-lock.json").write_text(LOCK_OK)
    (wt / "package.json").write_text(PKG_OK)
    monkeypatch.setattr(mod, "NPM_TIMEOUT", 2)
    nd = mod.node_deps(wt, install=True, npm_bin=str(npm))
    assert nd["action"] == "failed" and nd["reason"] == "timeout", nd
    pid = int(pidfile.read_text())
    import time
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        os.kill(pid, 9)
        pytest.fail("the grandchild of npm survived the timeout")


@pytest.mark.parametrize("entry,key", [
    ({"version": "1.0.0", "integrity": "sha512-AAAA"}, "node_modules/a"),  # no resolved: npm would fetch name@version
    ({"version": "file:../vendored/a", "integrity": "sha512-AAAA"}, "node_modules/a"),
    ({"version": "file:../vendored/a", "resolved": REG + "a/-/a-1.0.0.tgz", "integrity": "sha512-AAAA"}, "node_modules/a"),
    ({"version": "npm:other@1.0.0", "resolved": REG + "other/-/other-1.0.0.tgz", "integrity": "sha512-AAAA"}, "node_modules/a"),
    ({"version": "1.0.0", "resolved": REG + "a/-/a-1.0.0.tgz"}, "node_modules/a"),  # no integrity
    ({"version": "1.0.0", "resolved": REG + "a/-/a-1.0.0.tgz", "integrity": "sha512-AAAA", "inBundle": True}, "node_modules/a"),
], ids=["no-resolved", "file-version", "file-version-with-resolved", "alias", "no-integrity", "bundled"])
def test_node_deps_opt_in_allowlist_names_the_offending_key(tmp_path, env, entry, key):
    co = make_node_clone(tmp_path, lock=lock_with(entry))
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 6, r.stderr
    nd = json.loads(r.stdout)["node_deps"]
    assert nd["action"] == "refused" and nd["reason"] == "non-registry-dependency" and nd["key"] == key, nd
    assert npm_calls(tmp_path) is None


def test_node_deps_opt_in_refuses_a_workspace_local_entry(tmp_path, env):
    lock = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "packages/app": {"version": "1.0.0"}}})
    co = make_node_clone(tmp_path, lock=lock)
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    nd = json.loads(r.stdout)["node_deps"]
    assert r.returncode == 6 and nd["reason"] == "non-registry-dependency" and nd["key"] == "packages/app", nd


def test_node_deps_legacy_lockfile_allowlist(tmp_path):
    mod = _load_tool()
    ok = {"version": "1.0.0", "resolved": REG + "a/-/a-1.0.0.tgz", "integrity": "sha512-AAAA"}
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"lockfileVersion": 1, "dependencies": {"a": {**ok, "dependencies": {"b": ok}}}}))
    assert mod.lockfile_problem(good) is None
    nested = tmp_path / "nested.json"
    nested.write_text(json.dumps({"lockfileVersion": 1, "dependencies": {"a": {**ok, "dependencies": {"b": {"version": "1.0.0"}}}}}))
    assert mod.lockfile_problem(nested)[2] == "a>b"


def test_node_deps_opt_in_refuses_a_shrinkwrap(tmp_path, env):
    """npm ci installs from npm-shrinkwrap.json in preference to package-lock.json, and it is not checked."""
    co = make_node_clone(tmp_path, files={"npm-shrinkwrap.json": "{}\n"})
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 6, r.stderr
    nd = json.loads(r.stdout)["node_deps"]
    assert nd["action"] == "refused" and nd["reason"] == "shrinkwrap-present", nd
    assert npm_calls(tmp_path) is None


def run_only(env_, *args):
    return subprocess.run([sys.executable, str(TOOL), "--node-deps-only", *args], capture_output=True, text=True, env=env_)


def test_node_deps_only_installs_in_an_existing_linked_worktree(tmp_path, env):
    co = make_node_clone(tmp_path)
    fake_npm = make_fake_npm(tmp_path)
    ident = npm_env()
    created = json.loads(run_tool(env, co, ident=ident).stdout)
    wt = created["path"]
    assert created["node_deps"]["action"] == "missing" and npm_calls(tmp_path) is None
    r = run_only(ident, "--path", wt, "--npm-bin", str(fake_npm))
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["path"] == str(Path(wt).resolve()) and j["node_deps"]["action"] == "npm-ci", j
    call = npm_calls(tmp_path)
    assert call["cwd"] == str(Path(wt).resolve()) and call["argv"][call["argv"].index("--prefix") + 1] == str(Path(wt).resolve())
    assert "SECRET_TOKEN" not in call["env"]  # same scrubbed environment
    assert not (co / "node_modules").exists()  # the primary checkout is untouched


def test_node_deps_only_runs_the_same_refusals(tmp_path, env):
    co = make_node_clone(tmp_path, files={".npmrc": "git=./evil.sh\n"})
    fake_npm = make_fake_npm(tmp_path)
    ident = npm_env()
    wt = json.loads(run_tool(env, co, ident=ident).stdout)["path"]
    r = run_only(ident, "--path", wt, "--npm-bin", str(fake_npm))
    assert r.returncode == 6, r.stderr
    assert json.loads(r.stdout)["node_deps"]["reason"] == "repo-npmrc" and npm_calls(tmp_path) is None


def test_node_deps_only_refuses_the_primary_checkout_and_subdirectories(tmp_path, env):
    co = make_node_clone(tmp_path)
    fake_npm = make_fake_npm(tmp_path)
    ident = npm_env()
    r = run_only(ident, "--path", str(co), "--npm-bin", str(fake_npm))
    assert r.returncode == 2 and "primary checkout" in r.stderr and r.stdout == ""
    wt = json.loads(run_tool(env, co, ident=ident).stdout)["path"]
    sub = Path(wt) / "sub"
    sub.mkdir()
    r = run_only(ident, "--path", str(sub), "--npm-bin", str(fake_npm))
    assert r.returncode == 2 and "top level" in r.stderr
    assert run_only(ident, "--path", str(tmp_path / "nope"), "--npm-bin", str(fake_npm)).returncode == 2
    assert npm_calls(tmp_path) is None and not (co / "node_modules").exists() and not (Path(wt) / "node_modules").exists()


def test_node_deps_only_takes_nothing_that_creates_a_worktree(tmp_path):
    ident = npm_env()
    assert run_only(ident).returncode == 2
    r = run_only(ident, "--path", str(tmp_path), "--repo", "x")
    assert r.returncode == 2 and "nothing that creates a worktree" in r.stderr


# --- round 4: root specs in package.json and the lock root entry, lockfileVersion, exact semver ---

def pkg(**fields):
    return json.dumps({"name": "x", "version": "1.0.0", **fields}) + "\n"


def refused_by(tmp_path, env, **files):
    co = make_node_clone(tmp_path, files=files)
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 6, r.stderr
    nd = json.loads(r.stdout)["node_deps"]
    assert nd["action"] == "refused", nd
    assert npm_calls(tmp_path) is None
    return nd


@pytest.mark.parametrize("field", ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"])
@pytest.mark.parametrize("spec", ["github:x/y#abc", "git+https://example.com/x/y.git", "x/y", "file:../a", "../a", "./a",
                                  "~/a", "npm:other@1.0.0", "https://example.com/a.tgz", "C:\\a"])
def test_node_deps_refuses_a_package_json_spec_that_is_not_a_registry_range(tmp_path, env, field, spec):
    """A clean registry lock entry does not help: npm installs the package.json spec when the versions coincide."""
    nd = refused_by(tmp_path, env, **{"package.json": pkg(**{field: {"a": spec}})})
    assert nd["reason"] == "non-registry-dependency" and nd["key"] == f"package.json#{field}.a", nd


@pytest.mark.parametrize("overrides,key", [
    ({"a": {"b": "github:x/y#abc"}}, "package.json#overrides.a.b"),
    ({"a": "git+ssh://git@github.com/x/y.git"}, "package.json#overrides.a"),
    ({"a": {".": "file:../a"}}, "package.json#overrides.a.."),
    ({"a": ["x"]}, "package.json#overrides.a"),
], ids=["nested-git", "top-git", "dot-key-file", "non-string"])
def test_node_deps_refuses_an_override_with_a_git_spec_at_any_depth(tmp_path, env, overrides, key):
    nd = refused_by(tmp_path, env, **{"package.json": pkg(overrides=overrides)})
    assert nd["reason"] == "non-registry-dependency" and nd["key"] == key, nd


@pytest.mark.parametrize("fields,key", [
    ({"workspaces": ["packages/*"]}, "package.json#workspaces"),
    ({"workspaces": {"packages": ["a"]}}, "package.json#workspaces"),
    ({"bundleDependencies": ["a"]}, "package.json#bundleDependencies"),
    ({"bundledDependencies": True}, "package.json#bundledDependencies"),
], ids=["workspaces-list", "workspaces-object", "bundle", "bundled-true"])
def test_node_deps_refuses_workspaces_and_bundled_dependencies(tmp_path, env, fields, key):
    nd = refused_by(tmp_path, env, **{"package.json": pkg(**fields)})
    assert nd["reason"] == "non-registry-dependency" and nd["key"] == key, nd


def test_node_deps_refuses_a_git_spec_in_the_lock_root_entry(tmp_path, env):
    lock = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "x", "dependencies": {"a": "github:x/y#abc"}}}})
    co = make_node_clone(tmp_path, lock=lock)
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    nd = json.loads(r.stdout)["node_deps"]
    assert r.returncode == 6 and nd["reason"] == "non-registry-dependency", nd
    assert nd["key"] == 'package-lock.json#packages[""].dependencies.a', nd


def test_node_deps_refuses_a_package_json_git_spec_with_a_legacy_v1_lock(tmp_path, env):
    ok = {"version": "1.0.0", "resolved": REG + "a/-/a-1.0.0.tgz", "integrity": "sha512-AAAA"}
    v1 = json.dumps({"lockfileVersion": 1, "dependencies": {"a": ok}})
    co = make_node_clone(tmp_path, lock=v1, files={"package.json": pkg(dependencies={"a": "github:x/y#abc"})})
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    nd = json.loads(r.stdout)["node_deps"]
    assert r.returncode == 6 and nd["key"] == "package.json#dependencies.a", nd
    assert npm_calls(tmp_path) is None


@pytest.mark.parametrize("version", [4, 0, "3", 3.5, True, None])
def test_node_deps_refuses_an_unsupported_lockfile_version(tmp_path, env, version):
    lock = json.dumps({"lockfileVersion": version, "packages": {"": {}}})
    co = make_node_clone(tmp_path, lock=lock)
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    nd = json.loads(r.stdout)["node_deps"]
    assert r.returncode == 6 and nd["action"] == "refused" and nd["reason"] == "lockfile-unsupported", nd
    assert npm_calls(tmp_path) is None


def test_node_deps_refuses_a_missing_or_unreadable_package_json(tmp_path):
    mod = _load_tool()
    (tmp_path / "package-lock.json").write_text(LOCK_OK)
    assert mod.lockfile_problem(tmp_path / "package-lock.json", tmp_path / "package.json")[0] == "package-json-unreadable"
    (tmp_path / "package.json").write_text("[]")
    assert mod.lockfile_problem(tmp_path / "package-lock.json", tmp_path / "package.json")[0] == "package-json-unreadable"
    (tmp_path / "package.json").write_text(PKG_OK)
    assert mod.lockfile_problem(tmp_path / "package-lock.json", tmp_path / "package.json") is None


@pytest.mark.parametrize("version", ["1.0.0\n", "\u0661.\u0660.\u0660", "01.0.0", "1.00.0", "1.0.00", "1.0", "1.0.0-", "1.0.0-..",
                                     "1.0.0-01", "1.0.0+", "1.0.0 ", " 1.0.0", "v1.0.0", "1.0.0\u0661", "1.0.0-\u00e9"])
def test_node_deps_semver_is_ascii_and_exact(tmp_path, version):
    mod = _load_tool()
    assert mod.SEMVER_RE.fullmatch(version) is None
    lock = tmp_path / "package-lock.json"
    lock.write_text(lock_with({"version": version, "resolved": REG + "a/-/a-1.0.0.tgz", "integrity": "sha512-AAAA"}))
    prob = mod.lockfile_problem(lock)
    assert prob and prob[0] == "non-registry-dependency" and prob[2] == "node_modules/a", (version, prob)


@pytest.mark.parametrize("version", ["0.0.0", "1.2.3", "10.20.30", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7", "1.0.0-x-y.z",
                                     "1.0.0+build.5", "1.0.0-rc.1+build.5", "1.0.0-1a"])
def test_node_deps_semver_accepts_real_versions(version):
    assert _load_tool().SEMVER_RE.fullmatch(version)


def test_node_deps_accepts_plain_registry_ranges_in_every_field(tmp_path, env):
    plain = {"a": "^1.0.0", "b": "~2.1", "c": ">=1.0.0 <2", "d": "1.x || 2.x", "e": "latest", "f": "*", "g": "1.0.0-beta.2"}
    fields = {f: plain for f in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")}
    co = make_node_clone(tmp_path, files={"package.json": pkg(**fields, overrides={"a": {"b": "1.0.0"}})})
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["node_deps"]["action"] == "npm-ci"


# --- round 5: specs of every lock entry, bare tarball names, lock key shape ---

OK_ENTRY = {"version": "1.0.0", "resolved": REG + "a/-/a-1.0.0.tgz", "integrity": "sha512-AAAA"}


def check_lock(tmp_path, lock: dict, manifest: str = PKG_OK):
    mod = _load_tool()
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    (tmp_path / "package.json").write_text(manifest)
    return mod.lockfile_problem(tmp_path / "package-lock.json", tmp_path / "package.json")


def lock3(**entries):
    return {"lockfileVersion": 3, "packages": {"": {"name": "x"}, **entries}}


@pytest.mark.parametrize("field", ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"])
@pytest.mark.parametrize("spec", ["git+file:///tmp/evil#abc", "github:x/y#abc", "x/y", "file:../a", "https://example.com/a.tgz",
                                  "npm:other@1.0.0", "x.tgz", "../x"])
def test_node_deps_refuses_a_non_registry_spec_in_a_non_root_lock_entry(tmp_path, field, spec):
    """npm clones a git spec found in a lock entry's own dependency map and runs its prepare despite --ignore-scripts."""
    prob = check_lock(tmp_path, lock3(**{"node_modules/y": {**OK_ENTRY, field: {"x": spec}}, "node_modules/x": OK_ENTRY}))
    assert prob and prob[0] == "non-registry-dependency", prob
    assert prob[2] == f"package-lock.json#packages['node_modules/y'].{field}.x", prob


def test_node_deps_refuses_a_non_object_dependency_map_in_a_lock_entry(tmp_path):
    prob = check_lock(tmp_path, lock3(**{"node_modules/y": {**OK_ENTRY, "dependencies": "github:x/y"}}))
    assert prob and prob[2] == "package-lock.json#packages['node_modules/y'].dependencies", prob


def test_node_deps_allows_plain_ranges_in_lock_entries_and_keeps_bundle_and_workspaces_fields_of_registry_entries(tmp_path):
    entry = {**OK_ENTRY, "dependencies": {"x": "^1.0.0", "z": ">=1.0.0 <2", "t": "latest"}, "optionalDependencies": {"o": "1.x || 2.x"},
             "peerDependencies": {"p": "*"}, "bundleDependencies": ["x"], "workspaces": ["w"]}
    assert check_lock(tmp_path, lock3(**{"node_modules/y": entry, "node_modules/x": OK_ENTRY})) is None


def test_node_deps_refuses_v1_requires_and_nested_requires(tmp_path):
    prob = check_lock(tmp_path, {"lockfileVersion": 1, "dependencies": {"y": {**OK_ENTRY, "requires": {"x": "git+file:///tmp/e#abc"}},
                                                                          "x": OK_ENTRY}})
    assert prob and prob[0] == "non-registry-dependency" and prob[2].endswith("[y].dependencies.x"), prob
    nested = {"lockfileVersion": 1, "dependencies": {"y": {**OK_ENTRY, "dependencies": {"x": {**OK_ENTRY, "requires": {"q": "x.tgz"}}}}}}
    prob = check_lock(tmp_path, nested)
    assert prob and prob[2].endswith("[y>x].dependencies.q"), prob
    ok = {"lockfileVersion": 1, "dependencies": {"y": {**OK_ENTRY, "requires": {"x": "^1.0.0"}}, "x": OK_ENTRY}}
    assert check_lock(tmp_path, ok) is None


def test_node_deps_checks_the_legacy_tree_of_a_v3_lock_too(tmp_path):
    lock = lock3(**{"node_modules/y": OK_ENTRY})
    lock["dependencies"] = {"y": {**OK_ENTRY, "requires": {"x": "github:x/y"}}}
    prob = check_lock(tmp_path, lock)
    assert prob and prob[2].endswith("[y].dependencies.x"), prob


def test_node_deps_git_spec_in_a_non_root_entry_stops_before_npm_runs(tmp_path, env):
    lock = lock3(**{"node_modules/y": {**OK_ENTRY, "dependencies": {"x": "git+file:///tmp/e#abc"}}, "node_modules/x": OK_ENTRY})
    co = make_node_clone(tmp_path, lock=json.dumps(lock))
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    nd = json.loads(r.stdout)["node_deps"]
    assert r.returncode == 6 and nd["action"] == "refused" and nd["reason"] == "non-registry-dependency", nd
    assert npm_calls(tmp_path) is None


@pytest.mark.parametrize("spec", ["x.tgz", "X.TGZ", "x.tar.gz", "x.tar", "foo.gz", "./x", "../x", "x@1", "a/b", "a:b", "a#b", "a\\b",
                                  "１.０", "1.0\n", "é",
                                  "x.tar-gz", "x.tar_gz", "1.0.0-a.tarXgz", "x.TAR gz", "1.tar+gz", "x.tar*gz", "a.tar|gz", "x.tar~gz",
                                  "foo.tar", "1.0.0+a.tgz", "Latest", "v1.0.0", "1.0.0 ", " 1.0.0", "1.0.0-", "1.0.0.0", "$x"])
def test_node_deps_refuses_bare_tarball_and_other_non_registry_specs(tmp_path, spec):
    for field in ("dependencies", "optionalDependencies"):
        prob = check_lock(tmp_path, lock3(), manifest=pkg(**{field: {"x": spec}}))
        assert prob and prob[2] == f"package.json#{field}.x", (spec, prob)
    prob = check_lock(tmp_path, lock3(), manifest=pkg(overrides={"x": {"y": spec}}))
    assert prob and prob[2] == "package.json#overrides.x.y", (spec, prob)


def test_node_deps_bare_tarball_in_the_worktree_is_refused_end_to_end(tmp_path, env):
    co = make_node_clone(tmp_path, files={"package.json": pkg(dependencies={"a": "x.tgz"}), "x.tgz": "not really"})
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    nd = json.loads(r.stdout)["node_deps"]
    assert r.returncode == 6 and nd["key"] == "package.json#dependencies.a", nd
    assert npm_calls(tmp_path) is None


@pytest.mark.parametrize("key", ["node_modules/../a", "node_modules/a/../b", "node_modules/./a", "node_modules/", "node_modules/a//b",
                                 "node_modules/.bin/x", "node_modules/a/node_modules", "node_modules/a/b", "node_modules/@s",
                                 "node_modules/@s/n/x", "../node_modules/a", "node_modules/a\\b", "node_modules/a\n", "node_modules/ａ",
                                 "node_modules/a/node_modules/../b", "a", "packages/app"])
def test_node_deps_refuses_lock_keys_that_are_not_plain_node_modules_chains(tmp_path, key):
    prob = check_lock(tmp_path, lock3(**{key: OK_ENTRY}))
    assert prob and prob[0] == "non-registry-dependency" and prob[2] == key, (key, prob)


@pytest.mark.parametrize("key", ["node_modules/a", "node_modules/@scope/name", "node_modules/a-b.c_d~e", "node_modules/a/node_modules/b",
                                 "node_modules/@s/n/node_modules/@t/m/node_modules/x", "node_modules/Legacy_Name"])
def test_node_deps_accepts_plain_lock_key_chains(tmp_path, key):
    assert check_lock(tmp_path, lock3(**{key: OK_ENTRY})) is None


@pytest.mark.parametrize("name", ["../a", "a/b", ".bin", "", "a\n", "@s", "@s/"])
def test_node_deps_refuses_a_v1_dependency_name_that_is_not_a_package_name(tmp_path, name):
    prob = check_lock(tmp_path, {"lockfileVersion": 1, "dependencies": {name: OK_ENTRY}})
    assert prob and prob[0] == "non-registry-dependency", (name, prob)


# --- round 6: strict grammar (semver range or dot-free dist-tag), npm's loose tarball regex, non-object packages ---

@pytest.mark.parametrize("spec", ["x.tar-gz", "x.tar_gz", "1.0.0-a.tarXgz", "x.TAR gz", "X.TGZ", "foo.tar", "x.tar.gz", "x.tgz"])
def test_node_deps_refuses_tarball_like_specs_in_the_lock_root_and_in_non_root_entries(tmp_path, spec):
    root = {"": {"name": "x", "dependencies": {"x": spec}}}
    prob = check_lock(tmp_path, {"lockfileVersion": 3, "packages": root})
    assert prob and prob[2] == 'package-lock.json#packages[""].dependencies.x', (spec, prob)
    prob = check_lock(tmp_path, lock3(**{"node_modules/y": {**OK_ENTRY, "dependencies": {"x": spec}}}))
    assert prob and prob[2] == "package-lock.json#packages['node_modules/y'].dependencies.x", (spec, prob)
    prob = check_lock(tmp_path, {"lockfileVersion": 1, "dependencies": {"y": {**OK_ENTRY, "requires": {"x": spec}}}})
    assert prob and prob[2].endswith("[y].dependencies.x"), (spec, prob)


@pytest.mark.parametrize("spec", ["x.tar-gz", "1.0.0-a.tarXgz", "X.TGZ", "foo.tar"])
def test_node_deps_loose_tarball_name_in_the_worktree_is_refused_end_to_end(tmp_path, env, spec):
    co = make_node_clone(tmp_path, files={"package.json": pkg(dependencies={"a": spec}), spec: "not really"})
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    nd = json.loads(r.stdout)["node_deps"]
    assert r.returncode == 6 and nd["key"] == "package.json#dependencies.a", nd
    assert npm_calls(tmp_path) is None


@pytest.mark.parametrize("spec", ["^1.0.0", "~2.1", "~>1.2", "*", "x", "1", "1.x", "1.2.x", ">=1.0.0 <2", "1.x || 2.x", "<1.0.0||>=2.0.0",
                                  "1.0.0 - 2.0.0", "1.0.0-beta.2", "^1.0.0-rc.1+b.2", "1.2.3", "latest", "next", "beta-2", "", "a"])
def test_node_deps_accepts_strict_semver_ranges_and_dot_free_dist_tags(spec):
    assert _load_tool().registry_spec(spec), spec


@pytest.mark.parametrize("spec", [
    ">= 4.21.0",
    "^ 1.0.0",
    "<= 2.0.0",
    "< 2.0.0",
    "> 1.0.0",
    "= 1.0.0",
    "~ 1.2",
    "~> 1.2",
    ">= 1.0.0 < 2.0.0",
    ">=  1.0.0 || <  2.0.0",
    ">= 1.x < 2.0.0",
])
def test_node_deps_accepts_spaced_semver_comparators(spec):
    assert _load_tool().registry_spec(spec), spec


def test_node_deps_accepts_browserslist_spaced_peer_dep_in_lockfile(tmp_path, env):
    entry = {
        "version": "1.2.3",
        "resolved": REG + "update-browserslist-db/-/update-browserslist-db-1.2.3.tgz",
        "integrity": "sha512-AAAA",
        "peerDependencies": {"browserslist": ">= 4.21.0"},
    }
    lock = lock3(**{"node_modules/update-browserslist-db": entry})
    assert check_lock(tmp_path, lock) is None
    co = make_node_clone(tmp_path, lock=json.dumps(lock))
    r = run_tool(env, co, "--node-deps", "--npm-bin", str(make_fake_npm(tmp_path)), ident=npm_env())
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["node_deps"]["action"] == "npm-ci"


@pytest.mark.parametrize("spec", [
    ">= ",
    ">=",
    "^ ",
    "<= ",
    "< ",
    "> ",
    "= ",
    "~> ",
    "~ ",
    ">= 1.0.0\n",
    " >= 1.0.0",
    " 1.0.0",
    ">= 1.0.0 ",
    ">= file:foo",
    ">= https://example.com/pkg.tgz",
    ">= 1.0.0-a.tgz",
    ">= 1.0.0+a.tar",
    "git+https://example.com/repo.git",
    ">=\u00a04.21.0",
    ">= \t4.21.0",
    ">=\t4.21.0",
    ">= 4.21.0\r",
    "~ > 1.2",
    "> = 1.2",
    ">= < 1.0.0",
])
def test_node_deps_refuses_invalid_spaced_comparator_and_non_registry_specs(spec):
    assert not _load_tool().registry_spec(spec), spec


@pytest.mark.parametrize("spec", [
    ">= " * 40 + "!",
    "1 " * 40 + "!",
    ">= 1 " * 40 + "!",
    ">= " + " " * 200 + "!",
    ">= 1.0.0" + " " * 200 + "!",
    ">= 1 || " * 30 + "!",
    "<= " * 80 + "!",
])
def test_node_deps_registry_spec_no_catastrophic_backtracking(spec):
    import time

    mod = _load_tool()
    start = time.perf_counter()
    assert not mod.registry_spec(spec)
    assert mod.SPEC_RE.fullmatch(spec) is None
    elapsed = time.perf_counter() - start
    assert elapsed < 0.2, f"SPEC_RE took {elapsed:.3f}s on pathological input len={len(spec)}"


@pytest.mark.parametrize("pk_value", [[], "x", None, [{"resolved": "git+ssh://x/y.git"}]])
def test_node_deps_refuses_a_lock_whose_packages_is_not_an_object(tmp_path, pk_value):
    prob = check_lock(tmp_path, {"lockfileVersion": 3, "packages": pk_value})
    assert prob and prob[0] == "non-registry-dependency" and prob[2] == "packages", prob


def test_node_deps_refuses_a_lock_whose_root_entry_is_not_an_object(tmp_path):
    prob = check_lock(tmp_path, {"lockfileVersion": 3, "packages": {"": []}})
    assert prob and prob[2] == 'packages[""]', prob


# --- parallel-dev item 2a: --files / --shared / --manifest / --slice preflight & race cleanup ---


def test_files_claim_end_to_end_and_preflight_refusal_creates_nothing(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    state_dir = tmp_path / "ade-state"
    real_claims = ROOT / "bin" / "ade_claims.py"
    run_env = {**caller_env(), "ADE_STATE_DIR": str(state_dir)}
    env["root"].mkdir(exist_ok=True)

    r1 = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "slice-a",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(real_claims),
            "--files",
            "bin/ade_self_session.py",
            "--shared",
            "changelog.d/*",
            "--manifest",
            "parallel-dev-2026-12",
            "--slice",
            "slice-a",
        ],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert r1.returncode == 0, r1.stderr
    j1 = json.loads(r1.stdout)
    claim_json = json.loads((state_dir / "claims" / f"{j1['claim_id']}.json").read_text(encoding="utf-8"))
    assert claim_json["files"] == ["bin/ade_self_session.py"]
    assert claim_json["shared"] == ["changelog.d/*"]
    assert claim_json["manifest"] == "parallel-dev-2026-12"
    assert claim_json["slice"] == "slice-a"

    # Overlapping second worktree: pre-check refuses BEFORE git worktree add (exit 2, nothing created)
    r2 = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "slice-b",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(real_claims),
            "--files",
            "bin/ade_*.py",
            "--shared",
            "changelog.d/*",
            "--slice",
            "slice-b",
        ],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert r2.returncode == 2
    assert "files overlap" in r2.stderr
    assert "slice-b: bin/ade_*.py" in r2.stderr
    assert not (env["root"] / "proj-slice-b-wt").exists()
    assert git("branch", "--list", "slice-b", cwd=co) == ""

    # Disjoint files + same shared: succeeds!
    r3 = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "slice-c",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(real_claims),
            "--files",
            "bin/other.py",
            "--shared",
            "changelog.d/*",
            "--slice",
            "slice-c",
        ],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert r3.returncode == 0, r3.stderr


def test_files_claimed_race_after_precheck_cleans_up_worktree_and_branch_exit_2(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    race_stub = tmp_path / "race_claims.py"
    race_stub.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if sys.argv[1] == 'check':\n"
        "    sys.exit(0)\n"
        "print('ade_claims: files overlap active claim c1', file=sys.stderr)\n"
        "sys.exit(5)\n",
        encoding="utf-8",
    )
    env["root"].mkdir(exist_ok=True)
    run_env = {**caller_env(), "ADE_STATE_DIR": str(tmp_path / "ade-state")}
    r = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "race-slice",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(race_stub),
            "--files",
            "bin/a.py",
        ],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert "removed newly created worktree" in r.stderr
    assert not (env["root"] / "proj-race-slice-wt").exists()
    assert git("branch", "--list", "race-slice", cwd=co) == ""


def test_files_claim_non_overlap_failure_still_keeps_worktree_and_exits_5(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    fail_stub = tmp_path / "fail_claims.py"
    fail_stub.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if sys.argv[1] == 'check':\n"
        "    sys.exit(0)\n"
        "print('path owned', file=sys.stderr)\n"
        "sys.exit(4)\n",
        encoding="utf-8",
    )
    env["root"].mkdir(exist_ok=True)
    r = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "keep-slice",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(fail_stub),
            "--files",
            "bin/a.py",
        ],
        capture_output=True,
        text=True,
        env=caller_env(),
    )
    assert r.returncode == 5
    assert (env["root"] / "proj-keep-slice-wt").exists()
    assert git("branch", "--list", "keep-slice", cwd=co) != ""


def test_new_worktree_without_files_succeeds_beside_corrupt_claim_file(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    state_dir = tmp_path / "ade-state"
    claims_dir = state_dir / "claims"
    claims_dir.mkdir(parents=True, exist_ok=True)
    (claims_dir / "broken.json").write_text("{trunc", encoding="utf-8")
    (claims_dir / "my claim.json").write_text("{}", encoding="utf-8")

    real_claims = ROOT / "bin" / "ade_claims.py"
    run_env = {**caller_env(), "ADE_STATE_DIR": str(state_dir)}
    env["root"].mkdir(exist_ok=True)

    r = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "t1",
            "--ownerless",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(real_claims),
        ],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["claim_id"]
    assert Path(j["path"]).is_dir()
    assert (claims_dir / f"{j['claim_id']}.json").is_file()


def test_files_and_shared_leading_dash_argument_injection_refused_exit_2(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    other_wt = tmp_path / "other-wt"
    git("worktree", "add", "-b", "other-branch", str(other_wt), "HEAD", cwd=co)
    other_gitdir = Path(git("rev-parse", "--path-format=absolute", "--git-dir", cwd=other_wt))
    assert not (other_gitdir / "ade-claim").exists()

    state_dir = tmp_path / "ade-state"
    real_claims = ROOT / "bin" / "ade_claims.py"
    run_env = {**caller_env(), "ADE_STATE_DIR": str(state_dir)}
    env["root"].mkdir(exist_ok=True)

    cases = [
        ("inj-path", ["--files=docs/y.md", f"--files=--path={other_wt}"]),
        ("inj-owner", ["--files=docs/y.md", "--files=--owner-agent=11111111-2222-3333-4444-555555555555"]),
        ("inj-ttl", ["--files=docs/y.md", "--files=--ttl=0"]),
        ("inj-shared", ["--shared=changelog.d/*", f"--shared=--path={other_wt}"]),
    ]
    for slug, extra in cases:
        r = subprocess.run(
            [
                sys.executable,
                str(TOOL),
                "--repo",
                str(co),
                "--name",
                slug,
                "--root",
                str(env["root"]),
                "--claims-bin",
                str(real_claims),
                *extra,
            ],
            capture_output=True,
            text=True,
            env=run_env,
        )
        assert r.returncode == 2, (slug, r.returncode, r.stdout, r.stderr)
        assert not (env["root"] / f"proj-{slug}-wt").exists(), slug
        assert git("branch", "--list", slug, cwd=co) == "", slug
        assert not (other_gitdir / "ade-claim").exists(), slug
        claims_dir = state_dir / "claims"
        assert not claims_dir.exists() or list(claims_dir.glob("*.json")) == [], slug


def test_files_claimed_race_cleanup_succeeds_under_ade_git_guard_shim(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    race_stub = tmp_path / "race_claims.py"
    race_stub.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if sys.argv[1] == 'check':\n"
        "    sys.exit(0)\n"
        "print('ade_claims: files overlap active claim c1', file=sys.stderr)\n"
        "sys.exit(5)\n",
        encoding="utf-8",
    )
    state_dir = tmp_path / "ade-state"
    shim_dir = ROOT / "libexec" / "agent-bin"
    assert (shim_dir / "git").exists()
    run_env = {
        **caller_env(),
        "ADE_STATE_DIR": str(state_dir),
        "ACP_RUN_AGENT": "1",
        "PATH": f"{shim_dir}{os.pathsep}{os.environ.get('PATH', '')}",
    }
    env["root"].mkdir(exist_ok=True)
    r = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "shim-race",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(race_stub),
            "--files",
            "bin/a.py",
        ],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert r.returncode == 2, (r.returncode, r.stdout, r.stderr)
    assert "removed newly created worktree" in r.stderr
    assert not (env["root"] / "proj-shim-race-wt").exists()
    assert git("branch", "--list", "shim-race", cwd=co) == ""


def test_files_claimed_race_cleanup_keeps_dirty_worktree_exit_5(tmp_path, env):
    co = make_clone(tmp_path, make_remote(tmp_path, ["master"], "master"))
    dirty_stub = tmp_path / "dirty_race_claims.py"
    dirty_stub.write_text(
        "#!/usr/bin/env python3\n"
        "import pathlib, sys\n"
        "if sys.argv[1] == 'check':\n"
        "    sys.exit(0)\n"
        "wt = pathlib.Path(sys.argv[sys.argv.index('--path') + 1])\n"
        "(wt / 'untracked.txt').write_text('keep me\\n', encoding='utf-8')\n"
        "print('ade_claims: files overlap active claim c1', file=sys.stderr)\n"
        "sys.exit(5)\n",
        encoding="utf-8",
    )
    state_dir = tmp_path / "ade-state"
    run_env = {**caller_env(), "ADE_STATE_DIR": str(state_dir)}
    env["root"].mkdir(exist_ok=True)
    r = subprocess.run(
        [
            sys.executable,
            str(TOOL),
            "--repo",
            str(co),
            "--name",
            "dirty-race",
            "--root",
            str(env["root"]),
            "--claims-bin",
            str(dirty_stub),
            "--files",
            "bin/a.py",
        ],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert r.returncode == 5, (r.returncode, r.stdout, r.stderr)
    wt = env["root"] / "proj-dirty-race-wt"
    assert (wt / "untracked.txt").read_text(encoding="utf-8") == "keep me\n"
    assert git("branch", "--list", "dirty-race", cwd=co) != ""



