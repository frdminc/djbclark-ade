"""bin/ade-new-worktree: base resolution (main / master / unset origin/HEAD / neither), refusal, claim call."""
from __future__ import annotations

import json
import os
import shutil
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


# --- node dependencies step (2026-12-18): symlink the source checkout's node_modules, else `npm ci`, fail soft ---

FAKE_NPM = """#!PYTHON
import json, os, sys
open(os.environ["NPM_OUT"], "w").write(json.dumps({"argv": sys.argv[1:], "cwd": os.getcwd()}))
if os.environ.get("NPM_FAIL"):
    print("npm ERR! boom", file=sys.stderr)
    sys.exit(1)
os.makedirs("node_modules", exist_ok=True)
"""

LOCK = '{"name": "x", "lockfileVersion": 3}\n'


def make_node_clone(base: Path, *, gitignore: str = "node_modules\n", lock: str | None = LOCK) -> Path:
    """A clone whose remote HEAD carries a .gitignore and (when `lock`) a package-lock.json, plus a node_modules dir."""
    seed = base / "seed"
    seed.mkdir()
    git("init", "-q", "-b", "main", cwd=seed)
    (seed / ".gitignore").write_text(gitignore)
    if lock is not None:
        (seed / "package-lock.json").write_text(lock)
    git("add", "-A", cwd=seed)
    git("commit", "-q", "-m", "init", cwd=seed)
    bare = base / "remote.git"
    git("clone", "-q", "--bare", str(seed), str(bare), cwd=base)
    co = make_clone(base, bare)
    (co / "node_modules").mkdir()
    (co / "node_modules" / "marker").write_text("src")
    return co


def npm_env(tmp_path, *, with_npm=True, fail=False):
    """Caller env whose PATH has no real npm: the caller's PATH minus every directory holding one, with (optionally) a
    fake npm first that records its argv and cwd."""
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    if with_npm:
        npm = bindir / "npm"
        npm.write_text(FAKE_NPM.replace("PYTHON", sys.executable, 1))
        npm.chmod(0o755)
    kept = [d for d in os.environ["PATH"].split(os.pathsep) if d and not os.access(os.path.join(d, "npm"), os.X_OK)]
    e = {**caller_env(), "PATH": os.pathsep.join([str(bindir), *kept]), "NPM_OUT": str(tmp_path / "npm.json")}
    if fail:
        e["NPM_FAIL"] = "1"
    return e


def npm_calls(tmp_path):
    p = tmp_path / "npm.json"
    return json.loads(p.read_text()) if p.exists() else None


def test_node_deps_links_identical_lock_when_symlink_is_ignored(tmp_path, env):
    co = make_node_clone(tmp_path)
    r = run_tool(env, co, ident=npm_env(tmp_path))
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["node_deps"]["action"] == "linked", j
    nm = Path(j["path"]) / "node_modules"
    assert nm.is_symlink() and nm.resolve() == (co / "node_modules").resolve()
    assert (nm / "marker").read_text() == "src"
    assert git("status", "--porcelain", cwd=j["path"]) == ""  # the symlink is ignored
    assert npm_calls(tmp_path) is None  # no install ran


def test_node_deps_npm_ci_when_lock_differs(tmp_path, env):
    co = make_node_clone(tmp_path)
    (co / "package-lock.json").write_text(LOCK + " \n")  # the source checkout's lock drifted
    r = run_tool(env, co, ident=npm_env(tmp_path))
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["node_deps"]["action"] == "npm-ci", j
    call = npm_calls(tmp_path)
    wt = j["path"]
    assert call["argv"][0] == "ci" and call["argv"][call["argv"].index("--prefix") + 1] == wt
    assert "--ignore-scripts" in call["argv"] and call["cwd"] == str(Path(wt).resolve())
    assert not (Path(wt) / "node_modules").is_symlink() and (Path(wt) / "node_modules").is_dir()


def test_node_deps_npm_ci_when_source_has_no_node_modules(tmp_path, env):
    co = make_node_clone(tmp_path)
    shutil.rmtree(co / "node_modules")
    j = json.loads(run_tool(env, co, ident=npm_env(tmp_path)).stdout)
    assert j["node_deps"]["action"] == "npm-ci" and npm_calls(tmp_path)["argv"][0] == "ci"


def test_node_deps_symlink_not_ignored_falls_back_to_npm_ci(tmp_path, env):
    """`node_modules/` matches a directory, not a symlink: linking would leave an untracked path, so npm ci runs."""
    co = make_node_clone(tmp_path, gitignore="node_modules/\n")
    r = run_tool(env, co, ident=npm_env(tmp_path))
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["node_deps"]["action"] == "npm-ci" and "not be ignored" in j["node_deps"]["detail"], j
    nm = Path(j["path"]) / "node_modules"
    assert nm.is_dir() and not nm.is_symlink()
    assert git("status", "--porcelain", cwd=j["path"]) == ""
    assert (co / "node_modules" / "marker").read_text() == "src"  # the source checkout is untouched


def test_node_deps_skipped_without_lockfile(tmp_path, env):
    co = make_node_clone(tmp_path, lock=None)
    j = json.loads(run_tool(env, co, ident=npm_env(tmp_path)).stdout)
    assert j["node_deps"] == {"action": "skipped", "detail": "no package-lock.json"}
    assert npm_calls(tmp_path) is None and not (Path(j["path"]) / "node_modules").exists()


def test_node_deps_skipped_when_npm_missing(tmp_path, env):
    co = make_node_clone(tmp_path)
    r = run_tool(env, co, ident=npm_env(tmp_path, with_npm=False))
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["node_deps"] == {"action": "skipped", "detail": "npm not found"}


def test_node_deps_skipped_with_flag(tmp_path, env):
    co = make_node_clone(tmp_path)
    r = run_tool(env, co, "--no-node-deps", ident=npm_env(tmp_path))
    assert r.returncode == 0, r.stderr
    j = json.loads(r.stdout)
    assert j["node_deps"] == {"action": "skipped", "detail": "--no-node-deps"}
    assert npm_calls(tmp_path) is None and not (Path(j["path"]) / "node_modules").exists()


def test_node_deps_npm_failure_is_soft(tmp_path, env):
    co = make_node_clone(tmp_path)
    (co / "package-lock.json").write_text(LOCK + " \n")
    r = run_tool(env, co, ident=npm_env(tmp_path, fail=True))
    assert r.returncode == 0, r.stderr  # the exit-code contract is unchanged
    j = json.loads(r.stdout)
    assert j["node_deps"]["action"] == "failed" and "npm ci failed (rc=1)" in j["node_deps"]["detail"], j
    assert "warning: node dependencies not installed" in r.stderr and "boom" in r.stderr
    assert Path(j["path"]).is_dir() and j["claim_id"] == "stub-claim-id"  # worktree and claim stay
