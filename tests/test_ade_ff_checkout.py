"""Offline temp-git tests for bin/ade_ff_checkout.py (fleet-auto-update F4 / #1553)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))

import ade_claims as claims_lib  # noqa: E402
import ade_ff_checkout as ffc  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr or proc.stdout}"
    return proc.stdout.strip()


def _commit(repo: Path, files: dict[str, str], msg: str) -> str:
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        _git(repo, "add", rel)
    _git(repo, "-c", "user.name=tester", "-c", "user.email=tester@example.com", "commit", "-q", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _make_repo_pair(tmp_path: Path, name: str = "repo") -> tuple[Path, Path, Path, str]:
    """Create bare origin + seed + clone with origin/HEAD -> origin/master."""
    origin = tmp_path / f"{name}-origin.git"
    seed = tmp_path / f"{name}-seed"
    work = tmp_path / name
    subprocess.run(["git", "init", "-q", "--bare", "-b", "master", str(origin)], check=True)
    subprocess.run(["git", "clone", "-q", str(origin), str(seed)], check=True)
    _git(seed, "checkout", "-q", "-b", "master")
    c0 = _commit(seed, {"a.txt": "v0\n", "keep.txt": "keep\n"}, "c0")
    _git(seed, "push", "-q", "-u", "origin", "master")
    subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True)
    return origin, seed, work, c0


def _publish(seed: Path, files: dict[str, str], msg: str) -> str:
    sha = _commit(seed, files, msg)
    _git(seed, "push", "-q", "origin", "master")
    return sha


def test_collides_exact_ancestor_descendant_and_ignorecase():
    hits = ffc.collides(
        changed={"foo/bar.txt", "top.txt", "clean.txt"},
        dirty={"foo", "top.txt/nested", "unrelated.txt"},
    )
    assert hits == {"foo/bar.txt": "foo", "top.txt": "top.txt/nested"}

    case_hits = ffc.collides(
        changed={"Dir/File.txt"},
        dirty={"dir/file.txt"},
        ignorecase=True,
    )
    assert case_hits == {"Dir/File.txt": "dir/file.txt"}
    assert ffc.collides(changed={"Dir/File.txt"}, dirty={"dir/file.txt"}, ignorecase=False) == {}


def test_ff_checkout_clean_intermediate_and_preserves_unrelated_dirt(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path)
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")
    c2 = _publish(seed, {"b.txt": "v2\n"}, "c2")

    # Unrelated local edit + untracked file must survive untouched.
    (work / "keep.txt").write_text("local edit\n", encoding="utf-8")
    (work / "scratch.local").write_text("untracked\n", encoding="utf-8")

    # Fast-forward strictly to intermediate c1 (not tip c2).
    res = ffc.ff_checkout(work, c1, fetch=True, claims_mod=claims_lib)
    assert res["ok"] is True, res
    assert res["pulled"] is True
    assert res["head_before"] == c0
    assert res["head_after"] == c1
    assert _git(work, "rev-parse", "HEAD") == c1
    assert (work / "keep.txt").read_text(encoding="utf-8") == "local edit\n"
    assert (work / "scratch.local").read_text(encoding="utf-8") == "untracked\n"
    assert not (work / "b.txt").exists()

    # Running again at c1 is current (no-op).
    res2 = ffc.ff_checkout(work, c1, fetch=False, claims_mod=claims_lib)
    assert res2["ok"] is True
    assert res2["outcome"] == "current"
    assert res2["pulled"] is False

    # Now advance to c2.
    res3 = ffc.ff_checkout(work, c2, fetch=False, claims_mod=claims_lib)
    assert res3["ok"] is True
    assert res3["head_after"] == c2


def test_ff_checkout_refuses_dirty_collision_untracked_and_ignored(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path)
    c1 = _publish(seed, {"a.txt": "v1\n", "newdir/file.txt": "new\n"}, "c1")

    # Modified tracked file collision.
    (work / "a.txt").write_text("dirty\n", encoding="utf-8")
    res = ffc.ff_checkout(work, c1, fetch=True, claims_mod=claims_lib)
    assert res["ok"] is False
    assert res["outcome"] == "refused"
    assert res["reason"] == "collision"
    assert "a.txt" in res["blocked_by"]
    assert _git(work, "rev-parse", "HEAD") == c0

    # Restore a.txt; test ignored file collision.
    _git(work, "checkout", "--", "a.txt")
    (work / ".gitignore").write_text("newdir/\n", encoding="utf-8")
    (work / "newdir").mkdir()
    (work / "newdir" / "file.txt").write_text("ignored local\n", encoding="utf-8")
    res2 = ffc.ff_checkout(work, c1, fetch=False, claims_mod=claims_lib)
    assert res2["ok"] is False
    assert res2["reason"] == "collision"
    assert "newdir/file.txt" in res2["blocked_by"]
    assert _git(work, "rev-parse", "HEAD") == c0


def test_ff_checkout_refuses_diverged_detached_in_progress_and_wrong_branch(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path)
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")

    # In-progress merge marker blocks immediately.
    gdir = Path(_git(work, "rev-parse", "--absolute-git-dir"))
    (gdir / "MERGE_HEAD").write_text(c1 + "\n", encoding="utf-8")
    res_m = ffc.inspect_checkout(work, fetch=True, claims_mod=claims_lib)
    assert res_m["ok"] is False
    assert res_m["reason"] == "in_progress:merge"
    (gdir / "MERGE_HEAD").unlink()

    # Rebase marker blocks immediately.
    (gdir / "rebase-merge").mkdir()
    res_rb = ffc.inspect_checkout(work, fetch=False, claims_mod=claims_lib)
    assert res_rb["ok"] is False
    assert res_rb["reason"] == "in_progress:rebase"
    (gdir / "rebase-merge").rmdir()

    # Detached HEAD refused unless allow_detached_target and matching SHA.
    _git(work, "switch", "--detach", c0)
    res_det = ffc.inspect_checkout(work, target_sha=c0, fetch=False, claims_mod=claims_lib)
    assert res_det["ok"] is False
    assert res_det["reason"] == "detached_head"
    res_det_ok = ffc.inspect_checkout(
        work, target_sha=c0, fetch=False, allow_detached_target=True, claims_mod=claims_lib,
    )
    assert res_det_ok["ok"] is True
    assert res_det_ok["reason"] == "detached_target_match"
    _git(work, "switch", "master")

    # Wrong branch refused.
    _git(work, "checkout", "-q", "-b", "feature", "--track", "origin/master")
    res_br = ffc.inspect_checkout(work, fetch=False, require_default_branch=True, claims_mod=claims_lib)
    assert res_br["ok"] is False
    assert res_br["reason"] == "not_default_branch"
    _git(work, "checkout", "-q", "master")

    # Local commit (diverged) refused.
    _commit(work, {"local.txt": "local\n"}, "local commit")
    res_div = ffc.inspect_checkout(work, fetch=True, claims_mod=claims_lib)
    assert res_div["ok"] is False
    assert res_div["reason"] == "diverged"


def test_ff_checkout_refuses_active_claim_and_corrupt_claims_fail_closed(tmp_path: Path, monkeypatch):
    state_dir = tmp_path / "ade-state"
    monkeypatch.setenv("ADE_STATE_DIR", str(state_dir))
    _, seed, work, c0 = _make_repo_pair(tmp_path)
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")

    # Active claim by another owner blocks ff-only checkout.
    rec = claims_lib.make_claim(
        id="other-worker-claim",
        path=work,
        branch="master",
        base_sha=c0,
        owner_agent="worker-1",
        owner_record="worker-1",
        role="worker",
        purpose="editing",
    )
    claims_lib.create_claim(rec, pointer_for=work)
    res = ffc.ff_checkout(work, c1, fetch=True, claims_mod=claims_lib)
    assert res["ok"] is False
    assert res["reason"] == "claimed"
    assert _git(work, "rev-parse", "HEAD") == c0

    # Release claim -> corrupt claim file in claims dir still fails closed.
    claims_lib.set_state("other-worker-claim", "released")
    (state_dir / "claims" / "corrupt-claim.json").write_text("{not valid json", encoding="utf-8")
    res_corrupt = ffc.ff_checkout(work, c1, fetch=False, claims_mod=claims_lib)
    assert res_corrupt["ok"] is False
    assert res_corrupt["reason"] == "claimed"
    assert "unreadable" in res_corrupt["detail"]


def test_validate_ff_target_rejects_bad_sha_and_off_branch_commit(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path)
    _publish(seed, {"a.txt": "v1\n"}, "c1")
    # Create an off-branch commit on side branch, push it so it exists in object store.
    _git(seed, "checkout", "-q", "-b", "side", c0)
    side_sha = _commit(seed, {"side.txt": "side\n"}, "side commit")
    _git(seed, "push", "-q", "origin", "side")
    _git(work, "fetch", "-q", "origin")

    assert ffc.validate_ff_target(work, "HEAD")["ok"] is False
    assert ffc.validate_ff_target(work, side_sha[:12])["ok"] is False
    assert ffc.validate_ff_target(work, "--bad-flag")["ok"] is False
    bad = ffc.validate_ff_target(
        work, side_sha, head=c0, upstream_tip="origin/master", remote_head_ref="origin/master",
    )
    assert bad["ok"] is False
    assert bad["reason"] == "not_on_upstream"


def test_ops_release_lock_defers_when_held(tmp_path: Path, monkeypatch):
    import fcntl

    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path, name="ops")
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")
    lock_file = tmp_path / "ops-release.lock"
    fd = os.open(str(lock_file), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        res = ffc.ff_checkout(
            work, c1, fetch=True, ops_lock_path=lock_file, ops_lock_timeout=0.15, claims_mod=claims_lib,
        )
        assert res["ok"] is False
        assert res["outcome"] == "deferred"
        assert res["reason"] == "ops_lock_held"
        assert _git(work, "rev-parse", "HEAD") == c0
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_rollback_detach_and_unhold_guard_full_lifecycle(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path, name="ade")
    c1 = _publish(seed, {"a.txt": "bad v1\n"}, "bad c1")

    pre_porcelain = ffc.capture_porcelain(work)
    ff = ffc.ff_checkout(work, c1, fetch=True, claims_mod=claims_lib)
    assert ff["ok"] is True
    assert _git(work, "rev-parse", "HEAD") == c1

    # Rollback refuses if working tree changed since pre_porcelain.
    (work / "extra.tmp").write_text("appeared\n", encoding="utf-8")
    rb_dirty = ffc.rollback_detach(
        work, c0, expected_head=c1, expected_porcelain=pre_porcelain, claims_mod=claims_lib,
    )
    assert rb_dirty["ok"] is False
    assert rb_dirty["reason"] == "working_tree_changed"
    (work / "extra.tmp").unlink()

    # Rollback succeeds: takes update-auto claim and detaches HEAD at c0; master ref stays at c1.
    rb = ffc.rollback_detach(
        work, c0, expected_head=c1, expected_porcelain=pre_porcelain, claims_mod=claims_lib,
    )
    assert rb["ok"] is True
    assert rb["rolled_back"] is True
    assert rb["claim_id"]
    assert _git(work, "rev-parse", "HEAD") == c0
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD"
    assert _git(work, "rev-parse", "refs/heads/master") == c1  # branch ref never rewritten!

    active_claim = claims_lib.claim_at(work)
    assert active_claim is not None
    assert active_claim["id"] == rb["claim_id"]
    assert active_claim["owner"]["agent"] == "update-auto"

    # Unhold refuses when target is equal to bad_sha (c1).
    uh_same = ffc.unhold_checkout(
        work, c1, rollback_sha=c0, bad_sha=c1, claim_id=rb["claim_id"], claims_mod=claims_lib,
    )
    assert uh_same["ok"] is False
    assert uh_same["reason"] == "target_not_newer_than_bad"

    # Publish fix commit c2 (strictly newer than c1).
    c2 = _publish(seed, {"a.txt": "fixed v2\n", "fix.txt": "ok\n"}, "fix c2")
    _git(work, "fetch", "-q", "origin")

    # Unhold refuses on scoped collision (working tree collides with fix.txt).
    (work / "fix.txt").write_text("local conflict\n", encoding="utf-8")
    uh_col = ffc.unhold_checkout(
        work, c2, rollback_sha=c0, bad_sha=c1, claim_id=rb["claim_id"], claims_mod=claims_lib,
    )
    assert uh_col["ok"] is False
    assert uh_col["reason"] == "collision"
    assert "fix.txt" in uh_col["blocked_by"]
    (work / "fix.txt").unlink()

    # Unhold refuses if HEAD moved away from rollback commit c0.
    _git(work, "switch", "--detach", c1)
    uh_moved = ffc.unhold_checkout(
        work, c2, rollback_sha=c0, bad_sha=c1, claim_id=rb["claim_id"], claims_mod=claims_lib,
    )
    assert uh_moved["ok"] is False
    assert uh_moved["reason"] == "head_moved_from_rollback"
    _git(work, "switch", "--detach", c0)

    # Clean unhold succeeds: switches back to master, fast-forwards to c2, releases hold claim.
    uh = ffc.unhold_checkout(
        work, c2, rollback_sha=c0, bad_sha=c1, claim_id=rb["claim_id"], claims_mod=claims_lib,
    )
    assert uh["ok"] is True, uh
    assert uh["unheld"] is True
    assert uh["claim_released"] is True
    assert _git(work, "rev-parse", "HEAD") == c2
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "master"
    assert claims_lib.claim_at(work) is None


def test_rollback_detach_refuses_missing_porcelain_unless_opted_in(tmp_path: Path, monkeypatch):
    """LOW #3: rollback_detach refuses when expected_porcelain is None unless allow_missing_porcelain=True."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path, name="ade-porcelain")
    c1 = _publish(seed, {"a.txt": "bad v1\n"}, "bad c1")
    ff = ffc.ff_checkout(work, c1, fetch=True, claims_mod=claims_lib)
    assert ff["ok"] is True

    rb_refused = ffc.rollback_detach(
        work, c0, expected_head=c1, expected_porcelain=None, claims_mod=claims_lib,
    )
    assert rb_refused["ok"] is False
    assert rb_refused["rolled_back"] is False
    assert rb_refused["reason"] == "missing_porcelain_snapshot"
    assert _git(work, "rev-parse", "HEAD") == c1
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "master"

    rb_opt_in = ffc.rollback_detach(
        work,
        c0,
        expected_head=c1,
        expected_porcelain=None,
        allow_missing_porcelain=True,
        claims_mod=claims_lib,
    )
    assert rb_opt_in["ok"] is True
    assert rb_opt_in["rolled_back"] is True
    assert _git(work, "rev-parse", "HEAD") == c0


def test_check_active_claim_fails_closed_when_claims_module_import_fails(tmp_path: Path, monkeypatch):
    """LOW #6: check_active_claim fails closed when sibling ade_claims fails to import."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path, name="ade-claims-err")
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")

    monkeypatch.setattr(ffc, "_load_claims_module", lambda: None)
    chk = ffc.check_active_claim(work)
    assert chk["blocked"] is True
    assert chk["error"]

    res = ffc.ff_checkout(work, c1, fetch=True)
    assert res["ok"] is False
    assert res["outcome"] == "refused"
    assert res["reason"] == "claimed"
    assert _git(work, "rev-parse", "HEAD") == c0


def test_ff_checkout_and_unhold_hardened_against_merge_autostash(tmp_path: Path, monkeypatch):
    """LOW #7: git merge --ff-only passes --no-autostash so merge.autostash=true never stashes local work."""
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path, name="ade-autostash")
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")
    c2 = _publish(seed, {"a.txt": "v2\n"}, "c2")

    _git(work, "config", "merge.autostash", "true")

    merge_calls: list[tuple[str, ...]] = []
    real_git_run = ffc.git_run

    def spy_git_run(repo, *args, **kwargs):
        if args and args[0] == "merge":
            merge_calls.append(tuple(args))
        return real_git_run(repo, *args, **kwargs)

    monkeypatch.setattr(ffc, "git_run", spy_git_run)

    # Colliding edit with merge.autostash=true still refuses cleanly with zero stashes.
    (work / "a.txt").write_text("local edit\n", encoding="utf-8")
    res_col = ffc.ff_checkout(work, c1, fetch=True, claims_mod=claims_lib)
    assert res_col["ok"] is False
    assert res_col["reason"] == "collision"
    assert _git(work, "rev-parse", "HEAD") == c0
    assert _git(work, "stash", "list") == ""

    # Non-colliding edit with merge.autostash=true advances using --no-autostash and never stashes.
    _git(work, "checkout", "--", "a.txt")
    (work / "keep.txt").write_text("unrelated dirty edit\n", encoding="utf-8")
    res_ok = ffc.ff_checkout(work, c1, fetch=False, claims_mod=claims_lib)
    assert res_ok["ok"] is True
    assert _git(work, "rev-parse", "HEAD") == c1
    assert (work / "keep.txt").read_text(encoding="utf-8") == "unrelated dirty edit\n"
    assert _git(work, "stash", "list") == ""
    assert any("--no-autostash" in call for call in merge_calls), merge_calls

    # Unhold fast-forward also passes --no-autostash.
    merge_calls.clear()
    pre_porcelain = ffc.capture_porcelain(work)
    rb = ffc.rollback_detach(work, c0, expected_head=c1, expected_porcelain=pre_porcelain, claims_mod=claims_lib)
    assert rb["rolled_back"] is True
    uh = ffc.unhold_checkout(work, c2, rollback_sha=c0, bad_sha=c1, claim_id=rb["claim_id"], claims_mod=claims_lib)
    assert uh["ok"] is True
    assert _git(work, "stash", "list") == ""
    assert any("--no-autostash" in call for call in merge_calls), merge_calls


def test_git_run_out_z_and_env_hardening(tmp_path: Path, monkeypatch):
    _, _, work, c0 = _make_repo_pair(tmp_path, name="git-harden")

    class _BytesPath:
        def __fspath__(self):
            return b"/bad"

    # Non-str / non-PathLike and NUL / whitespace / control / bidi / surrogate inputs rejected.
    bad_repos = [None, 123, b"repo", _BytesPath(), "", f" {work}", f"{work} ", "bad\x00repo", "bad\u202erepo", "bad\ud800repo", "bad\u2028repo"]
    for bad in bad_repos:
        rc, out, err = ffc.git_run(bad, "status")
        assert rc == 127 and out == "" and err
        ok_o, _, err_o = ffc.git_out(bad, "status")
        assert ok_o is False and err_o
        ok_z, fields_z, err_z = ffc.git_z(bad, "status")
        assert ok_z is False and fields_z == [] and err_z

    for bad_bin in [None, 123, b"git", _BytesPath(), "", " git ", "git\x00x", "git\u202e", "git\ud800", "git\n"]:
        rc, _, err = ffc.git_run(work, "status", git_bin=bad_bin)
        assert rc == 127 and err

    for bad_arg in [None, 123, b"status", _BytesPath(), "foo\x00bar"]:
        rc, _, err = ffc.git_run(work, bad_arg)
        assert rc == 127 and err

    # Timeout validation rejects bool, non-positive, non-finite, overflow (10**400), and > 86400.
    for bad_to in [True, False, 0, 0.0, -1, float("nan"), float("inf"), float("-inf"), 10**400, 86400.1, "5"]:
        rc, _, err = ffc.git_run(work, "rev-parse", "HEAD", timeout=bad_to)
        assert rc == 127 and "timeout" in err

    # Non-int returncode (including bool True) rejected.
    class _FakeProc:
        def __init__(self, rc, stdout="ok\n", stderr=""):
            self.returncode = rc
            self.stdout = stdout
            self.stderr = stderr

    for bad_rc in [True, False, "0", None, 0.0]:
        monkeypatch.setattr(subprocess, "run", lambda *a, _rc=bad_rc, **kw: _FakeProc(_rc))
        rc, _, err = ffc.git_run(work, "rev-parse", "HEAD")
        assert rc == 127 and "returncode" in err

    # Subprocess exceptions caught and error strings sanitized (ANSI, Cc/Cf/Cs/Zl/Zp, URL secrets).
    dirty_msg = (
        "\x1b[31mfatal\x1b[0m: \x1b]0;title\x07https://alice:s3cr3t@example.com/org/repo.git"
        "?token=abc#frag\u202e\nline2\u2028\u2029\x00\ud800"
    )
    for exc in [
        OSError(dirty_msg),
        ValueError(dirty_msg),
        OverflowError(dirty_msg),
        subprocess.SubprocessError(dirty_msg),
    ]:
        def _boom(*a, _e=exc, **kw):
            raise _e

        monkeypatch.setattr(subprocess, "run", _boom)
        rc, _, err = ffc.git_run(work, "status")
        assert rc == 127
        assert "alice" not in err and "s3cr3t" not in err and "token=abc" not in err and "#frag" not in err
        assert "\x1b" not in err and "\u202e" not in err and "\n" not in err
        assert "\u2028" not in err and "\u2029" not in err and "\x00" not in err and "\ud800" not in err
        assert "https://example.com/org/repo.git" in err

    def _timeout_boom(*a, **kw):
        raise subprocess.TimeoutExpired(cmd=a[0], timeout=kw["timeout"])

    monkeypatch.setattr(subprocess, "run", _timeout_boom)
    rc_t, _, err_t = ffc.git_run(
        work, "fetch", "https://bob:pw@example.com/r.git?tok=9#x", timeout=1.5,
    )
    assert rc_t == 124
    assert "bob" not in err_t and "pw@" not in err_t and "tok=9" not in err_t and "#x" not in err_t
    assert "https://example.com/r.git" in err_t

    # git_env strips location vars and preserves hardening defaults.
    monkeypatch.setenv("GIT_DIR", "evil")
    monkeypatch.setenv("GIT_WORK_TREE", "evil")
    env = ffc.git_env()
    assert "GIT_DIR" not in env and "GIT_WORK_TREE" not in env
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["LC_ALL"] == "C"
    assert env["GIT_NO_REPLACE_OBJECTS"] == "1"

    # normalize_sha still trims surrounding whitespace as documented.
    assert ffc.normalize_sha(f"  {c0.upper()} \n") == c0

    # git_out / git_z sanitize stderr from subprocess failures.
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _FakeProc(1, stdout="", stderr=dirty_msg))
    ok_o, _, err_o = ffc.git_out(work, "status")
    assert ok_o is False and "alice" not in err_o and "s3cr3t" not in err_o and "\x1b" not in err_o and "\u202e" not in err_o
    ok_z, _, err_z = ffc.git_z(work, "status")
    assert ok_z is False and "alice" not in err_z and "s3cr3t" not in err_z and "token=abc" not in err_z


def test_ops_flock_hardening(tmp_path: Path, monkeypatch):
    import errno
    import fcntl
    import stat

    import pytest

    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path, name="flock-harden")
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")

    # Invalid timeout values refused.
    lock_ok = tmp_path / "clean.lock"
    for bad_to in [True, False, -0.01, float("nan"), float("inf"), float("-inf"), 10**400, 86400.1, "1"]:
        with pytest.raises(ValueError), ffc._ops_flock(lock_ok, timeout=bad_to):
            pass

    # Invalid lock paths refused (NUL, control, bidi, surrogate, trailing slash, ..).
    for bad_lp in ["", "a\x00b.lock", "a\u202eb.lock", "a\ud800b.lock", "a\nb.lock", f"{tmp_path}/", str(tmp_path / ".." / "x.lock")]:
        with pytest.raises(ValueError), ffc._ops_flock(bad_lp):
            pass

    # Symlinked ancestor refused before creating child directory.
    real_dir = tmp_path / "real-parent"
    real_dir.mkdir()
    link_dir = tmp_path / "sym-parent"
    link_dir.symlink_to(real_dir)
    nested_lock = link_dir / "should-not-exist" / "ops.lock"
    with pytest.raises(OSError) as exc_sym:
        with ffc._ops_flock(nested_lock):
            pass
    assert exc_sym.value.errno == errno.ELOOP
    assert not (real_dir / "should-not-exist").exists()

    res_sym = ffc.ff_checkout(work, c1, fetch=True, ops_lock_path=nested_lock, claims_mod=claims_lib)
    assert res_sym["ok"] is False and res_sym["outcome"] == "failed" and res_sym["reason"] == "ops_lock_error"
    assert _git(work, "rev-parse", "HEAD") == c0

    # Symlinked lockfile itself refused.
    target_file = tmp_path / "target.lock"
    target_file.write_text("", encoding="utf-8")
    sym_lock = tmp_path / "sym.lock"
    sym_lock.symlink_to(target_file)
    with pytest.raises(OSError) as exc_file_sym:
        with ffc._ops_flock(sym_lock):
            pass
    assert exc_file_sym.value.errno == errno.ELOOP

    # Non-regular file (FIFO) refused without hanging.
    fifo_path = tmp_path / "pipe.lock"
    os.mkfifo(fifo_path)
    with pytest.raises(OSError) as exc_fifo:
        with ffc._ops_flock(fifo_path, timeout=0.0):
            pass
    assert exc_fifo.value.errno == errno.EINVAL

    # Existing lockfile with loose perms is tightened via fchmod to 0o600 and uses dir_fd + O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC.
    loose_lock = tmp_path / "sub" / "loose.lock"
    loose_lock.parent.mkdir()
    loose_lock.write_text("", encoding="utf-8")
    os.chmod(loose_lock, 0o644)

    open_calls: list[tuple[object, int, dict[str, object]]] = []
    real_open = os.open

    def spy_open(path, flags, mode=0o777, *, dir_fd=None):
        open_calls.append((path, flags, {"mode": mode, "dir_fd": dir_fd}))
        if dir_fd is None:
            return real_open(path, flags, mode)
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", spy_open)
    with ffc._ops_flock(loose_lock, timeout=0.0):
        assert stat.S_IMODE(os.lstat(loose_lock).st_mode) == 0o600
        # Lockfile itself was opened via dir_fd with NOFOLLOW, NONBLOCK, CLOEXEC.
        lock_call = open_calls[-1]
        assert lock_call[0] == "loose.lock"
        assert lock_call[2]["dir_fd"] is not None
        assert lock_call[1] & os.O_NOFOLLOW
        assert lock_call[1] & os.O_NONBLOCK
        assert lock_call[1] & os.O_CLOEXEC
        # Parent dir opened with O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC before lockfile.
        dir_call = open_calls[-2]
        assert dir_call[1] & os.O_DIRECTORY
        assert dir_call[1] & os.O_NOFOLLOW
        assert dir_call[1] & os.O_CLOEXEC

    # timeout=0.0 defers immediately when lock is already held.
    fd = real_open(str(loose_lock), os.O_RDWR | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(TimeoutError), ffc._ops_flock(loose_lock, timeout=0.0):
            pass
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_ref_owner_reason_validation_and_symlink_gitdir_checks(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ADE_STATE_DIR", str(tmp_path / "ade-state"))
    _, seed, work, c0 = _make_repo_pair(tmp_path, name="ref-harden")
    c1 = _publish(seed, {"a.txt": "v1\n"}, "c1")
    _git(work, "fetch", "-q", "origin")

    bad_tokens = ["--evil", "-o", "a\x00b", "a\u202eb", "a\ud800b", "a\nb", "", " bad", "bad "]
    for bad in bad_tokens:
        assert ffc.remote_default_branch(work, remote=bad) == (None, None)
        ok_col, _, _, err_col = ffc.check_ff_collisions(work, bad, c1)
        assert ok_col is False and err_col
        ok_col2, _, _, err_col2 = ffc.check_ff_collisions(work, c0, bad)
        assert ok_col2 is False and err_col2
        assert ffc.validate_ff_target(work, c1, upstream_tip=bad)["ok"] is False
        assert ffc.validate_ff_target(work, c1, remote_head_ref=bad)["ok"] is False
        if bad != "":
            assert ffc.validate_ff_target(work, c1, head=bad)["ok"] is False
        assert ffc.check_active_claim(work, expected_owner=bad, claims_mod=claims_lib)["blocked"] is True
        assert ffc.inspect_checkout(work, expected_owner=bad, claims_mod=claims_lib)["ok"] is False
        assert ffc.ff_checkout(work, c1, expected_owner=bad, claims_mod=claims_lib)["ok"] is False
        assert ffc.rollback_detach(work, c0, expected_head=c1, claim_owner=bad, claims_mod=claims_lib)["ok"] is False
        assert ffc.unhold_checkout(work, c1, rollback_sha=c0, bad_sha=c0, remote=bad, claims_mod=claims_lib)["ok"] is False
        assert ffc.unhold_checkout(work, c1, rollback_sha=c0, bad_sha=c0, default_branch=bad, claims_mod=claims_lib)["ok"] is False
        assert ffc.unhold_checkout(work, c1, rollback_sha=c0, bad_sha=c0, claim_owner=bad, claims_mod=claims_lib)["ok"] is False
        ok_acq, _, _ = ffc.acquire_hold_claim(
            work, branch="master", base_sha=c0, claim_owner=bad, claims_mod=claims_lib,
        )
        assert ok_acq is False
        ok_acq_p, _, _ = ffc.acquire_hold_claim(
            work, branch="master", base_sha=c0, purpose=bad, claims_mod=claims_lib,
        )
        assert ok_acq_p is False
        if bad != "":
            ok_acq_b, _, _ = ffc.acquire_hold_claim(
                work, branch=bad, base_sha=c0, claims_mod=claims_lib,
            )
            assert ok_acq_b is False
            ok_rel, _ = ffc.release_hold_claim(bad, repo=work, claims_mod=claims_lib)
            assert ok_rel is False
        ok_rel_o, _ = ffc.release_hold_claim("some-claim", repo=work, claim_owner=bad, claims_mod=claims_lib)
        assert ok_rel_o is False

    # Valid purpose with internal spaces succeeds.
    ok_acq_good, cid_good, err_good = ffc.acquire_hold_claim(
        work, branch="master", base_sha=c0, purpose="rollback hold reason", claims_mod=claims_lib,
    )
    assert ok_acq_good is True and cid_good and err_good is None
    assert ffc.release_hold_claim(cid_good, repo=work, claims_mod=claims_lib) == (True, None)

    # Valid git worktree (regular-file .git pointer) is accepted.
    wt = tmp_path / "linked-wt"
    _git(work, "worktree", "add", "-q", "-b", "wt-branch", str(wt), c0)
    assert wt.joinpath(".git").is_file()
    assert ffc.resolve_git_dir(wt) is not None
    assert ffc.check_in_progress(wt) is None

    # Dangling symlink control file (MERGE_HEAD) is caught via follow_symlinks=False.
    wt_gdir = ffc.resolve_git_dir(wt)
    assert wt_gdir is not None
    dangling = wt_gdir / "MERGE_HEAD"
    dangling.symlink_to(tmp_path / "does-not-exist")
    assert ffc.check_in_progress(wt) == "merge"
    assert ffc.inspect_checkout(wt, claims_mod=claims_lib)["reason"] == "in_progress:merge"
    dangling.unlink()

    # Symlinked .git directory is rejected by resolve_git_dir and inspect_checkout.
    fake_repo = tmp_path / "sym-git-repo"
    fake_repo.mkdir()
    (fake_repo / ".git").symlink_to(work / ".git")
    assert ffc.resolve_git_dir(fake_repo) is None
    assert ffc.inspect_checkout(fake_repo, claims_mod=claims_lib)["reason"] == "not_worktree_root"
