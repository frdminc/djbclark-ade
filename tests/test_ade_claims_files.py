"""Tests for files:/shared:/manifest:/slice: claim fields, glob overlap, and check CLI (docs/parallel-dev.md IV)."""
from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_claims  # noqa: E402

AGENT_A = "11111111-2222-3333-4444-555555555555"
AGENT_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


@pytest.fixture(autouse=True)
def isolated_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    st = tmp_path / "state"
    monkeypatch.setenv("ADE_STATE_DIR", str(st))
    return st


def _git(cwd: Path, *args: str) -> str:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR")
    }
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
    )
    r = subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=env)
    return r.stdout.strip()


def _make_repo(path: Path, *, origin: str | None = None, branch: str = "master") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q", "-b", branch)
    _git(path, "commit", "-q", "--allow-empty", "-m", "init")
    if origin:
        _git(path, "remote", "add", "origin", origin)
    return path


def _run_cli(*args: str, state_dir: Path | None = None) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PASEO_", "ADE_CLAIM", "CLAUDE_CODE"))}
    env["ADE_STATE_DIR"] = str(state_dir or os.environ["ADE_STATE_DIR"])
    env["PASEO_AGENT_ID"] = ""
    return subprocess.run(
        [sys.executable, str(ROOT / "bin" / "ade_claims.py"), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


# ---------------------------------------------------------------------------
# 1. Pattern normalization & overlap predicate table tests (docs/parallel-dev.md IV.7)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pat_a,pat_b,expect",
    [
        # literal / literal
        ("bin/ade_claims.py", "bin/ade_claims.py", True),
        ("./bin//ade_claims.py", "bin/ade_claims.py", True),
        ("Docs/A.md", "docs/a.md", True),
        ("bin/a.py", "bin/b.py", False),
        ("docs", "docs/a.md", False),  # file path does not contain anything
        # glob / literal
        ("bin/ade_x.py", "bin/*.py", True),
        ("bin/ade_x.py", "bin/*.md", False),
        ("bin/*", "bin/sub/a.py", False),  # * is single-segment only
        ("bin/?oo.py", "bin/foo.py", True),
        ("bin/[ab].py", "bin/c.py", False),
        # wildcard / wildcard (conservative overlap on same segment depth)
        ("bin/ade_*.py", "bin/*_self.py", True),
        ("bin/*.py", "docs/*.py", False),
        # ** recursive wildcard
        ("docs/**", "docs/a.md", True),
        ("docs/**", "docs/sub/deep/a.md", True),
        ("docs/**", "bin/a.py", False),
        ("**", "any/path/file.py", True),
        ("a/**/b.py", "a/b.py", True),
        ("a/**/b.py", "a/x/y/b.py", True),
        ("a/**/b.py", "c/b.py", False),
        # trailing / (subtree == /**)
        ("docs/", "docs/a.md", True),
        ("docs/", "docs/sub/a.md", True),
        ("docs/", "docs/queue.d/**", True),
        ("docs/", "bin/a.py", False),
        # CLAUDE.md normalized to AGENTS.md
        ("CLAUDE.md", "AGENTS.md", True),
        ("./claude.md", "agents.md", True),
        ("CLAUDE.md", "README.md", False),
        # Two wildcards at same depth conservatively overlap (IV.4.a); wildcard vs literal does not
        ("c*.md", "a*.md", True),
        ("c*.md", "AGENTS.md", False),
    ],
)
def test_patterns_overlap_table(pat_a: str, pat_b: str, expect: bool) -> None:
    assert ade_claims.patterns_overlap(pat_a, pat_b) is expect
    assert ade_claims.patterns_overlap(pat_b, pat_a) is expect


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "",
        "/",
        "/etc/passwd",
        "..",
        "../secret.txt",
        "docs/../AGENTS.md",
        ".",
        "./",
        "bin/a\x00b.py",
        "bin/a\nb.py",
    ],
)
def test_normalize_file_pattern_refuses_invalid(bad_pattern: str) -> None:
    with pytest.raises(ValueError):
        ade_claims.normalize_file_pattern(bad_pattern)


def test_shared_vs_files_and_shared_vs_shared_rules() -> None:
    # shared vs shared NEVER collides
    assert (
        ade_claims.find_file_overlap(
            ["bin/a.py"],
            ["changelog.d/*", "docs/queue.d/**"],
            ["bin/b.py"],
            ["changelog.d/*", "docs/queue.d/**"],
        )
        is None
    )
    # files vs shared collides
    hit1 = ade_claims.find_file_overlap(
        ["changelog.d/foo.md"],
        [],
        ["bin/b.py"],
        ["changelog.d/*"],
    )
    assert hit1 == ("changelog.d/foo.md", "changelog.d/*", "files", "shared")
    # shared vs files collides
    hit2 = ade_claims.find_file_overlap(
        ["bin/a.py"],
        ["changelog.d/*"],
        ["changelog.d/**"],
        [],
    )
    assert hit2 == ("changelog.d/*", "changelog.d/**", "shared", "files")
    # read-only empty files/shared never collides
    assert ade_claims.find_file_overlap([], [], ["**"], ["changelog.d/*"]) is None


def test_tracked_symlinks_in_git_repo(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "symrepo")
    (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (repo / "CLAUDE.md").symlink_to("AGENTS.md")
    (repo / "bin").mkdir()
    (repo / "bin" / "ade-git-guard").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "libexec" / "agent-bin").mkdir(parents=True)
    (repo / "libexec" / "agent-bin" / "git").symlink_to("../../bin/ade-git-guard")
    (repo / "realdir").mkdir()
    (repo / "realdir" / "x.py").write_text("x=1\n", encoding="utf-8")
    (repo / "linkdir").symlink_to("realdir")
    _git(repo, "add", "AGENTS.md", "CLAUDE.md", "bin/ade-git-guard", "libexec/agent-bin/git", "realdir/x.py", "linkdir")
    _git(repo, "commit", "-q", "-m", "add symlinks")

    # Literal CLAUDE.md and glob C*.md both cover AGENTS.md via tracked mode-120000 symlink
    assert ade_claims.patterns_overlap("CLAUDE.md", "AGENTS.md", repo_root=repo) is True
    assert ade_claims.patterns_overlap("C*.md", "AGENTS.md", repo_root=repo) is True
    # Relative tracked symlink resolves against parent dir
    assert ade_claims.patterns_overlap("libexec/agent-bin/git", "bin/ade-git-guard", repo_root=repo) is True
    assert ade_claims.patterns_overlap("libexec/**", "bin/ade-git-guard", repo_root=repo) is True
    # Existing directory without trailing '/' is refused
    with pytest.raises(ValueError, match="existing directory"):
        ade_claims.expand_file_pattern("realdir", repo_root=repo)
    # Trailing '/' for existing directory is allowed
    assert ade_claims.expand_file_pattern("realdir/", repo_root=repo)[0] == "realdir/"
    # Crossing a symlinked directory is refused
    for bad in ("linkdir", "linkdir/", "linkdir/x.py", "linkdir/**"):
        with pytest.raises(ValueError, match="symlinked directory"):
            ade_claims.expand_file_pattern(bad, repo_root=repo)


def test_regular_tracked_claude_md_not_aliased_to_agents_md(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path / "regrepo")
    (repo / "AGENTS.md").write_text("a\n", encoding="utf-8")
    (repo / "CLAUDE.md").write_text("c\n", encoding="utf-8")
    _git(repo, "add", "AGENTS.md", "CLAUDE.md")
    _git(repo, "commit", "-q", "-m", "regular files")
    assert ade_claims.patterns_overlap("CLAUDE.md", "AGENTS.md", repo_root=repo) is False


# ---------------------------------------------------------------------------
# 2. Claim creation, expiry, release, re-activation, hostile & legacy records
# ---------------------------------------------------------------------------


def test_new_files_against_active_expired_released_and_merged(tmp_path: Path) -> None:
    origin = "https://github.com/frdminc/djbclark-ade.git"
    wt1 = _make_repo(tmp_path / "wt1", origin=origin, branch="s1")
    wt2 = _make_repo(tmp_path / "wt2", origin=origin, branch="s2")

    r1 = _run_cli(
        "new",
        "--id",
        "claim-1",
        "--path",
        str(wt1),
        "--owner-agent",
        AGENT_A,
        "--files",
        "bin/ade_self_session.py",
        "docs/self-session.md",
        "--shared",
        "changelog.d/*",
        "--manifest",
        "parallel-dev-2026-12",
        "--slice",
        "slice-a",
    )
    assert r1.returncode == 0, r1.stderr
    saved = ade_claims.read_claim("claim-1")
    assert saved is not None
    assert saved["files"] == ["bin/ade_self_session.py", "docs/self-session.md"]
    assert saved["shared"] == ["changelog.d/*"]
    assert saved["manifest"] == "parallel-dev-2026-12"
    assert saved["slice"] == "slice-a"

    # Active overlapping claim -> FilesClaimed exit 5 (even for SAME owner on another worktree)
    r2 = _run_cli(
        "new",
        "--id",
        "claim-2",
        "--path",
        str(wt2),
        "--owner-agent",
        AGENT_A,
        "--files",
        "bin/ade_*.py",
        "--shared",
        "changelog.d/*",
        "--slice",
        "slice-b",
    )
    assert r2.returncode == ade_claims.EXIT_FILES_CLAIMED == 5
    assert "claim-1" in r2.stderr
    assert "slice-b: bin/ade_*.py" in r2.stderr
    assert "slice-a: bin/ade_self_session.py" in r2.stderr
    assert "ade_claims.py release --id claim-1" in r2.stderr
    assert ade_claims.read_claim("claim-2") is None

    # Disjoint files + overlapping shared -> allowed!
    r_ok = _run_cli(
        "new",
        "--id",
        "claim-disjoint",
        "--path",
        str(wt2),
        "--owner-agent",
        AGENT_B,
        "--files",
        "bin/other.py",
        "--shared",
        "changelog.d/*",
    )
    assert r_ok.returncode == 0, r_ok.stderr
    assert ade_claims.set_state("claim-disjoint", "released") is not None

    # Expired claim constrains nothing
    ade_claims.update_claim("claim-1", expires_at="2020-01-01T00:00:00Z")
    r_exp = _run_cli(
        "new",
        "--id",
        "claim-after-exp",
        "--path",
        str(wt2),
        "--owner-agent",
        AGENT_B,
        "--files",
        "bin/ade_*.py",
    )
    assert r_exp.returncode == 0, r_exp.stderr
    assert ade_claims.set_state("claim-after-exp", "released") is not None

    # Restore claim-1 to unexpired, then release it -> released claim constrains nothing
    ade_claims.update_claim("claim-1", expires_at="2099-01-01T00:00:00Z")
    assert ade_claims.set_state("claim-1", "released") is not None
    r_rel = _run_cli(
        "new",
        "--id",
        "claim-after-rel",
        "--path",
        str(wt2),
        "--owner-agent",
        AGENT_B,
        "--files",
        "bin/ade_*.py",
    )
    assert r_rel.returncode == 0, r_rel.stderr

    # Re-activating claim-1 via set_state("active") MUST refuse while claim-after-rel holds bin/ade_*.py
    with pytest.raises(ade_claims.FilesClaimed):
        ade_claims.set_state("claim-1", "active")
    assert ade_claims.read_claim("claim-1")["state"] == "released"

    # Merged claim constrains nothing
    assert ade_claims.set_state("claim-after-rel", "merged") is not None
    assert ade_claims.set_state("claim-1", "active") is not None
    assert ade_claims.read_claim("claim-1")["state"] == "active"


def test_same_owner_reclaim_of_own_path_not_blocked_by_self(tmp_path: Path) -> None:
    origin = "https://github.com/frdminc/djbclark-ade.git"
    wt = _make_repo(tmp_path / "wt", origin=origin, branch="s1")
    r1 = _run_cli("new", "--id", "c1", "--path", str(wt), "--owner-agent", AGENT_A, "--files", "bin/x.py")
    assert r1.returncode == 0, r1.stderr
    r2 = _run_cli("new", "--id", "c2", "--path", str(wt), "--owner-agent", AGENT_A, "--files", "bin/x.py")
    assert r2.returncode == 0, r2.stderr
    assert ade_claims.read_claim("c1")["state"] == "released"
    assert ade_claims.read_claim("c2")["state"] == "active"


def test_concurrent_new_calls_exactly_one_wins(tmp_path: Path) -> None:
    origin = "https://github.com/frdminc/djbclark-ade.git"
    wt1 = _make_repo(tmp_path / "wt-race-1", origin=origin, branch="b1")
    wt2 = _make_repo(tmp_path / "wt-race-2", origin=origin, branch="b2")
    st = Path(os.environ["ADE_STATE_DIR"])

    def _spawn(cid: str, wt: Path) -> int:
        r = _run_cli(
            "new",
            "--id",
            cid,
            "--path",
            str(wt),
            "--owner-agent",
            AGENT_A,
            "--files",
            "bin/ade_claims.py",
            state_dir=st,
        )
        return r.returncode

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_spawn, "race-1", wt1)
        f2 = pool.submit(_spawn, "race-2", wt2)
        codes = sorted([f1.result(), f2.result()])

    assert codes == [0, ade_claims.EXIT_FILES_CLAIMED]
    active = ade_claims.list_claims("active")
    assert len(active) == 1


def test_legacy_record_without_files_and_legacy_string_owner_work(tmp_path: Path) -> None:
    origin = "https://github.com/frdminc/djbclark-ade.git"
    wt1 = _make_repo(tmp_path / "wt1", origin=origin, branch="b1")
    wt2 = _make_repo(tmp_path / "wt2", origin=origin, branch="b2")

    # Legacy claim without files/shared/manifest/slice AND legacy string owner + `worktree` (#1642)
    cdir = ade_claims.claims_dir()
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "legacy-1.json").write_text(
        json.dumps(
            {
                "v": 1,
                "id": "legacy-1",
                "worktree": str(wt1),
                "repo_origin": origin,
                "branch": "b1",
                "owner": "legacy-agent",
                "state": "active",
            }
        ),
        encoding="utf-8",
    )
    leg = ade_claims.read_claim("legacy-1")
    assert leg is not None
    assert leg["path"] == str(wt1)
    assert leg["owner"]["agent"] == "legacy-agent"
    assert leg["files"] == []
    assert leg["shared"] == []
    assert leg["manifest"] == ""
    assert leg["slice"] == ""

    # A new claim with files is NOT blocked by a legacy claim with no files
    r = _run_cli("new", "--id", "c-new", "--path", str(wt2), "--owner-agent", AGENT_A, "--files", "**")
    assert r.returncode == 0, r.stderr


def test_hostile_record_repaired_on_read(tmp_path: Path) -> None:
    cdir = ade_claims.claims_dir()
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "hostile-1.json").write_text(
        json.dumps(
            {
                "v": 1,
                "id": ["not-a-str"],
                "path": str(tmp_path),
                "branch": "b1",
                "owner": {"agent": 7},
                "allow": 3,
                "files": 3,
                "shared": {"bad": True},
                "manifest": 123,
                "slice": ["x"],
                "state": "active",
            }
        ),
        encoding="utf-8",
    )
    c = ade_claims.read_claim("hostile-1")
    assert c is not None
    assert c["id"] == "hostile-1"
    assert c["files"] == []
    assert c["shared"] == []
    assert c["manifest"] == ""
    assert c["slice"] == ""

    # Mixed list drops non-strings and keeps strings
    (cdir / "hostile-2.json").write_text(
        json.dumps({"v": 1, "path": str(tmp_path), "files": [1, "bin/ok.py", None], "shared": ["changelog.d/*", 42]}),
        encoding="utf-8",
    )
    c2 = ade_claims.read_claim("hostile-2")
    assert c2 is not None
    assert c2["files"] == ["bin/ok.py"]
    assert c2["shared"] == ["changelog.d/*"]


def test_corrupt_claim_file_fails_closed_exit_2(tmp_path: Path) -> None:
    wt = _make_repo(tmp_path / "wt", origin="https://github.com/frdminc/djbclark-ade.git")
    cdir = ade_claims.claims_dir()
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "broken.json").write_text("{not valid json", encoding="utf-8")

    r_chk = _run_cli("check", "--path", str(wt), "--files", "bin/a.py")
    assert r_chk.returncode == 2
    assert "unreadable or corrupt" in r_chk.stderr

    r_new = _run_cli("new", "--id", "c-fail", "--path", str(wt), "--owner-agent", AGENT_A, "--files", "bin/a.py")
    assert r_new.returncode == 2
    assert ade_claims.read_claim("c-fail") is None


# ---------------------------------------------------------------------------
# 3. Same-repository origin & IX #4 proof order
# ---------------------------------------------------------------------------


def test_same_repo_origin_org_move_and_ix4_proof_order(tmp_path: Path) -> None:
    wt_new = _make_repo(tmp_path / "wt-new", origin="https://github.com/frdminc/djbclark-ade.git", branch="b-new")
    wt_other_live = _make_repo(tmp_path / "wt-other", origin="https://github.com/frdminc/other-repo.git", branch="b-other")

    # 1. Live claim in a different repo (readable on-disk origin differs) -> allowed
    c_other = ade_claims.make_claim(
        id="other-live",
        path=wt_other_live,
        branch="b-other",
        base_sha="a" * 40,
        repo_origin="https://github.com/frdminc/other-repo.git",
        owner_agent=AGENT_B,
        owner_record=AGENT_B,
        files=["bin/shared_name.py"],
    )
    ade_claims.create_claim(c_other)
    assert ade_claims.check_file_overlaps(["bin/shared_name.py"], [], path=wt_new) == []

    # 2. Deleted worktree whose stored origin has a DIFFERENT repo name -> proven different -> allowed
    c_other_gone = ade_claims.make_claim(
        id="other-gone",
        path=tmp_path / "deleted-other",
        branch="b-gone",
        base_sha="a" * 40,
        repo_origin="https://github.com/frdminc/completely-different.git",
        owner_agent=AGENT_B,
        owner_record=AGENT_B,
        files=["bin/shared_name.py"],
    )
    ade_claims.create_claim(c_other_gone)
    assert ade_claims.check_file_overlaps(["bin/shared_name.py"], [], path=wt_new) == []

    # 3. Org move: deleted worktree stored under old org `djbclark/djbclark-ade` -> same repo name -> NOT proven different -> REFUSED
    c_old_org = ade_claims.make_claim(
        id="old-org",
        path=tmp_path / "deleted-old-org",
        branch="b-old-org",
        base_sha="a" * 40,
        repo_origin="https://github.com/djbclark/djbclark-ade.git",
        owner_agent=AGENT_B,
        owner_record=AGENT_B,
        files=["bin/org_moved.py"],
    )
    ade_claims.create_claim(c_old_org)
    hits_org = ade_claims.check_file_overlaps(["bin/org_moved.py"], [], path=wt_new)
    assert len(hits_org) == 1 and hits_org[0]["claim_id"] == "old-org"

    # 4. IX #4 proof order: stored origin matches workspace's even if on-disk origin was changed -> SAME repo -> REFUSED
    wt_retargeted = _make_repo(tmp_path / "wt-retargeted", origin="https://github.com/frdminc/other-repo.git", branch="b-rt")
    c_ix4 = ade_claims.make_claim(
        id="ix4-stored-match",
        path=wt_retargeted,
        branch="b-rt",
        base_sha="a" * 40,
        repo_origin="https://github.com/frdminc/djbclark-ade.git",
        owner_agent=AGENT_B,
        owner_record=AGENT_B,
        files=["bin/ix4.py"],
    )
    ade_claims.create_claim(c_ix4)
    hits_ix4 = ade_claims.check_file_overlaps(["bin/ix4.py"], [], path=wt_new)
    assert len(hits_ix4) == 1 and hits_ix4[0]["claim_id"] == "ix4-stored-match"

    # 5. Unreadable empty-origin missing-path claim fails toward refusal
    c_unknown = ade_claims.make_claim(
        id="unknown-origin",
        path=tmp_path / "deleted-unknown",
        branch="b-unk",
        base_sha="a" * 40,
        repo_origin="",
        owner_agent=AGENT_B,
        owner_record=AGENT_B,
        files=["bin/mystery.py"],
    )
    ade_claims.create_claim(c_unknown)
    hits_unk = ade_claims.check_file_overlaps(["bin/mystery.py"], [], path=wt_new)
    assert len(hits_unk) == 1 and hits_unk[0]["claim_id"] == "unknown-origin"


# ---------------------------------------------------------------------------
# 4. `ade_claims.py check` CLI
# ---------------------------------------------------------------------------


def test_check_cli_human_and_json_modes(tmp_path: Path) -> None:
    origin = "https://github.com/frdminc/djbclark-ade.git"
    wt = _make_repo(tmp_path / "wt", origin=origin)
    r_new = _run_cli(
        "new",
        "--id",
        "chk-1",
        "--path",
        str(wt),
        "--owner-agent",
        AGENT_A,
        "--files",
        "bin/ade_hotfiles",
        "--shared",
        "changelog.d/*",
        "--slice",
        "hotfiles",
    )
    assert r_new.returncode == 0, r_new.stderr

    # Disjoint -> exit 0
    r_ok = _run_cli("check", "--path", str(wt), "--files", "bin/other.py", "--shared", "changelog.d/*", "--json")
    assert r_ok.returncode == 0, r_ok.stderr
    assert json.loads(r_ok.stdout) == {"conflicts": [], "ok": True}

    # Overlapping -> exit 5 + JSON payload
    r_hit = _run_cli("check", "--path", str(wt), "--files", "bin/ade_*", "--slice", "rival", "--json")
    assert r_hit.returncode == ade_claims.EXIT_FILES_CLAIMED == 5
    payload = json.loads(r_hit.stdout)
    assert payload["ok"] is False
    assert payload["conflicts"][0]["claim_id"] == "chk-1"
    assert payload["conflicts"][0]["pair"] == ["bin/ade_*", "bin/ade_hotfiles"]
    assert payload["conflicts"][0]["kinds"] == ["files", "files"]

    # --ignore-id excludes the named claim
    r_ign = _run_cli("check", "--path", str(wt), "--files", "bin/ade_*", "--ignore-id", "chk-1")
    assert r_ign.returncode == 0, r_ign.stderr

    # Files overlapping existing shared -> exit 5
    r_sh = _run_cli("check", "--path", str(wt), "--files", "changelog.d/foo.md")
    assert r_sh.returncode == ade_claims.EXIT_FILES_CLAIMED == 5
