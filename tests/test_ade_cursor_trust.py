"""Fixture tests for bin/ade_cursor_trust.py, bin/ade-cursor-trust, doctor check, and launcher wiring (#1852)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_cursor_trust as ctrust  # noqa: E402
import ade_install as ai  # noqa: E402
import ade_lead_of as lead_of  # noqa: E402

LEAD = "8cd86203-d33b-49db-abde-9baba52bcf61"
AGENT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = dict(os.environ) if env is None else dict(env)
    return subprocess.run(
        [sys.executable, "-I", str(BIN / "ade-cursor-trust"), *args],
        capture_output=True,
        text=True,
        env=run_env,
        check=False,
    )


def _init_git_repo(path: Path, *, origin_url: str | None = None) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(path)], check=True)
    if origin_url:
        subprocess.run(["git", "-C", str(path), "remote", "add", "origin", origin_url], check=True)


def _make_home(tmp_path: Path) -> Path:
    home = tmp_path / "fakehome"
    (home / "src").mkdir(parents=True, exist_ok=True)
    (home / "ops").mkdir(parents=True, exist_ok=True)
    return home


# ---------------------------------------------------------------------------
# 1. Mark / check / list round trip and parent inheritance
# ---------------------------------------------------------------------------

def test_mark_check_list_round_trip_and_atomic_file(tmp_path: Path):
    home = _make_home(tmp_path)
    repo = home / "src" / "djbclark-ade"
    sub = repo / "nested" / "sub"
    sub.mkdir(parents=True)

    # Initially untrusted
    before = ctrust.check(repo, home=home)
    assert before["trusted"] is False
    assert ctrust.list_trusted(home=home) == []

    # Mark via CLI with temp HOME
    env = {**os.environ, "HOME": str(home)}
    env.pop("CURSOR_DATA_DIR", None)
    r_mark = _cli("mark", str(repo), "--json", env=env)
    assert r_mark.returncode == 0, r_mark.stderr
    marked = json.loads(r_mark.stdout)
    assert marked["action"] == "marked"
    marker = Path(marked["marker"])
    assert marker.is_file() and not marker.is_symlink()
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600
    # No stray temp files left behind
    assert [p.name for p in marker.parent.iterdir()] == [".workspace-trusted"]

    # Marker matches cursor-agent JSON schema
    body = json.loads(marker.read_text(encoding="utf-8"))
    assert body["workspacePath"] == str(repo.resolve())
    assert body["trustMethod"] == "cli-flag"
    assert isinstance(body["trustedAt"], str) and body["trustedAt"].endswith("Z")

    # Idempotent re-mark returns already-trusted
    r_again = _cli("mark", str(repo), "--json", env=env)
    assert r_again.returncode == 0
    assert json.loads(r_again.stdout)["action"] == "already-trusted"

    # Check direct and inherited child
    r_chk = _cli("check", str(repo), "--json", env=env)
    assert r_chk.returncode == 0
    assert json.loads(r_chk.stdout)["via"] == "direct"

    r_sub = _cli("check", str(sub), "--json", env=env)
    assert r_sub.returncode == 0
    sub_doc = json.loads(r_sub.stdout)
    assert sub_doc["trusted"] is True
    assert sub_doc["via"] == "inherited"
    assert sub_doc["trustedBy"] == str(repo.resolve())

    # Sibling folder stays untrusted
    sibling = home / "src" / "other-repo"
    sibling.mkdir()
    r_sib = _cli("check", str(sibling), "--json", env=env)
    assert r_sib.returncode == 1
    assert json.loads(r_sib.stdout)["trusted"] is False

    # List returns the marked workspace
    r_list = _cli("list", "--json", env=env)
    assert r_list.returncode == 0
    rows = json.loads(r_list.stdout)
    assert len(rows) == 1
    assert rows[0]["workspacePath"] == str(repo.resolve())


def test_home_marker_does_not_inherit_to_subfolders(tmp_path: Path):
    home = _make_home(tmp_path)
    sub = home / "src" / "untrusted-repo"
    sub.mkdir()
    slug = ctrust.workspace_slug(home.resolve())
    marker = home / ".cursor" / "projects" / slug / ".workspace-trusted"
    marker.parent.mkdir(parents=True)
    marker.write_text(json.dumps({
        "trustedAt": "2026-12-21T00:00:00.000Z",
        "workspacePath": str(home.resolve()),
        "trustMethod": "cli-flag",
    }), encoding="utf-8")

    assert ctrust.check(home, home=home)["trusted"] is True
    assert ctrust.check(sub, home=home)["trusted"] is False


# ---------------------------------------------------------------------------
# 2. Path & ownership refusals
# ---------------------------------------------------------------------------

def test_refuses_home_root_containers_outside_and_symlinks(tmp_path: Path):
    home = _make_home(tmp_path)
    outside = tmp_path / "outside-dir"
    outside.mkdir()
    downloads = home / "Downloads" / "proj"
    downloads.mkdir(parents=True)
    escape_link = home / "src" / "escape-link"
    escape_link.symlink_to(outside)
    home_link = home / "src" / "home-link"
    home_link.symlink_to(home)

    for bad in (
        Path("/"),
        home,
        home.parent,
        home / "src",
        home / "ops",
        outside,
        downloads,
        escape_link,
        home_link,
        home / "src" / "does-not-exist",
    ):
        with pytest.raises(ctrust.RefusalError):
            ctrust.mark(bad, home=home)

    # Regular file under ~/src is also refused
    reg = home / "src" / "not-a-dir"
    reg.write_text("hi", encoding="utf-8")
    with pytest.raises(ctrust.RefusalError):
        ctrust.mark(reg, home=home)

    # CLI exits 2 on refusal
    env = {**os.environ, "HOME": str(home)}
    assert _cli("mark", "/", env=env).returncode == 2
    assert _cli("mark", str(home), env=env).returncode == 2
    assert _cli("mark", str(outside), env=env).returncode == 2


def test_refuses_third_party_git_origin_allows_owned(tmp_path: Path):
    home = _make_home(tmp_path)
    owned_frdm = home / "src" / "djbclark-ade"
    owned_djb = home / "ops" / "site-public-djbclark"
    owned_fg = home / "src" / "mit-proj"
    third_party = home / "src" / "untrusted-fork"
    third_party_gl = home / "src" / "gitlab-proj"

    _init_git_repo(owned_frdm, origin_url="git@github.com:frdminc/djbclark-ade.git")
    _init_git_repo(owned_djb, origin_url="https://github.com/djbclark/site-public-djbclark.git")
    _init_git_repo(owned_fg, origin_url="git@forgejo.mit.edu:djbclark/mit-proj.git")
    _init_git_repo(third_party, origin_url="https://github.com/someone-else/evil-repo.git")
    _init_git_repo(third_party_gl, origin_url="https://gitlab.com/other/repo.git")

    assert ctrust.mark(owned_frdm, home=home)["action"] == "marked"
    assert ctrust.mark(owned_djb, home=home)["action"] == "marked"
    assert ctrust.mark(owned_fg, home=home)["action"] == "marked"

    with pytest.raises(ctrust.RefusalError, match="third-party"):
        ctrust.mark(third_party, home=home)
    with pytest.raises(ctrust.RefusalError, match="third-party"):
        ctrust.mark(third_party_gl, home=home)


def test_extra_worktree_roots_env_and_unsafe_root_refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    home = _make_home(tmp_path)
    wt_root = tmp_path / "worktree-pool"
    wt = wt_root / "repo-feat-wt"
    wt.mkdir(parents=True)

    with pytest.raises(ctrust.RefusalError):
        ctrust.mark(wt, home=home)

    monkeypatch.setenv("ADE_CURSOR_TRUST_ROOTS", str(wt_root))
    assert ctrust.mark(wt, home=home)["action"] == "marked"

    # Container root itself is still refused
    with pytest.raises(ctrust.RefusalError):
        ctrust.mark(wt_root, home=home)

    # Unsafe extra roots (/ or home) are refused
    monkeypatch.setenv("ADE_CURSOR_TRUST_ROOTS", str(home))
    with pytest.raises(ctrust.RefusalError):
        ctrust.mark(wt, home=home)


# ---------------------------------------------------------------------------
# 3. Unknown / corrupt marker formats fail closed
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("payload", [
    "",
    "not json at all",
    "[]",
    '"a-string"',
    "{}",
    json.dumps({"trustedAt": "2026-12-21T00:00:00Z"}),
    json.dumps({"workspacePath": "/abs/path"}),
    json.dumps({"trustedAt": "2026-12-21T00:00:00Z", "workspacePath": "relative/path"}),
    json.dumps({"trustedAt": "2026-12-21T00:00:00Z", "workspacePath": "/abs", "unexpectedKey": True}),
    json.dumps({"trustedAt": 12345, "workspacePath": "/abs"}),
])
def test_unknown_marker_format_fails_closed(tmp_path: Path, payload: str):
    home = _make_home(tmp_path)
    repo = home / "src" / "my-repo"
    repo.mkdir()
    slug = ctrust.workspace_slug(repo.resolve())
    marker = home / ".cursor" / "projects" / slug / ".workspace-trusted"
    marker.parent.mkdir(parents=True)
    marker.write_text(payload, encoding="utf-8")

    with pytest.raises(ctrust.FormatError):
        ctrust.mark(repo, home=home)
    with pytest.raises(ctrust.FormatError):
        ctrust.check(repo, home=home)
    with pytest.raises(ctrust.FormatError):
        ctrust.list_trusted(home=home)
    # Must never overwrite the unknown marker
    assert marker.read_text(encoding="utf-8") == payload


def test_symlink_marker_and_slug_collision_fail_closed(tmp_path: Path):
    home = _make_home(tmp_path)
    repo_a = home / "src" / "foo_bar"
    repo_b = home / "src" / "foo-bar"
    repo_a.mkdir()
    repo_b.mkdir()

    # Mark repo_a first, then repo_b collides on slug -> fails closed
    assert ctrust.mark(repo_a, home=home)["action"] == "marked"
    with pytest.raises(ctrust.FormatError, match="slug collision"):
        ctrust.mark(repo_b, home=home)
    with pytest.raises(ctrust.FormatError, match="slug collision"):
        ctrust.check(repo_b, home=home)

    # Symlink marker fails closed
    repo_c = home / "src" / "sym-repo"
    repo_c.mkdir()
    real_target = tmp_path / "real.json"
    real_target.write_text(json.dumps({
        "trustedAt": "2026-12-21T00:00:00Z",
        "workspacePath": str(repo_c.resolve()),
    }), encoding="utf-8")
    sym_marker = home / ".cursor" / "projects" / ctrust.workspace_slug(repo_c.resolve()) / ".workspace-trusted"
    sym_marker.parent.mkdir(parents=True)
    sym_marker.symlink_to(real_target)
    with pytest.raises(ctrust.FormatError):
        ctrust.mark(repo_c, home=home)
    with pytest.raises(ctrust.FormatError):
        ctrust.check(repo_c, home=home)


# ---------------------------------------------------------------------------
# 4. Integration: ade-worker-run marks cwd ONLY for cursor
# ---------------------------------------------------------------------------

PASEO_STUB = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
data_path = Path(os.environ["FAKE_DATA"])
d = json.loads(data_path.read_text())
a = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(json.dumps({"argv": a}) + "\\n")
def save():
    data_path.write_text(json.dumps(d))
if a[:3] == ["provider", "ls", "--json"]:
    print(json.dumps(d.get("providers", [])))
elif a[:3] == ["workspace", "ls", "--json"]:
    print(json.dumps(d["workspaces"]))
elif a[:2] == ["workspace", "rename"]:
    for w in d["workspaces"]:
        if w["workspaceId"] == a[2]:
            w["name"] = a[3]
    save()
elif a[:2] == ["agent", "update"]:
    pass
elif a[:2] == ["agent", "inspect"]:
    print(json.dumps({"Id": a[2], "Cwd": d["inspect_cwd"]}))
elif a[0] == "run":
    if "--new-workspace" in a:
        d["workspaces"].append({"workspaceId": d["created_id"], "name": "master", "cwd": a[a.index("--cwd") + 1]})
        save()
    sys.stderr.write(d.get("run_err", ""))
    print(json.dumps(d["run_out"]))
elif a[0] == "ls":
    print("[]")
else:
    sys.exit(9)
"""


def _setup_worker_run_fixture(tmp_path: Path, *, repo_cwd: Path, paseo_config: dict | None = None):
    home = _make_home(tmp_path)
    paseo_home = home / ".paseo"
    paseo_home.mkdir(parents=True, exist_ok=True)
    if paseo_config is not None:
        (paseo_home / "config.json").write_text(json.dumps(paseo_config), encoding="utf-8")
    data_path = tmp_path / "data.json"
    calls_path = tmp_path / "calls.jsonl"
    data = {
        "workspaces": [],
        "created_id": "wks_cur01",
        "agents": [],
        "inspect_cwd": str(repo_cwd.resolve()),
        "run_out": {"agentId": AGENT, "status": "running"},
        "run_err": "Created workspace wks_cur01 - master (master)\n",
    }
    data_path.write_text(json.dumps(data), encoding="utf-8")
    stub_dir = tmp_path / "stub-bin"
    stub_dir.mkdir()
    stub = stub_dir / "paseo"
    stub.write_text(PASEO_STUB, encoding="utf-8")
    stub.chmod(0o755)
    env = {
        **os.environ,
        "HOME": str(home),
        "PATH": f"{stub_dir}{os.pathsep}{os.environ['PATH']}",
        "FAKE_DATA": str(data_path),
        "FAKE_CALLS": str(calls_path),
        "PASEO_HOME": str(paseo_home),
        "ADE_WORKER_RUN_STATE": str(tmp_path / "wr-state"),
        "ADE_STATE_DIR": str(tmp_path / "ade-state"),
        "AGENT_FOOTER_REPORT_DIR": str(tmp_path / "reports"),
        "ADE_SELF_SESSION_STATE": str(tmp_path / "self-session"),
        "PASEO_AGENT_ID": LEAD,
        "PASEO_AGENT_CWD": str(repo_cwd),
        "PASEO_WORKSPACE_ID": "wks_ambient",
    }
    env.pop("CURSOR_DATA_DIR", None)
    return home, env, calls_path


def test_worker_run_marks_cwd_only_for_cursor(tmp_path: Path):
    home = _make_home(tmp_path)
    repo = home / "src" / "owned-app"
    _init_git_repo(repo, origin_url="https://github.com/frdminc/owned-app.git")
    home, env, calls_path = _setup_worker_run_fixture(tmp_path, repo_cwd=repo)

    # Non-cursor provider (claude) must NOT create a cursor trust marker
    r_claude = subprocess.run(
        [
            sys.executable, str(BIN / "ade-worker-run"),
            "--lead", LEAD, "--slice", "s1", "--cwd", str(repo), "--no-footer",
            "--", "--provider", "claude/sonnet", "--no-wait", "do work",
        ],
        capture_output=True, text=True, env=env, cwd=tmp_path, check=False,
    )
    assert r_claude.returncode == 0, r_claude.stderr
    assert ctrust.check(repo, home=home)["trusted"] is False

    # Pi provider with cursor/* model must NOT create a native cursor trust marker
    r_pi = subprocess.run(
        [
            sys.executable, str(BIN / "ade-worker-run"),
            "--lead", LEAD, "--slice", "s2", "--cwd", str(repo), "--no-footer",
            "--", "--provider", "pi", "--model", "cursor/composer-2.5", "--no-wait", "do work",
        ],
        capture_output=True, text=True, env=env, cwd=tmp_path, check=False,
    )
    assert r_pi.returncode == 0, r_pi.stderr
    assert ctrust.check(repo, home=home)["trusted"] is False

    # Native cursor provider MUST mark cwd trusted before launch
    r_cursor = subprocess.run(
        [
            sys.executable, str(BIN / "ade-worker-run"),
            "--lead", LEAD, "--slice", "s3", "--cwd", str(repo), "--no-footer",
            "--", "--provider", "cursor/composer-2.5", "--no-wait", "do work",
        ],
        capture_output=True, text=True, env=env, cwd=tmp_path, check=False,
    )
    assert r_cursor.returncode == 0, r_cursor.stderr
    chk = ctrust.check(repo, home=home)
    assert chk["trusted"] is True and chk["via"] == "direct"
    assert calls_path.exists()


def test_worker_run_refuses_cursor_in_outside_dir_before_spawn(tmp_path: Path):
    outside = tmp_path / "not-under-src"
    outside.mkdir()
    _, env, calls_path = _setup_worker_run_fixture(tmp_path, repo_cwd=outside)

    r = subprocess.run(
        [
            sys.executable, str(BIN / "ade-worker-run"),
            "--lead", LEAD, "--slice", "s-bad", "--cwd", str(outside), "--no-footer",
            "--", "--provider", "cursor/default", "--no-wait", "do work",
        ],
        capture_output=True, text=True, env=env, cwd=tmp_path, check=False,
    )
    assert r.returncode != 0
    assert "refusing cursor launch" in r.stderr
    # Must fail before calling `paseo run`
    calls = [json.loads(ln)["argv"] for ln in calls_path.read_text().splitlines()] if calls_path.exists() else []
    assert not any(argv and argv[0] == "run" for argv in calls)


# ---------------------------------------------------------------------------
# 5. Integration: ade-new-worktree and ade_lead_of.launch_top_level_lead
# ---------------------------------------------------------------------------

def test_new_worktree_marks_owned_and_skips_third_party(tmp_path: Path):
    home = _make_home(tmp_path)
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "init", "-q", "-b", "main", str(seed)], check=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(seed), "config", "user.name", "Test"], check=True)
    (seed / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(seed), "commit", "-q", "-m", "init"], check=True)
    subprocess.run(["git", "-C", str(seed), "remote", "add", "origin", str(bare)], check=True)
    subprocess.run(["git", "-C", str(seed), "push", "-q", "origin", "main"], check=True)
    subprocess.run(["git", "--git-dir", str(bare), "symbolic-ref", "HEAD", "refs/heads/main"], check=True)

    clone = home / "src" / "sample"
    subprocess.run(["git", "clone", "-q", str(bare), str(clone)], check=True)

    fake_claims = tmp_path / "fake_claims.py"
    fake_claims.write_text("#!/usr/bin/env python3\nimport json\nprint(json.dumps({'id': 'clm-1'}))\n", encoding="utf-8")
    fake_claims.chmod(0o755)

    env = {**os.environ, "HOME": str(home), "PASEO_AGENT_ID": LEAD}
    env.pop("CURSOR_DATA_DIR", None)

    # Owned/local worktree under ~/src -> marked trusted
    r = subprocess.run(
        [
            sys.executable, str(BIN / "ade-new-worktree"),
            "--repo", str(clone), "--name", "feat1",
            "--root", str(home / "src"),
            "--claims-bin", str(fake_claims),
        ],
        capture_output=True, text=True, env=env, check=False,
    )
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["cursor_trust"]["action"] == "marked"
    wt = Path(out["path"])
    assert ctrust.check(wt, home=home)["trusted"] is True

    # Outside ~/src (--root tmp_path/other) -> skipped, worktree still succeeds
    other_root = tmp_path / "other-root"
    other_root.mkdir()
    r2 = subprocess.run(
        [
            sys.executable, str(BIN / "ade-new-worktree"),
            "--repo", str(clone), "--name", "feat2",
            "--root", str(other_root),
            "--claims-bin", str(fake_claims),
        ],
        capture_output=True, text=True, env=env, check=False,
    )
    assert r2.returncode == 0, r2.stderr
    out2 = json.loads(r2.stdout)
    assert out2["cursor_trust"]["action"] == "skipped"
    assert ctrust.check(Path(out2["path"]), home=home)["trusted"] is False


def test_lead_launch_marks_cursor_only_and_refuses_outside(tmp_path: Path):
    home = _make_home(tmp_path)
    repo = home / "src" / "djbclark-ade"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    env = {"HOME": str(home)}

    fake_proc = mock.Mock(returncode=0, stdout=json.dumps({"agentId": AGENT}), stderr="")
    runner = mock.Mock(return_value=fake_proc)

    # Non-cursor lead (hermes) does NOT mark
    aid = lead_of.launch_top_level_lead(
        "djbclark-ade", cwd=str(repo), flags=["--provider", "hermes/anthropic:claude-opus-5-5"],
        brief="hi", predecessor=None, env=env, runner=runner,
    )
    assert aid == AGENT
    assert ctrust.check(repo, home=home)["trusted"] is False

    # Local cursor lead marks cwd before running paseo
    aid2 = lead_of.launch_top_level_lead(
        "djbclark-ade", cwd=str(repo), flags=["--provider", "cursor/composer-2.5"],
        brief="hi", predecessor=None, env=env, runner=runner,
    )
    assert aid2 == AGENT
    assert ctrust.check(repo, home=home)["trusted"] is True

    # Local cursor lead outside allowed roots is refused before spawning paseo
    runner.reset_mock()
    with pytest.raises(lead_of.EnsureError, match="refusing cursor lead launch"):
        lead_of.launch_top_level_lead(
            "outside", cwd=str(outside), flags=["--provider", "cursor/default"],
            brief="hi", predecessor=None, env=env, runner=runner,
        )
    runner.assert_not_called()


# ---------------------------------------------------------------------------
# 6. Doctor check: flags --trust, detects marker drift, never prints values
# ---------------------------------------------------------------------------

def _write_paseo_config(home: Path, cfg: dict | str) -> Path:
    p = home / ".paseo" / "config.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(cfg, str):
        p.write_text(cfg, encoding="utf-8")
    else:
        p.write_text(json.dumps(cfg), encoding="utf-8")
    return p


def test_doctor_flags_trust_and_never_leaks_config_values(tmp_path: Path):
    home = _make_home(tmp_path)
    secret = "SUPER_SECRET_TOKEN_DO_NOT_PRINT_98765"
    _write_paseo_config(home, {
        "agents": {
            "providers": {
                "cursor": {
                    "command": ["cursor-agent", "--trust", "acp", f"--token={secret}"],
                    "env": {"CURSOR_API_KEY": secret},
                },
                "cursor-custom": {
                    "extends": "cursor",
                    "args": ["--trust=true"],
                    "env": {"OTHER_SECRET": secret},
                },
            },
        },
    })

    report = ctrust.check_paseo_cursor_config(home=home)
    assert report["status"] == "flagged"
    assert "agents.providers.cursor.command" in report["flagged_keys"]
    assert "agents.providers.cursor-custom.args" in report["flagged_keys"]
    serialized = json.dumps(report)
    assert secret not in serialized
    assert "cursor-agent" not in serialized

    # CLI exits 1 on flagged --trust and never leaks values
    r = _cli("doctor", "--home", str(home))
    assert r.returncode == 1
    assert "agents.providers.cursor.command" in r.stdout
    assert secret not in (r.stdout + r.stderr)
    assert "cursor-agent" not in (r.stdout + r.stderr)

    # ade_install.observe_cursor_trust returns error Observation (fails doctor)
    obs = ai.observe_cursor_trust(home=home)
    assert obs is not None
    assert obs.kind == "settings" and obs.id == "cursor-trust" and obs.status == "error"
    assert "agents.providers.cursor.command" in obs.detail
    assert secret not in obs.detail


def test_doctor_clean_when_trust_removed_and_catches_marker_drift(tmp_path: Path):
    home = _make_home(tmp_path)
    _write_paseo_config(home, {
        "agents": {
            "providers": {
                "cursor": {
                    "command": ["cursor-agent", "acp"],
                },
            },
        },
    })

    obs_ok = ai.observe_cursor_trust(home=home)
    assert obs_ok is not None and obs_ok.status == "ok"
    assert _cli("doctor", "--home", str(home)).returncode == 0

    # Corrupt .workspace-trusted marker causes doctor failure without leaking contents
    secret_junk = "NOT_VALID_JSON_SECRET_MARKER_VALUE_42"
    bad_marker = home / ".cursor" / "projects" / "home-u-src-app" / ".workspace-trusted"
    bad_marker.parent.mkdir(parents=True)
    bad_marker.write_text(secret_junk, encoding="utf-8")

    obs_drift = ai.observe_cursor_trust(home=home)
    assert obs_drift is not None and obs_drift.status == "error"
    assert "unknown/corrupt format" in obs_drift.detail
    assert secret_junk not in obs_drift.detail
    assert _cli("doctor", "--home", str(home)).returncode == 2


def test_doctor_malformed_paseo_config_fails_closed_without_leaking_values(tmp_path: Path):
    home = _make_home(tmp_path)
    secret = "MALFORMED_JSON_SECRET_777"
    _write_paseo_config(home, f'{{"apiKey": "{secret}", broken')
    obs = ai.observe_cursor_trust(home=home)
    assert obs is not None and obs.status == "error"
    assert secret not in obs.detail


def test_ade_install_doctor_integrates_cursor_trust_check(tmp_path: Path):
    home = _make_home(tmp_path)
    _write_paseo_config(home, {
        "agents": {
            "providers": {
                "cursor": {
                    "command": ["cursor-agent", "--trust", "acp"],
                },
            },
        },
    })
    catalog_root = tmp_path / "cat"
    (catalog_root / "config").mkdir(parents=True)
    (catalog_root / "config" / "install.schema.json").write_text(
        (ROOT / "config" / "install.schema.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (catalog_root / "config" / "install.toml").write_text(
        'schema_version = 1\n'
        '[[component]]\n'
        'id = "dummy"\n'
        'class = "optional"\n'
        'chosen = false\n'
        'summary = "dummy"\n'
        'probe = "true"\n'
        'install = "noop"\n',
        encoding="utf-8",
    )
    obs, rc = ai.doctor(
        ai.load_catalog(root=catalog_root),
        skip_jobs=True,
        skip_credential_bak=True,
        wiring_home=home,
    )
    assert rc == 1
    by_id = {o.id: o for o in obs if o.kind == "settings"}
    assert by_id["cursor-trust"].status == "error"
    assert "agents.providers.cursor.command" in by_id["cursor-trust"].detail

    # Clean config flips doctor back to ok / rc 0
    _write_paseo_config(home, {
        "agents": {
            "providers": {
                "cursor": {
                    "command": ["cursor-agent", "acp"],
                },
            },
        },
    })
    obs_ok, rc_ok = ai.doctor(
        ai.load_catalog(root=catalog_root),
        skip_jobs=True,
        skip_credential_bak=True,
        wiring_home=home,
    )
    assert rc_ok == 0
    by_id_ok = {o.id: o for o in obs_ok if o.kind == "settings"}
    assert by_id_ok["cursor-trust"].status == "ok"
