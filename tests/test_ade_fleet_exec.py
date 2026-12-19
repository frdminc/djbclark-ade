"""Tests for bin/ade_fleet_exec.py and bin/ade-fleet-exec (Phase 1B remote build executor)."""
from __future__ import annotations

import base64
import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_fleet_exec as afe  # noqa: E402


def _init_repo(path: Path) -> str:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(path), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test"], check=True)
    (path / "app.py").write_text("print('v1')\n", encoding="utf-8")
    (path / "keep.txt").write_text("base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(path), "add", "app.py", "keep.txt"], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", "init"], check=True)
    return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()


def test_screen_blocks_secret_staged_untracked_and_index_symlinks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)

    # Clean repo passes
    assert afe.screen_worktree_for_sync(repo)["ok"] is True

    # Untracked secret blocked (.npmrc, credentials.json)
    (repo / "credentials.json").write_text("{}", encoding="utf-8")
    res = afe.screen_worktree_for_sync(repo)
    assert res["ok"] is False and "secret_path" in res["reason"]
    (repo / "credentials.json").unlink()

    # Staged .env.local blocked even via git add -f
    (repo / ".env.local").write_text("SECRET=1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".env.local"], check=True)
    res2 = afe.screen_worktree_for_sync(repo)
    assert res2["ok"] is False and "secret_path" in res2["reason"]
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "-f", ".env.local"], check=True)

    # Tracked/staged mode 120000 escaping symlink blocked (HIGH-1)
    outside = tmp_path / "outside-secret.txt"
    outside.write_text("top-secret", encoding="utf-8")
    os.symlink(str(outside), repo / "innocent.pub")
    subprocess.run(["git", "-C", str(repo), "add", "innocent.pub"], check=True)
    res3 = afe.screen_worktree_for_sync(repo)
    assert res3["ok"] is False and "symlink" in res3["reason"]
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "-f", "innocent.pub"], check=True)

    # File size cap enforced
    (repo / "big.bin").write_bytes(b"x" * 2048)
    res4 = afe.screen_worktree_for_sync(repo, max_file_bytes=1024)
    assert res4["ok"] is False and "file_too_large" in res4["reason"]


def test_index_faithful_two_patch_sync_preserves_staged_unstaged_untracked_and_venv(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "src-repo"
    base_sha = _init_repo(repo)

    # Create unpushed commit
    (repo / "keep.txt").write_text("commit2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-am", "c2"], check=True)
    head_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()

    # Staged change + unstaged change + executable untracked file
    (repo / "app.py").write_text("print('staged')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
    (repo / "app.py").write_text("print('unstaged')\n", encoding="utf-8")
    helper = repo / "run_check.sh"
    helper.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    os.chmod(helper, 0o755)

    screen = afe.screen_worktree_for_sync(repo)
    assert screen["ok"] is True
    assert screen["staged"] == ["app.py"]
    assert screen["unstaged"] == ["app.py"]
    assert screen["untracked"] == ["run_check.sh"]

    bundle = subprocess.run(["git", "-C", str(repo), "bundle", "create", "-", "HEAD"], capture_output=True, check=True).stdout
    staged_patch = subprocess.run(["git", "-C", str(repo), "diff", "--binary", "--cached", "HEAD"], capture_output=True, check=True).stdout
    unstaged_patch = subprocess.run(["git", "-C", str(repo), "diff", "--binary"], capture_output=True, check=True).stdout
    untracked_tar = afe.build_untracked_tar_bytes(repo, screen["untracked"])

    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(tmp_path / "cache"))
    shadow = afe.resolve_shadow_dir("bigmac", "demo", "abcdef123456")

    # Pre-seed a per-shadow .venv marker and verify sync preserves it (HIGH-6)
    (shadow / ".venv").mkdir(parents=True)
    (shadow / ".venv" / "marker").write_text("keep-me", encoding="utf-8")

    afe.sync_shadow_worktree(
        shadow,
        head_sha=head_sha,
        bundle_bytes=bundle,
        staged_patch=staged_patch,
        unstaged_patch=unstaged_patch,
        untracked_tar=untracked_tar,
    )
    assert (shadow / ".venv" / "marker").read_text(encoding="utf-8") == "keep-me"
    assert (shadow / "keep.txt").read_text(encoding="utf-8") == "commit2\n"
    # Verify index holds staged content while working tree holds unstaged content!
    idx_txt = subprocess.run(["git", "-C", str(shadow), "show", ":app.py"], capture_output=True, text=True, check=True).stdout
    assert idx_txt == "print('staged')\n"
    assert (shadow / "app.py").read_text(encoding="utf-8") == "print('unstaged')\n"
    assert (shadow / "run_check.sh").exists()
    assert (os.stat(shadow / "run_check.sh").st_mode & 0o777) == 0o700
    assert base_sha != head_sha


def test_build_exec_env_anti_recursion_and_secret_filter(tmp_path: Path) -> None:
    shadow = tmp_path / "shadow"
    (shadow / ".venv" / "bin").mkdir(parents=True)
    env = afe.build_exec_env(
        shadow,
        {
            "CI": "1",
            "PYTEST_ADDOPTS": "-q",
            "ANTHROPIC_API_KEY": "sk-never",
            "BG_FLEET_OFFLOAD": "1",
            "RANDOM_VAR": "drop",
        },
        exec_path="/custom/bin:/usr/bin",
    )
    assert env["BG_FLEET_OFFLOAD"] == "0"
    assert env["ADE_FLEET_NO_RECURSION"] == "1"
    assert env["CI"] == "1"
    assert env["PYTEST_ADDOPTS"] == "-q"
    assert "ANTHROPIC_API_KEY" not in env
    assert "RANDOM_VAR" not in env
    assert env["PATH"].startswith(f"{shadow / '.venv' / 'bin'}:/custom/bin:/usr/bin")


def test_ndjson_heartbeat_exec_and_eof_pgid_kill(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head_sha = _init_repo(repo)
    bundle = subprocess.run(["git", "-C", str(repo), "bundle", "create", "-", "HEAD"], capture_output=True, check=True).stdout
    cache = tmp_path / "cache"
    env = {**os.environ, "ADE_FLEET_BUILD_CACHE": str(cache)}

    # 1. Normal completion with open stdin pipe
    req_ok = {
        "caller_host": "bigmac",
        "repo_slug": "demo",
        "wt_hash": "111122223333",
        "head_sha": head_sha,
        "bundle_b64": base64.b64encode(bundle).decode("ascii"),
        "argv": [sys.executable, "-c", "import os; print('OFFLOAD=' + os.environ['BG_FLEET_OFFLOAD'])"],
        "use_bgrun": False,
        "use_caffeinate": False,
        "lease_timeout_s": 10,
    }
    p = subprocess.Popen(
        [sys.executable, str(BIN / "ade-fleet-exec")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert p.stdin is not None
    p.stdin.write(json.dumps(req_ok) + "\n")
    p.stdin.flush()
    out, err = p.communicate(timeout=15) if False else (None, None)
    # Wait for child to finish while stdin remains open
    deadline = time.monotonic() + 10
    while p.poll() is None and time.monotonic() < deadline:
        p.stdin.write('{"op":"ping"}\n')
        p.stdin.flush()
        time.sleep(0.1)
    p.stdin.close()
    assert p.wait(timeout=5) == 0
    assert "OFFLOAD=0" in p.stdout.read()

    # 2. Stdin EOF terminates long-running remote build immediately (rc=143)
    req_sleep = {
        "caller_host": "bigmac",
        "repo_slug": "demo",
        "wt_hash": "111122224444",
        "head_sha": head_sha,
        "bundle_b64": base64.b64encode(bundle).decode("ascii"),
        "argv": [sys.executable, "-c", "import time; time.sleep(60)"],
        "use_bgrun": False,
        "use_caffeinate": False,
        "lease_timeout_s": 10,
    }
    p2 = subprocess.Popen(
        [sys.executable, str(BIN / "ade-fleet-exec")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert p2.stdin is not None
    p2.stdin.write(json.dumps(req_sleep) + "\n")
    p2.stdin.flush()
    time.sleep(0.4)
    p2.stdin.close()
    rc2 = p2.wait(timeout=10)
    assert rc2 == 143


def test_shadow_flock_nonblocking_returns_75(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    head_sha = _init_repo(repo)
    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))
    shadow = afe.resolve_shadow_dir("bigmac", "demo", "aaaa1111bbbb")
    lock_path = shadow.parent / f"{shadow.name}.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        req = {
            "caller_host": "bigmac",
            "repo_slug": "demo",
            "wt_hash": "aaaa1111bbbb",
            "head_sha": head_sha,
            "argv": [sys.executable, "-c", "print(1)"],
            "use_bgrun": False,
            "use_caffeinate": False,
        }
        p = subprocess.run(
            [sys.executable, str(BIN / "ade-fleet-exec")],
            input=json.dumps(req) + "\n",
            capture_output=True,
            text=True,
            env={**os.environ, "ADE_FLEET_BUILD_CACHE": str(cache)},
            timeout=15,
            check=False,
        )
        assert p.returncode == 75
        assert "shadow_busy" in p.stderr


def test_screen_allows_regular_env_example_and_blocks_deleted_unpushed_secret(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    base_sha = _init_repo(repo)

    # Regular .env.example is allowed
    (repo / ".env.example").write_text("FOO=bar\n", encoding="utf-8")
    res = afe.screen_worktree_for_sync(repo)
    assert res["ok"] is True
    assert ".env.example" in res["untracked"]
    (repo / ".env.example").unlink()

    # Symlink named .env.example pointing to .env is STILL rejected
    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    os.symlink(".env", repo / ".env.example")
    res_sym = afe.screen_worktree_for_sync(repo)
    assert res_sym["ok"] is False
    (repo / ".env.example").unlink()
    (repo / ".env").unlink()

    # Unpushed commit that adds a secret key and a subsequent commit that deletes it MUST be rejected by screen_unpushed_commits!
    (repo / "temp.key").write_text("PRIVATE\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "temp.key"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "oops key"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "rm", "temp.key"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "rm key"], check=True, capture_output=True)

    # Working tree is clean now, but unpushed history still holds temp.key!
    assert afe.screen_worktree_for_sync(repo)["ok"] is True
    hist = afe.screen_unpushed_commits(repo, base_sha)
    assert hist["ok"] is False
    assert "unpushed_secret_path" in hist["reason"]


def test_dotfile_tar_extraction_and_staged_blob_size_cap_and_submodules(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)

    # 1. Leading dot files (.env.example, .config/build.json) MUST keep their leading dot on extraction!
    (repo / ".env.example").write_text("SAMPLE=1\n", encoding="utf-8")
    (repo / ".config").mkdir()
    (repo / ".config" / "build.json").write_text("{}\n", encoding="utf-8")
    tar_bytes = afe.build_untracked_tar_bytes(repo, [".env.example", ".config/build.json"])
    dest = tmp_path / "extracted"
    dest.mkdir()
    names = afe.extract_safe_untracked_tar(dest, tar_bytes)
    assert sorted(names) == [".config/build.json", ".env.example"]
    assert (dest / ".env.example").exists() and not (dest / "env.example").exists()
    assert (dest / ".config" / "build.json").exists() and not (dest / "config" / "build.json").exists()

    # 2. Staged large blob then deleted in working tree MUST still trip max_file_bytes!
    big = repo / "big.bin"
    big.write_bytes(b"x" * 2048)
    subprocess.run(["git", "-C", str(repo), "add", "big.bin"], check=True)
    big.unlink()
    res_big = afe.screen_worktree_for_sync(repo, max_file_bytes=512)
    assert res_big["ok"] is False
    assert "staged_file_too_large" in res_big["reason"]
    subprocess.run(["git", "-C", str(repo), "reset", "-q", "HEAD", "big.bin"], check=True)

    # 3. Clean submodule gitlink (mode 160000) is rejected in Phase 1 so build falls back locally.
    sub = tmp_path / "sub"
    sub_sha = _init_repo(sub)
    subprocess.run(
        ["git", "-C", str(repo), "update-index", "--add", "--cacheinfo", f"160000,{sub_sha},vendor/sub"],
        check=True,
    )
    res_sub = afe.screen_worktree_for_sync(repo)
    assert res_sub["ok"] is False
    assert "submodule_unsupported" in res_sub["reason"]


def test_sync_shadow_refuses_unsafe_origin_and_post_apply_escaping_symlinks(tmp_path: Path, monkeypatch) -> None:
    """CRITICAL-1 / HIGH-1 hardening: validate origin_url (no option/file:// injection) and screen post-apply symlinks."""
    import pytest

    repo = tmp_path / "repo"
    head_sha = _init_repo(repo)
    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))

    # 1. Option-shaped, file://, and untrusted origin_url values MUST be refused before git clone!
    shadow = afe.resolve_shadow_dir("bigmac", "demo", "12345678abcd")
    for bad_origin, code in [
        ("--upload-pack=touch /tmp/pwn", "UNSAFE_ORIGIN"),
        ("file:///etc/passwd", "UNSAFE_ORIGIN"),
        ("/tmp/local-repo", "UNSAFE_ORIGIN"),
        ("https://github.com/attacker/evil.git", "UNTRUSTED_ORIGIN"),
    ]:
        with pytest.raises(afe.FleetExecError) as ei:
            afe.sync_shadow_worktree(shadow, head_sha=head_sha, origin_url=bad_origin)
        assert ei.value.code == code
        assert ei.value.exit_code == afe.EX_SECURITY

    # 2. Crafted unstaged patch planting an escaping symlink MUST be rejected post-apply!
    bundle = subprocess.run(["git", "-C", str(repo), "bundle", "create", "-", "HEAD"], capture_output=True, check=True).stdout
    os.symlink("/etc/passwd", repo / "escape.txt")
    subprocess.run(["git", "-C", str(repo), "add", "escape.txt"], check=True)
    evil_staged = subprocess.run(["git", "-C", str(repo), "diff", "--binary", "--cached", "HEAD"], capture_output=True, check=True).stdout
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "-f", "escape.txt"], check=True)

    shadow2 = afe.resolve_shadow_dir("bigmac", "demo", "fedcba987654")
    with pytest.raises(afe.FleetExecError) as ei2:
        afe.sync_shadow_worktree(shadow2, head_sha=head_sha, bundle_bytes=bundle, staged_patch=evil_staged)
    assert ei2.value.code == "UNSAFE_SYMLINK"
    assert ei2.value.exit_code == afe.EX_SECURITY
    assert not (shadow2 / "escape.txt").exists()

    # 3. Relative escaping symlink into .git/hooks via unstaged patch MUST be rejected!
    evil_git_link = repo / "hook-link"
    os.symlink(".git/hooks/pre-commit", evil_git_link)
    subprocess.run(["git", "-C", str(repo), "add", "hook-link"], check=True)
    evil_git_patch = subprocess.run(["git", "-C", str(repo), "diff", "--binary", "--cached", "HEAD"], capture_output=True, check=True).stdout
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "-f", "hook-link"], check=True)

    with pytest.raises(afe.FleetExecError) as ei3:
        afe.sync_shadow_worktree(shadow2, head_sha=head_sha, bundle_bytes=bundle, unstaged_patch=evil_git_patch)
    assert ei3.value.code == "UNSAFE_SYMLINK"
    assert ei3.value.exit_code == afe.EX_SECURITY
    assert not (shadow2 / "hook-link").exists()

    # 4. Escaping directory symlink named after a preserved env dir (.venv -> outside dir) via unstaged patch MUST be rejected BEFORE apply!
    outside_venv = tmp_path / "outside-venv"
    (outside_venv / "bin").mkdir(parents=True)
    os.symlink(str(outside_venv), repo / ".venv")
    subprocess.run(["git", "-C", str(repo), "add", ".venv"], check=True)
    evil_venv_patch = subprocess.run(["git", "-C", str(repo), "diff", "--binary", "--cached", "HEAD"], capture_output=True, check=True).stdout
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "-f", ".venv"], check=True)

    with pytest.raises(afe.FleetExecError) as ei4:
        afe.sync_shadow_worktree(shadow2, head_sha=head_sha, bundle_bytes=bundle, unstaged_patch=evil_venv_patch)
    assert ei4.value.code == "UNSAFE_PATCH_PATH"
    assert ei4.value.exit_code == afe.EX_SECURITY
    assert not (shadow2 / ".venv").is_symlink()

    # 5. Unstaged patch planting a symlink INSIDE a real preserved .venv/bin directory MUST be rejected before apply, preserving real .venv!
    (shadow2 / ".venv" / "bin").mkdir(parents=True, exist_ok=True)
    (shadow2 / ".venv" / "bin" / "keep-tool").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / ".venv" / "bin").mkdir(parents=True, exist_ok=True)
    os.symlink("/etc/passwd", repo / ".venv" / "bin" / "leak")
    subprocess.run(["git", "-C", str(repo), "add", "-f", ".venv/bin/leak"], check=True)
    evil_nested_venv = subprocess.run(["git", "-C", str(repo), "diff", "--binary", "--cached", "HEAD"], capture_output=True, check=True).stdout
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "-f", ".venv/bin/leak"], check=True)
    with pytest.raises(afe.FleetExecError) as ei5:
        afe.sync_shadow_worktree(shadow2, head_sha=head_sha, bundle_bytes=bundle, unstaged_patch=evil_nested_venv)
    assert ei5.value.code == "UNSAFE_PATCH_PATH"
    assert ei5.value.exit_code == afe.EX_SECURITY
    assert not (shadow2 / ".venv" / "bin" / "leak").exists()
    assert (shadow2 / ".venv" / "bin" / "keep-tool").is_file()

    # 6. Staged escaping symlink shadowed by a safe unstaged working-tree symlink MUST still be rejected via index blob inspection!
    os.symlink("/etc/passwd", repo / "shadowed")
    subprocess.run(["git", "-C", str(repo), "add", "shadowed"], check=True)
    staged_unsafe = subprocess.run(["git", "-C", str(repo), "diff", "--binary", "--cached", "HEAD"], capture_output=True, check=True).stdout
    (repo / "shadowed").unlink()
    os.symlink("hello.txt", repo / "shadowed")
    unstaged_safe = subprocess.run(["git", "-C", str(repo), "diff", "--binary"], capture_output=True, check=True).stdout
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "-f", "shadowed"], check=True)
    with pytest.raises(afe.FleetExecError) as ei6:
        afe.sync_shadow_worktree(
            shadow2,
            head_sha=head_sha,
            bundle_bytes=bundle,
            staged_patch=staged_unsafe,
            unstaged_patch=unstaged_safe,
        )
    assert ei6.value.code == "UNSAFE_SYMLINK"
    assert ei6.value.exit_code == afe.EX_SECURITY
    assert not (shadow2 / "shadowed").exists()

    # 7. build_exec_env() itself refuses to prepend a symlinked .venv/bin onto PATH.
    import shutil
    shutil.rmtree(shadow2 / ".venv", ignore_errors=True)
    os.symlink(str(outside_venv), shadow2 / ".venv")
    try:
        env_out = afe.build_exec_env(shadow2, None)
        assert str(shadow2 / ".venv" / "bin") not in env_out["PATH"].split(":")
    finally:
        (shadow2 / ".venv").unlink(missing_ok=True)


def test_shadow_lock_fd_handoff_and_file_payloads(tmp_path: Path, monkeypatch) -> None:
    """Phase 2C (--shadow-lock-fd + *_file): dispatcher holds flock across download and hands FD to ade-fleet-exec without self-conflict."""
    import fcntl

    repo = tmp_path / "repo"
    head_sha = _init_repo(repo)
    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))
    bundle = subprocess.run(["git", "-C", str(repo), "bundle", "create", "-", "HEAD"], capture_output=True, check=True).stdout
    shadow = afe.resolve_shadow_dir("vps-hub", "demo", "11223344aabb")
    lock_path = shadow.parent / f"{shadow.name}.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = shadow.parent / f"{shadow.name}.tmp-run1"
    tmp_dir.mkdir(parents=True, mode=0o700)
    bundle_file = tmp_dir / "bundle.bin"
    bundle_file.write_bytes(bundle)

    # Parent holds exclusive flock on shadow.lock and hands inherited FD via --shadow-lock-fd!
    with open(lock_path, "a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        req = {
            "caller_host": "vps-hub",
            "repo_slug": "demo",
            "wt_hash": "11223344aabb",
            "head_sha": head_sha,
            "bundle_file": str(bundle_file),
            "argv": [sys.executable, "-c", "print('handoff-ok')"],
            "use_bgrun": False,
            "use_caffeinate": False,
        }
        proc = subprocess.Popen(
            [sys.executable, str(BIN / "ade-fleet-exec"), "--shadow-lock-fd", str(fh.fileno())],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=(fh.fileno(),),
            env={**os.environ, "ADE_FLEET_BUILD_CACHE": str(cache)},
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        rc = proc.wait(timeout=15)
        out_txt = proc.stdout.read()
        err_txt = proc.stderr.read()
        proc.stdin.close()
        assert rc == 0, err_txt
        assert "handoff-ok" in out_txt

        # Passing a mismatched FD pointing at a different file MUST fail EX_SECURITY!
        other = tmp_path / "other.lock"
        other.write_text("", encoding="utf-8")
        with open(other, "a+") as bad_fh:
            p_bad = subprocess.run(
                [sys.executable, str(BIN / "ade-fleet-exec"), "--shadow-lock-fd", str(bad_fh.fileno())],
                input=json.dumps(req) + "\n",
                capture_output=True,
                text=True,
                pass_fds=(bad_fh.fileno(),),
                env={**os.environ, "ADE_FLEET_BUILD_CACHE": str(cache)},
                timeout=15,
                check=False,
            )
            assert p_bad.returncode == afe.EX_SECURITY
            assert "does not match shadow lock file" in p_bad.stderr





@pytest.mark.parametrize(
    ("argv", "repo_cfg", "expected"),
    [
        (["cargo", "build", "--release"], {}, "heavy"),
        (["./gradlew"], {}, "heavy"),
        (["cargo", "buildah"], {}, "normal"),
        (["cargo", "metadata"], {}, "normal"),
        (["just", "package", "all"], {"heavy_commands": ["just package *"]}, "heavy"),
        (["cargo", "test"], {"heavy_commands": ["just package *"]}, "heavy"),
        (["make"], {"memory_class": "heavy"}, "heavy"),
        (["docker", "run", "ubuntu"], {}, "heavy"),
        (["docker", "compose", "up", "-d"], {}, "heavy"),
        (["docker", "buildx", "build", "."], {}, "heavy"),
        (["docker", "compose", "upstream"], {}, "normal"),
        (["kiri", "k8s", "start"], {}, "heavy"),
        (["kiri", "machine", "create", "work"], {}, "heavy"),
        (["podman", "run", "alpine"], {}, "heavy"),
        (["podman", "machine", "start"], {}, "heavy"),
        (["container", "run", "alpine"], {}, "heavy"),
        (["container", "list"], {}, "normal"),
        (["tart", "run", "work"], {}, "heavy"),
        (["orchard", "run", "work"], {}, "heavy"),
        (["open", "-a", "Try Omarchy"], {}, "heavy"),
        (["qemu-system-aarch64", "-m", "2048"], {}, "heavy"),
    ],
)
def test_classify_command_memory(argv, repo_cfg, expected):
    from ade_fleet_config import load_fleet_config

    config = load_fleet_config(root=BIN.parent, include_overlay=False)
    assert afe.classify_command_memory(argv, repo_cfg, config.heavy_commands) == expected
