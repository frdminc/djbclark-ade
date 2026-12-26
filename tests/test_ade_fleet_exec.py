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


def _make_base_request(head_sha: str, **overrides) -> dict:
    req = {
        "caller_host": "bigmac",
        "repo_slug": "demo",
        "wt_hash": "deadbeef1234",
        "head_sha": head_sha,
        "argv": [sys.executable, "-c", "print('ok')"],
        "use_bgrun": False,
        "use_caffeinate": False,
    }
    req.update(overrides)
    return req


def test_safe_home_and_expand_user_path_reject_bad_values_without_pwd(tmp_path: Path, monkeypatch) -> None:
    import io
    import pwd

    def _forbid_pwd(*_args, **_kwargs):
        raise AssertionError("pwd fallback must not be called")

    monkeypatch.setattr(pwd, "getpwuid", _forbid_pwd)
    monkeypatch.setattr(pwd, "getpwnam", _forbid_pwd)
    monkeypatch.delenv("ADE_FLEET_BUILD_CACHE", raising=False)
    monkeypatch.delenv("ADE_FLEET_OVERLAY", raising=False)
    monkeypatch.delenv("ADE_FLEET_EXEC_PATH", raising=False)

    bad_homes = [
        None,
        "",
        "   ",
        " /abs/home",
        "/abs/home ",
        "relative/home",
        "/abs/home\n",
        "/abs/home\x00x",
        "/abs/home\u202ex",
        "/abs/home\ud800",
    ]
    base_env = {k: v for k, v in os.environ.items() if k not in ("HOME", "ADE_FLEET_BUILD_CACHE", "ADE_FLEET_OVERLAY", "ADE_FLEET_EXEC_PATH")}
    for bad in bad_homes:
        fake_env = dict(base_env)
        if bad is not None:
            fake_env["HOME"] = bad
        monkeypatch.setattr(os, "environ", fake_env)
        with pytest.raises(afe.FleetExecError) as ei1:
            afe.shadow_base_dir()
        assert ei1.value.code == "INVALID_HOME"
        with pytest.raises(afe.FleetExecError) as ei2:
            afe.build_exec_env(tmp_path, None)
        assert ei2.value.code == "INVALID_HOME"
        with pytest.raises(afe.FleetExecError) as ei3:
            afe._resolve_host_exec_path()
        assert ei3.value.code == "INVALID_HOME"
        with pytest.raises(afe.FleetExecError) as ei4:
            afe.run_leased_command(
                [sys.executable, "-c", "pass"],
                cwd=tmp_path,
                env={},
                heartbeat_stream=io.StringIO(""),
                use_bgrun=True,
                bgrun_bin=None,
            )
        assert ei4.value.code == "INVALID_HOME"

    monkeypatch.undo()
    monkeypatch.setattr(pwd, "getpwuid", _forbid_pwd)
    monkeypatch.setattr(pwd, "getpwnam", _forbid_pwd)

    valid_home = tmp_path / "safe-home"
    valid_home.mkdir()
    monkeypatch.setenv("HOME", str(valid_home))
    assert afe._expand_user_path("~") == valid_home
    assert afe._expand_user_path("~/cache") == valid_home / "cache"
    for bad_path in ["", "  ", f" {valid_home}", "~other/dir", "~//etc/passwd", "rel/path", f"{valid_home}\u202e", f"{valid_home}\x00"]:
        with pytest.raises(afe.FleetExecError) as ei_p:
            afe._expand_user_path(bad_path, label="test")
        assert ei_p.value.code == "INVALID_PATH"


def test_handle_exec_stream_rejects_symlink_and_fifo_lockfile(tmp_path: Path, monkeypatch, capsys) -> None:
    import io

    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))
    shadow = afe.resolve_shadow_dir("bigmac", "demo", "deadbeef1234")
    lock_path = shadow.parent / f"{shadow.name}.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    req_line = json.dumps(_make_base_request("a" * 40)) + "\n"

    # Symlink lockfile refused with EX_SECURITY
    target = tmp_path / "lock-target"
    target.write_text("", encoding="utf-8")
    os.symlink(str(target), lock_path)
    rc_sym = afe.handle_exec_stream(io.StringIO(req_line))
    assert rc_sym == afe.EX_SECURITY
    assert "UNSAFE_LOCK" in capsys.readouterr().err
    lock_path.unlink()

    # FIFO lockfile refused with EX_SECURITY without blocking
    os.mkfifo(lock_path)
    rc_fifo = afe.handle_exec_stream(io.StringIO(req_line))
    assert rc_fifo == afe.EX_SECURITY
    assert "UNSAFE_LOCK" in capsys.readouterr().err
    lock_path.unlink()

    # Symlinked lock parent directory refused with EX_SECURITY
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    shadow.parent.rmdir()
    os.symlink(str(real_parent), shadow.parent)
    rc_dir = afe.handle_exec_stream(io.StringIO(req_line))
    assert rc_dir == afe.EX_SECURITY
    shadow.parent.unlink()


def test_handle_exec_stream_strict_json_and_lease_timeout_validation(tmp_path: Path, monkeypatch, capsys) -> None:
    import io

    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))
    sha = "a" * 40

    bad_json_lines = [
        '{"caller_host":"bigmac","caller_host":"dup","repo_slug":"demo","wt_hash":"deadbeef1234","head_sha":"' + sha + '","argv":["x"]}\n',
        '{"caller_host":"bigmac","repo_slug":"demo","wt_hash":"deadbeef1234","head_sha":"' + sha + '","argv":["x"],"lease_timeout_s":1e999}\n',
        '{"caller_host":"bigmac","repo_slug":"demo","wt_hash":"deadbeef1234","head_sha":"' + sha + '","argv":["x"],"lease_timeout_s":NaN}\n',
        '{"caller_host":"bigmac","repo_slug":"demo","wt_hash":"deadbeef1234","head_sha":"' + sha + '","argv":["x"],"lease_timeout_s":Infinity}\n',
        '["not","a","dict"]\n',
        f'{{"caller_host":"bigmac","repo_slug":"demo","wt_hash":"deadbeef1234","head_sha":"{sha}","argv":["x"],"lease_timeout_s":{10**400}}}\n',
    ]
    for line in bad_json_lines:
        assert afe.handle_exec_stream(io.StringIO(line)) == 2
        capsys.readouterr()

    # Mocked RecursionError in json.loads is converted cleanly to exit code 2
    orig_loads = json.loads

    def _boom_loads(*_args, **_kwargs):
        raise RecursionError("too deep")

    monkeypatch.setattr(json, "loads", _boom_loads)
    assert afe.handle_exec_stream(io.StringIO('{"a":1}\n')) == 2
    assert "nesting" in capsys.readouterr().err
    monkeypatch.setattr(json, "loads", orig_loads)

    # UTF-8 cap enforced in _loads_strict_json
    with pytest.raises(ValueError, match="exceeds"):
        afe._loads_strict_json("é" * 10, max_bytes=15)

    # Invalid lease_timeout_s values rejected
    for bad_timeout in [True, False, "10", None, 0, 0.0, -5, 86400.1, 90000]:
        line = json.dumps(_make_base_request(sha, lease_timeout_s=bad_timeout)) + "\n"
        assert afe.handle_exec_stream(io.StringIO(line)) == 2
        capsys.readouterr()

    for direct_bad in [True, False, float("nan"), float("inf"), float("-inf"), 10**400, 0, -1, 86400.1]:
        with pytest.raises(afe.FleetExecError) as ei:
            afe._validate_timeout(direct_bad, name="lease_timeout_s")
        assert ei.value.exit_code == 2


def test_regular_file_guards_for_untracked_manifest_overlay_and_tar(tmp_path: Path, monkeypatch) -> None:
    import io
    import tarfile

    repo = tmp_path / "repo"
    head_sha = _init_repo(repo)
    secret_target = tmp_path / "outside.txt"
    secret_target.write_text("secret", encoding="utf-8")

    # build_untracked_tar_bytes refuses symlink and FIFO
    os.symlink(str(secret_target), repo / "sym.txt")
    with pytest.raises(afe.FleetExecError) as ei_sym:
        afe.build_untracked_tar_bytes(repo, ["sym.txt"])
    assert ei_sym.value.code == "UNSAFE_FILE"
    (repo / "sym.txt").unlink()

    os.mkfifo(repo / "pipe.txt")
    with pytest.raises(afe.FleetExecError) as ei_fifo:
        afe.build_untracked_tar_bytes(repo, ["pipe.txt"])
    assert ei_fifo.value.code == "UNSAFE_FILE"
    (repo / "pipe.txt").unlink()

    # build_untracked_tar_bytes enforces byte cap
    (repo / "big.txt").write_bytes(b"a" * 128)
    with pytest.raises(afe.FleetExecError) as ei_big:
        afe.build_untracked_tar_bytes(repo, ["big.txt"], max_file_bytes=64)
    assert ei_big.value.code == "FILE_TOO_LARGE"
    (repo / "big.txt").unlink()

    # extract_safe_untracked_tar refuses symlink entry, symlink parent, symlink target, and oversized member/total
    dest = tmp_path / "dest"
    dest.mkdir()

    def _make_tar(entries: list[tuple[str, int, bytes]]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, kind, payload in entries:
                ti = tarfile.TarInfo(name=name)
                if kind == tarfile.SYMTYPE:
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = payload.decode("utf-8")
                    tf.addfile(ti)
                else:
                    ti.size = len(payload)
                    ti.mode = 0o600
                    tf.addfile(ti, io.BytesIO(payload))
        return buf.getvalue()

    with pytest.raises(afe.FleetExecError) as ei_tsym:
        afe.extract_safe_untracked_tar(dest, _make_tar([("link", tarfile.SYMTYPE, b"outside")]))
    assert ei_tsym.value.code == "UNSAFE_TAR"

    outside_dir = tmp_path / "out-dir"
    outside_dir.mkdir()
    os.symlink(str(outside_dir), dest / "sub")
    with pytest.raises(afe.FleetExecError) as ei_tp:
        afe.extract_safe_untracked_tar(dest, _make_tar([("sub/file.txt", tarfile.REGTYPE, b"hi")]))
    assert ei_tp.value.code == "UNSAFE_TAR"
    (dest / "sub").unlink()

    os.symlink(str(secret_target), dest / "existing.txt")
    with pytest.raises(afe.FleetExecError) as ei_td:
        afe.extract_safe_untracked_tar(dest, _make_tar([("existing.txt", tarfile.REGTYPE, b"hi")]))
    assert ei_td.value.code == "UNSAFE_TAR"
    (dest / "existing.txt").unlink()

    with pytest.raises(afe.FleetExecError) as ei_tbig:
        afe.extract_safe_untracked_tar(dest, _make_tar([("big.txt", tarfile.REGTYPE, b"z" * 128)]), max_file_bytes=64)
    assert ei_tbig.value.code == "TAR_TOO_LARGE"

    with pytest.raises(afe.FleetExecError) as ei_ttot:
        afe.extract_safe_untracked_tar(
            dest,
            _make_tar([("a.txt", tarfile.REGTYPE, b"a" * 40), ("b.txt", tarfile.REGTYPE, b"b" * 40)]),
            max_file_bytes=64,
            max_total_bytes=60,
        )
    assert ei_ttot.value.code == "TAR_TOO_LARGE"

    # sync_shadow_worktree refuses symlink and FIFO manifest, and atomically writes mode 0600 on normal sync
    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))
    bundle = subprocess.run(["git", "-C", str(repo), "bundle", "create", "-", "HEAD"], capture_output=True, check=True).stdout
    shadow = afe.resolve_shadow_dir("bigmac", "demo", "cafe00001111")
    afe.sync_shadow_worktree(shadow, head_sha=head_sha, bundle_bytes=bundle)
    manifest = shadow / ".git" / "ade-synced-untracked.json"
    assert (os.stat(manifest).st_mode & 0o777) == 0o600
    assert json.loads(manifest.read_text(encoding="utf-8")) == []

    manifest.unlink()
    os.symlink(str(secret_target), manifest)
    with pytest.raises(afe.FleetExecError) as ei_msym:
        afe.sync_shadow_worktree(shadow, head_sha=head_sha, bundle_bytes=bundle)
    assert ei_msym.value.code == "UNSAFE_MANIFEST"
    manifest.unlink()

    os.mkfifo(manifest)
    with pytest.raises(afe.FleetExecError) as ei_mfifo:
        afe.sync_shadow_worktree(shadow, head_sha=head_sha, bundle_bytes=bundle)
    assert ei_mfifo.value.code == "UNSAFE_MANIFEST"
    manifest.unlink()

    # _resolve_host_exec_path refuses symlink and FIFO overlay TOML, and handles RecursionError
    monkeypatch.delenv("ADE_FLEET_EXEC_PATH", raising=False)
    ov_link = tmp_path / "ov-link.toml"
    os.symlink(str(secret_target), ov_link)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(ov_link))
    with pytest.raises(afe.FleetExecError) as ei_osym:
        afe._resolve_host_exec_path()
    assert ei_osym.value.code == "UNSAFE_OVERLAY"

    ov_fifo = tmp_path / "ov-fifo.toml"
    os.mkfifo(ov_fifo)
    monkeypatch.setenv("ADE_FLEET_OVERLAY", str(ov_fifo))
    with pytest.raises(afe.FleetExecError) as ei_ofifo:
        afe._resolve_host_exec_path()
    assert ei_ofifo.value.code == "UNSAFE_OVERLAY"

    if afe.tomllib is not None:
        ov_ok = tmp_path / "ov-ok.toml"
        ov_ok.write_text("", encoding="utf-8")
        monkeypatch.setenv("ADE_FLEET_OVERLAY", str(ov_ok))
        orig_toml_loads = afe.tomllib.loads

        def _boom_toml(_text):
            raise RecursionError("deep toml")

        monkeypatch.setattr(afe.tomllib, "loads", _boom_toml)
        assert afe._resolve_host_exec_path() is None
        monkeypatch.setattr(afe.tomllib, "loads", orig_toml_loads)


def test_git_and_payload_subprocess_guards(tmp_path: Path, monkeypatch) -> None:
    import io
    import types

    repo = tmp_path / "repo"
    repo.mkdir()

    # NUL byte rejected in repo and args
    with pytest.raises(afe.FleetExecError) as ei_repo:
        afe._git(Path(str(repo) + "\x00bad"), ["status"])
    assert ei_repo.value.code == "INVALID_REPO"

    with pytest.raises(afe.FleetExecError) as ei_arg:
        afe._git(repo, ["status\x00bad"])
    assert ei_arg.value.code == "INVALID_GIT_ARGS"

    # Bad timeouts rejected in _git
    for bad_t in [True, False, 0, -1, float("nan"), float("inf"), 86400.1, 10**400]:
        with pytest.raises(afe.FleetExecError) as ei_t:
            afe._git(repo, ["status"], timeout=bad_t)
        assert ei_t.value.code == "INVALID_TIMEOUT"

    # Verify DEVNULL stdin, UTF-8 replace decoding, and non-int returncode guard
    captured_kwargs = {}

    def _fake_run(_cmd, **kwargs):
        captured_kwargs.update(kwargs)
        return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    afe._git(repo, ["status"], check=False, text=True)
    assert captured_kwargs["stdin"] is subprocess.DEVNULL
    assert captured_kwargs["encoding"] == "utf-8"
    assert captured_kwargs["errors"] == "replace"

    for bad_rc in [True, "0", None]:
        monkeypatch.setattr(subprocess, "run", lambda _c, _rc=bad_rc, **_kw: types.SimpleNamespace(returncode=_rc, stdout="", stderr=""))
        with pytest.raises(afe.FleetExecError) as ei_rc:
            afe._git(repo, ["status"], check=False)
        assert ei_rc.value.code == "GIT_FAILED"

    def _boom_run(*_args, **_kwargs):
        raise OSError("spawn\nfailed")

    monkeypatch.setattr(subprocess, "run", _boom_run)
    with pytest.raises(afe.FleetExecError) as ei_os:
        afe._git(repo, ["status"], check=False)
    assert ei_os.value.code == "GIT_FAILED"
    assert "\n" not in str(ei_os.value)

    # handle_exec_stream refuses FIFO payload file
    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))
    shadow = afe.resolve_shadow_dir("bigmac", "demo", "deadbeef5678")
    fifo_payload = shadow.parent / "bundle.fifo"
    fifo_payload.parent.mkdir(parents=True, exist_ok=True)
    os.mkfifo(fifo_payload)
    req = _make_base_request("a" * 40, wt_hash="deadbeef5678", bundle_file=str(fifo_payload))
    assert afe.handle_exec_stream(io.StringIO(json.dumps(req) + "\n")) == afe.EX_SECURITY


def test_sync_shadow_worktree_manifest_and_bundle_symlink_guards(tmp_path: Path, monkeypatch) -> None:
    import types

    repo = tmp_path / "repo"
    head_sha = _init_repo(repo)
    cache = tmp_path / "cache"
    monkeypatch.setenv("ADE_FLEET_BUILD_CACHE", str(cache))
    bundle = subprocess.run(["git", "-C", str(repo), "bundle", "create", "-", "HEAD"], capture_output=True, check=True).stdout
    shadow = afe.resolve_shadow_dir("bigmac", "demo", "beef00002222")
    afe.sync_shadow_worktree(shadow, head_sha=head_sha, bundle_bytes=bundle)

    # Plant protected sentinels, an outside file, symlinks into .git, and a legitimate stale untracked file.
    git_sentinel = shadow / ".git" / "ade-sentinel"
    git_sentinel.write_text("keep-me", encoding="utf-8")
    git_sentinel_upper = shadow / ".git" / "ade-sentinel-upper"
    git_sentinel_upper.write_text("keep-upper", encoding="utf-8")
    git_config = shadow / ".git" / "config"
    git_config_before = git_config.read_bytes()
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    link_to_cfg = shadow / "link-cfg"
    os.symlink(str(git_config), link_to_cfg)
    dir_link_to_git = shadow / "subgit"
    os.symlink(str(shadow / ".git"), dir_link_to_git)
    stale_file = shadow / "stale.txt"
    stale_file.write_text("remove-me", encoding="utf-8")

    manifest = shadow / ".git" / "ade-synced-untracked.json"
    entries = [
        "",
        123,
        ".git/ade-sentinel",
        ".GIT/ade-sentinel-upper",
        "subgit/ade-sentinel",
        "link-cfg",
        "../outside.txt",
        "stale.txt",
    ]
    # Directly verify _unlink_shadow_manifest_entry skips .git, traversal, and symlink entries without unlinking them.
    sfd = os.open(shadow.resolve(), os.O_RDONLY | afe._O_DIRECTORY | afe._O_NOFOLLOW | afe._O_CLOEXEC)
    try:
        for entry in entries[:-1]:
            afe._unlink_shadow_manifest_entry(sfd, entry)
    finally:
        os.close(sfd)
    assert git_sentinel.read_text(encoding="utf-8") == "keep-me"
    assert git_sentinel_upper.read_text(encoding="utf-8") == "keep-upper"
    assert git_config.read_bytes() == git_config_before
    assert outside.read_text(encoding="utf-8") == "outside"
    assert link_to_cfg.is_symlink()
    assert dir_link_to_git.is_symlink()

    manifest.write_text(json.dumps(entries), encoding="utf-8")
    afe.sync_shadow_worktree(shadow, head_sha=head_sha, bundle_bytes=bundle)
    assert git_sentinel.read_text(encoding="utf-8") == "keep-me"
    assert git_sentinel_upper.read_text(encoding="utf-8") == "keep-upper"
    assert git_config.read_bytes() == git_config_before
    assert outside.read_text(encoding="utf-8") == "outside"
    assert not stale_file.exists()

    # Refuse symlink and FIFO at .git/ade-incoming.bundle without touching victim.txt.
    fresh_shadow = afe.resolve_shadow_dir("bigmac", "demo", "beef00003333")
    fresh_shadow.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(fresh_shadow), "init", "-q"], check=True)
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    incoming = fresh_shadow / ".git" / "ade-incoming.bundle"
    os.symlink(str(victim), incoming)
    with pytest.raises(afe.FleetExecError) as ei_bsym:
        afe.sync_shadow_worktree(fresh_shadow, head_sha=head_sha, bundle_bytes=bundle)
    assert ei_bsym.value.code == "UNSAFE_BUNDLE"
    assert ei_bsym.value.exit_code == afe.EX_SECURITY
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert incoming.is_symlink()
    incoming.unlink()

    os.mkfifo(incoming)
    with pytest.raises(afe.FleetExecError) as ei_bfifo:
        afe.sync_shadow_worktree(fresh_shadow, head_sha=head_sha, bundle_bytes=bundle)
    assert ei_bfifo.value.code == "UNSAFE_BUNDLE"
    incoming.unlink()

    # Sanitize unb, ap1, and ap2 stderr in sync_shadow_worktree.
    raw_err = "bad\x1b[31m\x1b]0;title\x07\u2028https://u:pw@ex.com/p?tok=1#f\nmore"
    orig_git = afe._git

    def _fake_git_bundle(r, args, **kw):
        if args and args[0] == "fetch":
            return types.SimpleNamespace(returncode=1, stdout="", stderr=raw_err)
        return orig_git(r, args, **kw)

    monkeypatch.setattr(afe, "_git", _fake_git_bundle)
    with pytest.raises(afe.FleetExecError) as ei_unb:
        afe.sync_shadow_worktree(fresh_shadow, head_sha=head_sha, bundle_bytes=bundle)
    assert ei_unb.value.code == "BUNDLE_FAILED"
    assert str(ei_unb.value) == "git bundle fetch failed: bad https://ex.com/p more"

    def _fake_git_apply(r, args, **kw):
        if args and args[0] == "apply" and "--numstat" in args:
            return types.SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        if args and args[0] == "apply":
            return types.SimpleNamespace(returncode=1, stdout=b"", stderr=raw_err.encode("utf-8"))
        return orig_git(r, args, **kw)

    monkeypatch.setattr(afe, "_git", _fake_git_apply)
    with pytest.raises(afe.FleetExecError) as ei_ap1:
        afe.sync_shadow_worktree(shadow, head_sha=head_sha, staged_patch=b"diff")
    assert ei_ap1.value.code == "APPLY_STAGED_FAILED"
    assert str(ei_ap1.value) == "staged git apply failed: bad https://ex.com/p more"

    with pytest.raises(afe.FleetExecError) as ei_ap2:
        afe.sync_shadow_worktree(shadow, head_sha=head_sha, unstaged_patch=b"diff")
    assert ei_ap2.value.code == "APPLY_UNSTAGED_FAILED"
    assert str(ei_ap2.value) == "unstaged git apply failed: bad https://ex.com/p more"


def test_sanitize_path_and_strict_json_edge_guards(tmp_path: Path, monkeypatch) -> None:
    from typing import Any

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    for bad_ch in ("\u2028", "\u2029", "\ud800"):
        assert afe._has_unsafe_path_chars(bad_ch) is True

    assert afe._sanitize_error_text("err\x1b[31m\u2028https://u:pw@ex.com/p?tok=1#f") == "err https://ex.com/p"
    assert afe._sanitize_error_text("a\x1b]0;title\x07b\x1b]2;other\x1b\\c") == "abc"
    assert afe._sanitize_error_text("https://u:p/w@ex.com/p?t=1#f") == "https://ex.com/p"
    assert afe._sanitize_error_text("https://u:123/a/b@ex.com/p?t=1#f") == "https://ex.com/p"
    assert afe._sanitize_error_text("https://ex.com/@alice/repo?t=1#f") == "https://ex.com/@alice/repo"
    assert afe._sanitize_error_text("https://ex.com:8443/@alice/repo?t=1#f") == "https://ex.com:8443/@alice/repo"
    assert afe._sanitize_error_text("a\u2029b\ud800c") == "a b c"

    with pytest.raises(afe.FleetExecError) as ei_bs:
        afe._expand_user_path("~/\\etc/passwd", label="test")
    assert ei_bs.value.code == "INVALID_PATH"

    for bad_json in ['"\\ud800"', '{"a":"\\ud800"}', '{"\\ud800":"a"}', '["\\udfff"]']:
        with pytest.raises(ValueError, match="lone surrogate"):
            afe._loads_strict_json(bad_json)
    assert afe._loads_strict_json('"\\ud83d\\ude00"') == "\U0001f600"

    sample = tmp_path / "sample.txt"
    sample.write_text("ok", encoding="utf-8")
    bad_max_values: list[Any] = [True, False, -1, 1.5]
    for bad_max in bad_max_values:
        with pytest.raises(ValueError, match="non-negative int"):
            afe._loads_strict_json("{}", max_bytes=bad_max)
        with pytest.raises(ValueError, match="non-negative int"):
            afe._read_regular_file_bytes(sample, max_bytes=bad_max)
