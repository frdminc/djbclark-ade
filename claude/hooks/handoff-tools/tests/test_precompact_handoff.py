"""Contract tests for precompact_handoff.py workspace resolution."""
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml


HOOKS_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HOOKS_DIR))

import precompact_handoff  # noqa: E402
from precompact_handoff import resolve_workspace  # noqa: E402


def git(args, cwd):
    subprocess.run(["git", *args], cwd=cwd, check=True,
                   capture_output=True, text=True)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "standalone-repo"
    root.mkdir()
    git(["init", "-q"], root)
    git(["-c", "user.email=t@t", "-c", "user.name=t",
         "commit", "-q", "--allow-empty", "-m", "init"], root)
    return root


def assert_resolved(directory):
    result = resolve_workspace(directory)
    assert result is not None
    repo, task = result
    assert isinstance(repo, str) and repo
    assert isinstance(task, str) and task
    return result


def expected_slug(value):
    slug = re.sub(r"-+", "-", re.sub(r"[^A-Za-z0-9._-]+", "-", str(value)))
    slug = slug.strip("-") or "root"
    if len(slug) > 120:
        slug = f"{slug[:80]}-{hashlib.sha1(slug.encode('utf-8')).hexdigest()[:8]}"
    return slug


def test_recognized_ops_shapes_preserve_existing_results(tmp_path, monkeypatch):
    fake_home = tmp_path
    worktree = fake_home / "src" / "ops-worktrees" / "main" / "stayturgid"
    ops_repo = fake_home / "ops" / "site-djbclark"
    worktree.mkdir(parents=True)
    ops_repo.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    assert assert_resolved(worktree) == ("stayturgid", "main")
    assert assert_resolved(ops_repo) == ("site-djbclark", "ops")


def test_tendcf_ops_checkouts_recognized_and_worktrees_excluded(tmp_path, monkeypatch):
    fake_home = tmp_path
    troot = fake_home / "tendcf-ops"
    priv = troot / "tendcf-private-acme"
    pub = troot / "tendcf-public-acme"
    wt_dir = troot / ".worktrees" / "acme-wt"
    stray_wt = troot / "tendcf-private-acme-wt"
    for d in (priv / "sub", pub, wt_dir, stray_wt):
        d.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.delenv("TENDCF_OPS_ROOT", raising=False)

    assert assert_resolved(priv) == ("tendcf-private-acme", "ops")
    assert assert_resolved(priv / "sub") == ("tendcf-private-acme", "ops")
    assert assert_resolved(pub) == ("tendcf-public-acme", "ops")
    assert assert_resolved(wt_dir)[1] != "ops"
    assert assert_resolved(stray_wt)[1] != "ops"

    custom = tmp_path / "custom-tendcf-ops"
    custom_priv = custom / "tendcf-private-lab"
    custom_priv.mkdir(parents=True)
    monkeypatch.setenv("TENDCF_OPS_ROOT", str(custom))
    assert assert_resolved(custom_priv) == ("tendcf-private-lab", "ops")


def test_normal_repo_resolution_is_deterministic(repo):
    directory = repo / "nested" / "directory"
    directory.mkdir(parents=True)

    first = assert_resolved(directory)
    assert first == assert_resolved(directory)
    assert first[0] == "standalone-repo"


def test_git_root_uses_root_task(repo):
    resolved = assert_resolved(repo)
    assert resolved == ("standalone-repo", "root")


def test_deep_git_subdirectory_uses_relative_task(repo):
    directory = repo / "one" / "two" / "three"
    directory.mkdir(parents=True)

    resolved = assert_resolved(directory)
    assert resolved[0] == "standalone-repo"
    assert "one" in resolved[1] and "three" in resolved[1]
    assert resolved[1] != "root"


def test_git_worktree_checkout_is_detected(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    git(["init", "-q"], source)
    git(["-c", "user.email=t@t", "-c", "user.name=t",
         "commit", "-q", "--allow-empty", "-m", "init"], source)
    checkout = tmp_path / "linked-checkout"
    git(["worktree", "add", "-q", "-b", "linked-branch", str(checkout)],
        source)
    subdirectory = checkout / "subdir"
    subdirectory.mkdir()

    resolved = assert_resolved(subdirectory)
    assert resolved[0] == "linked-checkout"
    assert resolved[0] != "no-git"


def test_bare_repository_is_detected(tmp_path):
    bare = tmp_path / "archive.git"
    git(["init", "--bare", "-q", str(bare)], tmp_path)

    resolved = assert_resolved(bare)
    assert resolved == ("archive.git", "root")


def test_non_git_directory_uses_full_path_slug(tmp_path):
    directory = tmp_path / "not a repo" / "here"
    directory.mkdir(parents=True)

    repo_name, task = assert_resolved(directory)
    assert repo_name == "no-git"
    assert task == expected_slug(directory.resolve())


def test_unrelated_non_ops_directories_do_not_collide(tmp_path):
    first = tmp_path / "unrelated-one"
    second = tmp_path / "unrelated-two"
    first.mkdir()
    second.mkdir()

    assert assert_resolved(first) != assert_resolved(second)


def test_long_path_slug_is_bounded_hashed_and_deterministic(tmp_path):
    directory = tmp_path / ("a" * 80) / ("b" * 80)
    directory.mkdir(parents=True)

    first = assert_resolved(directory)
    assert first == assert_resolved(directory)
    assert first[0] == "no-git"
    assert len(first[1]) == 89
    assert re.fullmatch(r"[A-Za-z0-9._-]{80}-[0-9a-f]{8}", first[1])
    original = re.sub(r"-+", "-", re.sub(
        r"[^A-Za-z0-9._-]+", "-", str(directory.resolve()))).strip("-")
    assert first[1].endswith("-" + hashlib.sha1(
        original.encode("utf-8")).hexdigest()[:8])


def _run_hook(monkeypatch, tmp_path, repo_dir, session_id, nudge_state=None):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "context-nudges.json"
    if nudge_state is not None:
        nudge_path.write_text(nudge_state if isinstance(nudge_state, str) else json.dumps(nudge_state))
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setenv("HANDOFF_ENRICH", "0")
    monkeypatch.chdir(repo_dir)
    payload = json.dumps({"session_id": session_id, "trigger": "auto", "transcript_path": ""})
    monkeypatch.setattr(sys, "stdin", io.StringIO(payload))
    precompact_handoff.hook_main()
    files = list(state_root.rglob("precompact-*.md"))
    assert len(files) == 1
    return files[0].read_text()


def test_hook_main_stamps_pending_hard_handoff_for_level_2(monkeypatch, tmp_path, repo):
    content = _run_hook(
        monkeypatch, tmp_path, repo, "sess-hard",
        {"sess-hard": {"level": 2, "peak": 264_919, "last": 264_000}},
    )
    assert "pending_hard_handoff: true\n" in content
    assert "pending_hard_peak: 264919\n" in content
    assert "Hard handoff was already pending before compaction (peak 264,919 tokens)" in content
    assert "/self-handoff" in content


def test_hook_main_stamps_pending_hard_handoff_for_handoff_due(monkeypatch, tmp_path, repo):
    content = _run_hook(
        monkeypatch, tmp_path, repo, "sess-due",
        {"sess-due": {"level": 0, "handoff_due": {"peak": 251_000, "wall": 267_000, "level": 2}}},
    )
    assert "pending_hard_handoff: true\n" in content
    assert "pending_hard_peak: 251000\n" in content
    assert "peak 251,000 tokens" in content


def test_hook_main_omits_pending_hard_handoff_below_hard_tier(monkeypatch, tmp_path, repo):
    content = _run_hook(
        monkeypatch, tmp_path, repo, "sess-early",
        {"sess-early": {"level": 1, "peak": 150_000, "last": 150_000}},
    )
    assert "pending_hard_handoff" not in content
    assert "pending_hard_peak" not in content


@pytest.mark.parametrize("case", ["missing", "corrupt", "oversized", "symlink"])
def test_hook_main_nudge_state_failures_fail_silent(monkeypatch, tmp_path, repo, case):
    state_root = tmp_path / f"handoffs-{case}"
    nudge_path = tmp_path / f"nudges-{case}.json"
    if case == "corrupt":
        nudge_path.write_text("{not valid json")
    elif case == "oversized":
        nudge_path.write_bytes(b" " * (precompact_handoff.NUDGE_STATE_MAX_BYTES + 16))
    elif case == "symlink":
        if not hasattr(os, "O_NOFOLLOW"):
            pytest.skip("O_NOFOLLOW unavailable")
        target = tmp_path / "real-nudges.json"
        target.write_text(json.dumps({"sess-x": {"level": 2, "peak": 250_000}}))
        nudge_path.symlink_to(target)
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setenv("HANDOFF_ENRICH", "0")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"session_id": "sess-x", "trigger": "auto"})))
    precompact_handoff.hook_main()
    files = list(state_root.rglob("precompact-*.md"))
    assert len(files) == 1
    content = files[0].read_text()
    assert "compacted: true\n" in content
    assert "pending_hard_handoff" not in content


def _extract_frontmatter(content):
    lines = content.splitlines()
    assert lines[0] == "---"
    end = lines.index("---", 1)
    fm_lines = lines[1:end]
    return fm_lines, yaml.safe_load("\n".join(fm_lines))


def _setup_fake_enricher(monkeypatch, fake_home):
    tools = fake_home / ".claude" / "hooks" / "handoff-tools"
    venv_py = tools / ".venv" / "bin" / "python"
    enricher = tools / "enrich_checkpoint.py"
    venv_py.parent.mkdir(parents=True, exist_ok=True)
    venv_py.write_text("#!/usr/bin/env python3\n")
    enricher.write_text("")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    return venv_py, enricher


@pytest.mark.parametrize("raw", ["[]", "null", '"x"', "123"])
def test_hook_main_non_dict_json_stdin_writes_valid_sidecar_and_exits_0(tmp_path, repo, raw):
    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["HANDOFF_ENRICH"] = "0"
    res = subprocess.run(
        [sys.executable, str(HOOKS_DIR / "precompact_handoff.py")],
        cwd=repo,
        input=raw,
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    state_root = tmp_path / ".local" / "state" / "handoffs"
    files = list(state_root.rglob("precompact-*.md"))
    assert len(files) == 1
    content = files[0].read_text()
    fm_lines, parsed = _extract_frontmatter(content)
    assert len(fm_lines) == 10
    assert parsed["compacted"] is True
    assert parsed["trigger"] == "unknown"
    assert parsed["session_id"] == "unknown"
    assert "transcript_path: " in fm_lines
    assert parsed["transcript_path"] is None
    assert "pending_hard_handoff" not in parsed


def test_hook_main_getcwd_filenotfound_falls_back_to_no_git_root(monkeypatch, tmp_path):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setenv("HANDOFF_ENRICH", "0")
    monkeypatch.setattr(os, "getcwd", lambda: (_ for _ in ()).throw(FileNotFoundError("cwd gone")))
    git_calls = []
    monkeypatch.setattr(precompact_handoff, "run_git", lambda args, cwd: git_calls.append((args, cwd)) or "")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"session_id": "sess-gone", "trigger": "manual"})))

    precompact_handoff.hook_main()

    assert git_calls == []
    files = list((state_root / "no-git" / "root").glob("precompact-*.md"))
    assert len(files) == 1
    _, parsed = _extract_frontmatter(files[0].read_text())
    assert parsed["repo"] == "no-git"
    assert parsed["workspace"] == "root"
    assert parsed["branch"] == "(not a git tree)"
    assert parsed["head_sha"] is None
    assert parsed["session_id"] == "sess-gone"
    assert parsed["trigger"] == "manual"


def test_yaml_scalar_preserves_normal_strings_and_coerces_invalid():
    for normal in ("auto", "sess-123", "dir/transcript.jsonl", "main", "(not a git tree)", "deadbeef", ""):
        assert precompact_handoff._yaml_scalar(normal, "") == normal
    assert precompact_handoff._yaml_scalar(123, "unknown") == "unknown"
    assert precompact_handoff._yaml_scalar([], "") == ""
    assert precompact_handoff._yaml_scalar("   \r\n\x00  ", "unknown") == "unknown"
    assert precompact_handoff._yaml_scalar("a\x00\x07\x1b\x7fb", "") == "ab"


def test_hook_main_frontmatter_sanitizes_control_chars_and_blocks_yaml_injection(monkeypatch, tmp_path, repo):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setenv("HANDOFF_ENRICH", "0")
    monkeypatch.chdir(repo)

    def fake_git(args, cwd):
        if args == ["branch", "--show-current"]:
            return "main\nworkspace: hijacked\x00\x1f\x7f"
        if args == ["rev-parse", "HEAD"]:
            return "abc123\nextra: yes"
        return ""

    monkeypatch.setattr(precompact_handoff, "run_git", fake_git)
    payload = {
        "session_id": "s1\r\ninjected: true\x00\x07\x1b\x7f",
        "trigger": "auto\ncompacted: false\u2028evil: 1",
        "transcript_path": "dir/transcript.jsonl\rrepo: other\x01",
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))

    precompact_handoff.hook_main()

    files = list(state_root.rglob("precompact-*.md"))
    assert len(files) == 1
    fm_lines, parsed = _extract_frontmatter(files[0].read_text())
    expected_keys = {
        "schema_version",
        "compacted",
        "trigger",
        "updated_at",
        "session_id",
        "transcript_path",
        "repo",
        "workspace",
        "branch",
        "head_sha",
    }
    assert len(fm_lines) == len(expected_keys)
    assert set(parsed.keys()) == expected_keys
    assert [line.split(":", 1)[0] for line in fm_lines] == [
        "schema_version",
        "compacted",
        "trigger",
        "updated_at",
        "session_id",
        "transcript_path",
        "repo",
        "workspace",
        "branch",
        "head_sha",
    ]
    joined = "\n".join(fm_lines)
    for bad in ("\r", "\x00", "\x01", "\x07", "\x1b", "\x1f", "\x7f", "\u2028"):
        assert bad not in joined
    assert parsed["compacted"] is True
    assert parsed["repo"] == "standalone-repo"
    assert parsed["workspace"] == "root"
    assert "injected" not in parsed
    assert "evil" not in parsed
    assert "extra" not in parsed


def test_yaml_scalar_strips_lone_surrogates_and_c1_controls():
    assert precompact_handoff._yaml_scalar("\ud800", "unknown") == "unknown"
    assert precompact_handoff._yaml_scalar("\udfff", "") == ""
    assert precompact_handoff._yaml_scalar("a\ud800\udfffb", "") == "ab"
    assert precompact_handoff._yaml_scalar("a\ud800b: c", "") == '"ab: c"'
    assert precompact_handoff._yaml_scalar("\x80", "unknown") == "unknown"
    assert precompact_handoff._yaml_scalar("\x9b", "") == ""
    assert precompact_handoff._yaml_scalar("a\x80\x9bb", "") == "ab"
    assert precompact_handoff._yaml_scalar("a\x85b", "") == "a b"


def test_hook_main_lone_surrogate_json_writes_valid_utf8_sidecar(monkeypatch, tmp_path, repo):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setenv("HANDOFF_ENRICH", "0")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"session_id": "s\\ud800x", "trigger": "auto"}'))

    precompact_handoff.hook_main()

    files = list(state_root.rglob("precompact-*.md"))
    assert len(files) == 1
    assert list(state_root.rglob("*.tmp")) == []
    content = files[0].read_text(encoding="utf-8")
    assert "\ufffd" not in content
    fm_lines, parsed = _extract_frontmatter(content)
    assert len(fm_lines) == 10
    assert parsed["session_id"] == "sx"
    assert parsed["trigger"] == "auto"


@pytest.mark.parametrize(
    ("raw_repo", "raw_task", "expected_repo", "expected_task"),
    [
        ("my-repo\ninjected: true", "my-task: value", "my-repo injected: true", "my-task: value"),
        ("my-repo: value", "my-task\ninjected: true", "my-repo: value", "my-task injected: true"),
    ],
)
def test_hook_main_repo_and_workspace_block_yaml_injection(
    monkeypatch, tmp_path, repo, raw_repo, raw_task, expected_repo, expected_task
):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setenv("HANDOFF_ENRICH", "0")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(precompact_handoff, "resolve_workspace", lambda _cwd: (raw_repo, raw_task))
    monkeypatch.setattr(precompact_handoff, "run_git", lambda args, cwd: "")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"session_id": "sess-rw", "trigger": "auto"})))

    precompact_handoff.hook_main()

    files = list(state_root.rglob("precompact-*.md"))
    assert len(files) == 1
    assert list(state_root.rglob("*.tmp")) == []
    fm_lines, parsed = _extract_frontmatter(files[0].read_text(encoding="utf-8"))
    assert len(fm_lines) == 10
    assert "injected" not in parsed
    assert parsed["repo"] == expected_repo
    assert parsed["workspace"] == expected_task


def test_hook_main_sidecar_fdopen_failure_closes_fd_and_cleans_tmp(monkeypatch, tmp_path, repo):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setenv("HANDOFF_ENRICH", "0")
    monkeypatch.chdir(repo)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"session_id": "sess-fd", "trigger": "auto"})))

    real_mkstemp = tempfile.mkstemp
    real_close = os.close
    recorded_fds = []
    closed_fds = []

    def spy_mkstemp(*args, **kwargs):
        fd, path = real_mkstemp(*args, **kwargs)
        recorded_fds.append(fd)
        return fd, path

    def spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def fail_fdopen(*args, **kwargs):
        raise OSError("fdopen boom")

    monkeypatch.setattr(tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(os, "fdopen", fail_fdopen)
    monkeypatch.setattr(os, "close", spy_close)

    precompact_handoff.hook_main()

    assert len(recorded_fds) == 1
    assert recorded_fds[0] in closed_fds
    assert list(state_root.rglob("*.tmp")) == []
    assert list(state_root.rglob("precompact-*.md")) == []


@pytest.mark.parametrize("bad_transcript", [123, [], "", "   ", "a\x00b"])
def test_hook_main_invalid_transcript_path_does_not_launch_enricher(monkeypatch, tmp_path, repo, bad_transcript):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    fake_home = tmp_path / "home"
    _setup_fake_enricher(monkeypatch, fake_home)
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setattr(precompact_handoff, "run_git", lambda args, cwd: "")
    monkeypatch.setenv("HANDOFF_ENRICH", "1")
    monkeypatch.chdir(repo)
    popen_calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: popen_calls.append((args, kwargs)))
    monkeypatch.setattr(
        sys, "stdin",
        io.StringIO(json.dumps({"session_id": "sess-tr", "trigger": "auto", "transcript_path": bad_transcript})),
    )

    precompact_handoff.hook_main()

    assert popen_calls == []
    assert len(list(state_root.rglob("precompact-*.md"))) == 1


def test_hook_main_symlinked_enrich_log_is_not_followed(monkeypatch, tmp_path, repo):
    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("O_NOFOLLOW unavailable")
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    fake_home = tmp_path / "home"
    _setup_fake_enricher(monkeypatch, fake_home)
    state_dir = state_root / "standalone-repo" / "root"
    state_dir.mkdir(parents=True)
    target = tmp_path / "outside.log"
    target.write_text("untouched")
    enrich_log = state_dir / "enrich.log"
    enrich_log.symlink_to(target)

    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setattr(precompact_handoff, "run_git", lambda args, cwd: "")
    monkeypatch.setenv("HANDOFF_ENRICH", "1")
    monkeypatch.chdir(repo)
    popen_calls = []

    def spy_popen(*args, **kwargs):
        popen_calls.append((args, kwargs))
        kwargs["stdout"].write("pwned")

    monkeypatch.setattr(subprocess, "Popen", spy_popen)
    transcript = str(tmp_path / "transcript.jsonl")
    monkeypatch.setattr(
        sys, "stdin",
        io.StringIO(json.dumps({"session_id": "sess-sym", "trigger": "auto", "transcript_path": transcript})),
    )

    precompact_handoff.hook_main()

    assert popen_calls == []
    assert enrich_log.is_symlink()
    assert target.read_text() == "untouched"


def test_hook_main_enrich_log_fdopen_failure_closes_fd_and_skips_popen(monkeypatch, tmp_path, repo):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    fake_home = tmp_path / "home"
    _setup_fake_enricher(monkeypatch, fake_home)
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setattr(precompact_handoff, "run_git", lambda args, cwd: "")
    monkeypatch.setenv("HANDOFF_ENRICH", "1")
    monkeypatch.chdir(repo)

    real_fdopen = os.fdopen
    real_close = os.close
    real_open = os.open
    log_fds = []
    closed_fds = []
    popen_calls = []

    def spy_open(path, flags, mode=0o777, *args, **kwargs):
        fd = real_open(path, flags, mode, *args, **kwargs)
        if Path(path).name == "enrich.log":
            log_fds.append(fd)
        return fd

    def spy_fdopen(fd, *args, **kwargs):
        if fd in log_fds:
            raise OSError("log fdopen boom")
        return real_fdopen(fd, *args, **kwargs)

    def spy_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    monkeypatch.setattr(os, "open", spy_open)
    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    monkeypatch.setattr(os, "close", spy_close)
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: popen_calls.append((args, kwargs)))
    transcript = str(tmp_path / "transcript.jsonl")
    monkeypatch.setattr(
        sys, "stdin",
        io.StringIO(json.dumps({"session_id": "sess-logfd", "trigger": "auto", "transcript_path": transcript})),
    )

    precompact_handoff.hook_main()

    assert len(log_fds) == 1
    assert log_fds[0] in closed_fds
    assert popen_calls == []


def test_hook_main_launches_enricher_with_valid_transcript_and_private_log(monkeypatch, tmp_path, repo):
    state_root = tmp_path / "handoffs"
    nudge_path = tmp_path / "nudges.json"
    fake_home = tmp_path / "home"
    venv_py, enricher = _setup_fake_enricher(monkeypatch, fake_home)
    monkeypatch.setattr(precompact_handoff, "STATE_ROOT", state_root)
    monkeypatch.setattr(precompact_handoff, "NUDGE_STATE_PATH", nudge_path)
    monkeypatch.setattr(precompact_handoff, "run_git", lambda args, cwd: "")
    monkeypatch.setenv("HANDOFF_ENRICH", "1")
    monkeypatch.chdir(repo)
    popen_calls = []

    def spy_popen(cmd, **kwargs):
        popen_calls.append((cmd, kwargs))

    monkeypatch.setattr(subprocess, "Popen", spy_popen)
    transcript = str(tmp_path / "transcript.jsonl")
    monkeypatch.setattr(
        sys, "stdin",
        io.StringIO(json.dumps({"session_id": "sess-ok", "trigger": "auto", "transcript_path": transcript})),
    )

    precompact_handoff.hook_main()

    assert len(popen_calls) == 1
    cmd, kwargs = popen_calls[0]
    assert cmd[0] == str(venv_py)
    assert cmd[1] == str(enricher)
    assert Path(cmd[2]).name.startswith("precompact-")
    assert cmd[3] == transcript
    assert kwargs["start_new_session"] is True
    log_path = state_root / "standalone-repo" / "root" / "enrich.log"
    assert log_path.exists()
    assert (stat.S_IMODE(log_path.stat().st_mode) & 0o077) == 0
