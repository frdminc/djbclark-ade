"""Tests for Issue #1106: deterministic SHA-256 instruction-file digest (CLI + ade-self-session)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "bin"
sys.path.insert(0, str(BIN))
sys.path.insert(0, str(ROOT / "tests"))

from instruction_digest import READ_CAP, compute_instruction_digest  # noqa: E402
from test_self_session import (  # noqa: F401,E402
    isolated_claims,
    isolated_net_resume_plist,
    isolated_quota,
    isolated_supervisor,
    setup as self_session_setup,
)


def _run_lint(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = dict(os.environ)
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, str(BIN / "instruction-lint"), *args],
        capture_output=True, text=True, env=merged, check=False,
    )


def test_digest_is_identical_across_worktrees_and_deduplicates_claude_symlink(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    (home / "AGENTS.md").write_text("# Global rules\nRule 1.\n", encoding="utf-8")
    (home / "CLAUDE.md").symlink_to(home / "AGENTS.md")

    wt1 = tmp_path / "repo-wt1"
    wt2 = tmp_path / "repo-wt2"
    for wt in (wt1, wt2):
        wt.mkdir()
        (wt / "AGENTS.md").write_text("# Repo rules\nFollow order 1.\n", encoding="utf-8")
        (wt / "CLAUDE.md").symlink_to(wt / "AGENTS.md")
        rules = wt / ".cursor" / "rules"
        rules.mkdir(parents=True)
        (rules / "custom.mdc").write_text("Rule A.\n", encoding="utf-8")

    d1 = compute_instruction_digest(wt1, home=home)
    d2 = compute_instruction_digest(wt2, home=home)
    assert d1["combined_sha256"] == d2["combined_sha256"]
    assert d1["file_count"] == 3
    labels = [(e["scope"], e["label"]) for e in d1["files"]]
    assert labels == [("home", "~/AGENTS.md"), ("repo", ".cursor/rules/custom.mdc"), ("repo", "AGENTS.md")]
    assert any("same file as" in s for s in d1["skipped"])

    # Changing one byte of repo AGENTS.md changes combined_sha256.
    (wt2 / "AGENTS.md").write_text("# Repo rules\nFollow order 2.\n", encoding="utf-8")
    d2_mod = compute_instruction_digest(wt2, home=home)
    assert d2_mod["combined_sha256"] != d1["combined_sha256"]


def test_instruction_lint_digest_cli_json_text_no_home_and_errors(tmp_path):
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    home.mkdir()
    repo.mkdir()
    (home / "AGENTS.md").write_text("global\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("local\n", encoding="utf-8")

    env = {"HOME": str(home)}
    p_json = _run_lint("--digest", "--root", str(repo), "--json", env=env)
    assert p_json.returncode == 0, p_json.stderr
    data = json.loads(p_json.stdout)
    assert data["tool"] == "instruction-lint"
    assert data["mode"] == "digest"
    assert data["file_count"] == 2
    assert len(data["combined_sha256"]) == 64

    p_no_home = _run_lint("--digest", "--root", str(repo), "--no-home", "--json", env=env)
    assert p_no_home.returncode == 0
    d_nh = json.loads(p_no_home.stdout)
    assert d_nh["file_count"] == 1
    assert d_nh["combined_sha256"] != data["combined_sha256"]

    p_text = _run_lint("--digest", "--root", str(repo), env=env)
    assert p_text.returncode == 0
    assert f"sha256:{data['combined_sha256']}" in p_text.stdout
    assert "[home] ~/AGENTS.md" in p_text.stdout
    assert "[repo] AGENTS.md" in p_text.stdout

    # Explicit missing file exits 2.
    p_missing = _run_lint("--digest", "--root", str(repo), str(repo / "MISSING.md"), env=env)
    assert p_missing.returncode == 2


def test_digest_skips_broken_symlinks_non_regular_oversize_and_outside_root(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("top-secret\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "AGENTS.md").write_text("ok\n", encoding="utf-8")
    (repo / "GEMINI.md").symlink_to(repo / "does-not-exist.md")
    (repo / "CLAUDE.md").mkdir()  # directory named CLAUDE.md
    rules = repo / ".cursor" / "rules"
    rules.mkdir(parents=True)
    os.mkfifo(rules / "pipe.mdc")
    (rules / "devzero.mdc").symlink_to("/dev/zero")
    (rules / "evil.mdc").symlink_to(secret)

    # Oversized sparse file (> READ_CAP) must be skipped without reading, while exact READ_CAP hashes.
    over = rules / "oversize.mdc"
    with open(over, "wb") as fh:
        fh.truncate(READ_CAP + 1)
    exact = rules / "exact.mdc"
    with open(exact, "wb") as fh:
        fh.truncate(READ_CAP)

    d = compute_instruction_digest(repo, include_home=False)
    labels = [e["label"] for e in d["files"]]
    assert labels == [".cursor/rules/exact.mdc", "AGENTS.md"]
    assert any("GEMINI.md: broken link" in s for s in d["skipped"])
    assert any("CLAUDE.md: not a regular file" in s for s in d["skipped"])
    assert any("pipe.mdc: not a regular file" in s for s in d["skipped"])
    assert any("devzero.mdc: target outside repo root" in s for s in d["skipped"])
    assert any("evil.mdc: target outside repo root" in s for s in d["skipped"])
    assert any("oversize.mdc: exceeds" in s for s in d["skipped"])


def test_digest_per_scope_dedup_keeps_primary_checkout_equal_to_worktree(tmp_path):
    """LOW-2: a home symlink into the primary repo checkout must not change combined_sha256 vs a worktree."""
    home = tmp_path / "home"
    primary = home / "ops" / "repo"
    primary.mkdir(parents=True)
    (primary / "AGENTS.md").write_text("# Shared rules\n", encoding="utf-8")
    (home / "AGENTS.md").symlink_to(primary / "AGENTS.md")

    wt = tmp_path / "repo-wt"
    wt.mkdir()
    (wt / "AGENTS.md").write_text("# Shared rules\n", encoding="utf-8")

    d_primary = compute_instruction_digest(primary, home=home)
    d_wt = compute_instruction_digest(wt, home=home)
    assert d_primary["file_count"] == 2
    assert d_wt["file_count"] == 2
    assert d_primary["combined_sha256"] == d_wt["combined_sha256"]


def test_instruction_lint_digest_scrubs_control_chars_and_rejects_incompatible_flags(tmp_path):
    repo = tmp_path / "repo"
    rules = repo / ".cursor" / "rules"
    rules.mkdir(parents=True)
    (rules / "bad\nfake.mdc").write_text("hi\n", encoding="utf-8")

    p_text = _run_lint("--digest", "--no-home", "--root", str(repo))
    assert p_text.returncode == 0, p_text.stderr
    assert "bad fake.mdc" in p_text.stdout
    assert "\nfake.mdc" not in p_text.stdout

    assert _run_lint("--no-home", "--root", str(repo)).returncode == 2
    assert _run_lint("--digest", "--strict", "--root", str(repo)).returncode == 2
    assert _run_lint("--digest", "--since", "HEAD", "--root", str(repo)).returncode == 2


def test_digest_allows_shared_sibling_instruction_symlink_but_blocks_non_instruction_secret(tmp_path):
    """NEW-1 regression (cfengine layout): repo/AGENTS.md -> ../shared/AGENTS.md is hashed while outside/secret.txt stays skipped."""
    shared = tmp_path / "cfengine-all"
    shared.mkdir()
    (shared / "AGENTS.md").write_text("# Shared CFEngine rules\n", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("do-not-hash\n", encoding="utf-8")

    repo1 = tmp_path / "cfengine-core"
    repo2 = tmp_path / "cfengine-core-wt"
    for repo in (repo1, repo2):
        repo.mkdir()
        (repo / "AGENTS.md").symlink_to(shared / "AGENTS.md")
        (repo / "CLAUDE.md").symlink_to(shared / "AGENTS.md")
        rules = repo / ".cursor" / "rules"
        rules.mkdir(parents=True)
        (rules / "evil.mdc").symlink_to(outside / "secret.txt")

    d1 = compute_instruction_digest(repo1, include_home=False)
    d2 = compute_instruction_digest(repo2, include_home=False)
    assert d1["file_count"] == 1
    assert d1["files"][0]["label"] == "AGENTS.md"
    assert d1["combined_sha256"] == d2["combined_sha256"]
    assert any("CLAUDE.md: same file as AGENTS.md" in s for s in d1["skipped"])
    assert any("evil.mdc: target outside repo root" in s for s in d1["skipped"])


def test_digest_nonblock_survives_stat_to_open_fifo_race(tmp_path, monkeypatch):
    """NEW-3: pins O_NONBLOCK open so a regular->FIFO swap after os.stat never hangs."""
    import instruction_digest as mod

    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / "AGENTS.md"
    target.write_text("regular\n", encoding="utf-8")

    real_stat = os.stat
    swapped = False

    def racing_stat(path, *args, **kwargs):
        nonlocal swapped
        st = real_stat(path, *args, **kwargs)
        if not swapped and os.path.realpath(str(path)) == os.path.realpath(str(target)):
            swapped = True
            os.unlink(target)
            os.mkfifo(target)
        return st

    monkeypatch.setattr(mod.os, "stat", racing_stat)
    d = compute_instruction_digest(repo, include_home=False)
    assert swapped is True
    assert d["file_count"] == 0
    assert any("AGENTS.md: not a regular file" in s for s in d["skipped"])


def test_self_session_handoff_records_instruction_digest(self_session_setup):
    service, native, checkpoint = self_session_setup
    repo_dir = Path(native.rows["11111111-1111-4111-8111-111111111111"]["Cwd"])
    (repo_dir / "AGENTS.md").write_text("# Handoff rules v1\n", encoding="utf-8")
    (repo_dir / "CLAUDE.md").symlink_to(repo_dir / "AGENTS.md")
    home_dir = checkpoint.parent / "fake-home"
    home_dir.mkdir(exist_ok=True)
    (home_dir / "AGENTS.md").write_text("# Global rules v1\n", encoding="utf-8")
    service.env["HOME"] = str(home_dir)

    expected = compute_instruction_digest(repo_dir, home=home_dir)
    rec = service.handoff(checkpoint, quiesced=True)
    assert "instruction_digest" in rec
    assert rec["instruction_digest"]["combined_sha256"] == expected["combined_sha256"]
    assert rec["instruction_digest"]["file_count"] == 2
    assert any("CLAUDE.md: same file as AGENTS.md" in s for s in rec["instruction_digest"]["skipped"])
    saved = json.loads(Path(rec["record"]).read_text(encoding="utf-8"))
    assert saved["instruction_digest"]["combined_sha256"] == expected["combined_sha256"]
    assert saved["instruction_digest"]["skipped"] == expected["skipped"]


def test_self_session_handoff_survives_instruction_digest_exception(self_session_setup, monkeypatch):
    """LOW-4: kills M5 — digest failure is best-effort and never blocks handoff."""
    import instruction_digest as mod

    service, _native, checkpoint = self_session_setup
    monkeypatch.setattr(mod, "compute_instruction_digest", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")))
    rec = service.handoff(checkpoint, quiesced=True)
    assert rec["status"] == "awaiting-ack"
    assert "instruction_digest" not in rec


def test_digest_rejects_invalid_root_and_home_inputs(tmp_path):
    import pytest

    repo = tmp_path / "repo"
    repo.mkdir()
    bad_bytes_path = os.fsencode(repo)

    class _BytesPath:
        def __fspath__(self):
            return b"relative"

    class _BadFspath:
        def __fspath__(self):
            raise TypeError("bad fspath")

    for bad in (None, 123, bad_bytes_path, _BytesPath(), _BadFspath(), "", "   ", f"{repo}\x00x"):
        with pytest.raises(ValueError, match="invalid root"):
            compute_instruction_digest(bad, include_home=False)

    for bad_home in (123, bad_bytes_path, "", "   ", f"{tmp_path}\x00h"):
        with pytest.raises(ValueError, match="invalid home"):
            compute_instruction_digest(repo, home=bad_home)


def test_digest_extra_files_validation_and_pathlike_support(tmp_path, monkeypatch):
    import instruction_digest as mod
    import pytest

    repo = tmp_path / "repo"
    repo.mkdir()
    doc = repo / "AGENTS.md"
    doc.write_text("# Extra rules\n", encoding="utf-8")

    # Bare strings, bytes-like objects, and non-iterables must not be iterated char-by-char.
    for bad_collection in (str(doc), os.fsencode(doc), bytearray(b"abc"), memoryview(b"abc"), 42):
        with pytest.raises(ValueError, match="invalid extra_files"):
            compute_instruction_digest(repo, include_home=False, extra_files=bad_collection)

    # Invalid entries inside extra_files fail closed with ValueError.
    for bad_entry in (None, 123, os.fsencode(doc), "", "   ", f"{doc}\x00x"):
        with pytest.raises(ValueError, match="invalid extra_files entry"):
            compute_instruction_digest(repo, include_home=False, extra_files=[bad_entry])

    # Unexpanded leading tilde in extra_files is rejected cleanly.
    real_expanduser = os.path.expanduser
    monkeypatch.setattr(mod.os.path, "expanduser", lambda p: p if str(p).startswith("~") else real_expanduser(p))
    for tilde_path in ("~", "~/AGENTS.md", "~" + os.sep + "AGENTS.md"):
        with pytest.raises(ValueError, match="cannot expand home directory"):
            compute_instruction_digest(repo, include_home=False, extra_files=[tilde_path])

    # PathLike entries work and empty extra_files keeps default-scan behavior.
    res = compute_instruction_digest(repo, include_home=False, extra_files=(doc,))
    assert res["file_count"] == 1
    assert res["files"][0]["scope"] == "explicit"
    assert res["files"][0]["label"] == "AGENTS.md"

    default_res = compute_instruction_digest(repo, include_home=False, extra_files=[])
    assert default_res["file_count"] == 1
    assert default_res["files"][0]["scope"] == "repo"


def test_digest_skips_unresolvable_home_without_scanning_literal_tilde(tmp_path, monkeypatch):
    import instruction_digest as mod
    import pytest

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "AGENTS.md").write_text("repo\n", encoding="utf-8")

    # Place a decoy ~/AGENTS.md under cwd; unresolvable HOME must never read it.
    cwd = tmp_path / "cwd"
    tilde_dir = cwd / "~"
    tilde_dir.mkdir(parents=True)
    (tilde_dir / "AGENTS.md").write_text("decoy\n", encoding="utf-8")
    tilde_sub = tilde_dir / "sub"
    tilde_sub.mkdir()
    (tilde_sub / "AGENTS.md").write_text("decoy-sub\n", encoding="utf-8")
    monkeypatch.chdir(cwd)

    real_expanduser = os.path.expanduser
    monkeypatch.setattr(mod.os.path, "expanduser", lambda p: p if str(p).startswith("~") else real_expanduser(p))
    d = compute_instruction_digest(repo, home=None, include_home=True)
    assert d["file_count"] == 1
    assert [(e["scope"], e["label"]) for e in d["files"]] == [("repo", "AGENTS.md")]

    for tilde_home in ("~", "~/sub", "~" + os.sep + "sub"):
        with pytest.raises(ValueError, match="cannot expand home directory"):
            compute_instruction_digest(repo, home=tilde_home, include_home=True)

    # Unexpanded ~/sub returned for home=None also skips home cleanly.
    monkeypatch.setattr(mod.os.path, "expanduser", lambda p: "~/sub" if p == "~" else real_expanduser(p))
    d_sub = compute_instruction_digest(repo, home=None, include_home=True)
    assert d_sub["file_count"] == 1
    assert [(e["scope"], e["label"]) for e in d_sub["files"]] == [("repo", "AGENTS.md")]

    # Raising during expanduser("~") also skips home cleanly.
    def _boom_expand(p):
        if p == "~":
            raise RuntimeError("no passwd entry")
        return real_expanduser(p)

    monkeypatch.setattr(mod.os.path, "expanduser", _boom_expand)
    d2 = compute_instruction_digest(repo, home=None, include_home=True)
    assert d2["file_count"] == 1
    assert [(e["scope"], e["label"]) for e in d2["files"]] == [("repo", "AGENTS.md")]


def test_read_regular_bytes_invalid_path_fstat_size_race_and_close_error(tmp_path, monkeypatch):
    import instruction_digest as mod

    assert mod._read_regular_bytes(123) == (None, "invalid path")  # type: ignore[arg-type]
    assert mod._read_regular_bytes("a\x00b") == (None, "invalid path")

    target = tmp_path / "AGENTS.md"
    target.write_text("small\n", encoding="utf-8")

    real_fstat = os.fstat
    real_close = os.close
    closed_called = False

    def _oversize_fstat(fd):
        st = real_fstat(fd)
        return os.stat_result((
            st.st_mode,
            st.st_ino,
            st.st_dev,
            st.st_nlink,
            st.st_uid,
            st.st_gid,
            READ_CAP + 1,
            st.st_atime,
            st.st_mtime,
            st.st_ctime,
        ))

    def _failing_close(fd):
        nonlocal closed_called
        closed_called = True
        real_close(fd)
        raise OSError("close failed")

    monkeypatch.setattr(mod.os, "fstat", _oversize_fstat)
    monkeypatch.setattr(mod.os, "close", _failing_close)
    data, err = mod._read_regular_bytes(str(target))
    assert data is None
    assert err == f"exceeds {READ_CAP} byte cap"
    assert closed_called is True


def test_digest_survives_symlink_loops_and_realpath_errors(tmp_path, monkeypatch):
    import errno
    import instruction_digest as mod

    home = tmp_path / "home"
    repo = tmp_path / "repo"
    home.mkdir()
    repo.mkdir()
    (repo / "AGENTS.md").write_text("good\n", encoding="utf-8")

    # Real symlink loops in home and repo must be skipped without crashing.
    (repo / "CLAUDE.md").symlink_to(repo / "GEMINI.md")
    (repo / "GEMINI.md").symlink_to(repo / "CLAUDE.md")
    (home / "AGENTS.md").symlink_to(home / "AGENTS.md")

    d = compute_instruction_digest(repo, home=home)
    assert [(e["scope"], e["label"]) for e in d["files"]] == [("repo", "AGENTS.md")]
    assert any("CLAUDE.md: OSError" in s for s in d["skipped"])
    assert any("GEMINI.md: OSError" in s for s in d["skipped"])
    assert any("~/AGENTS.md: OSError" in s for s in d["skipped"])
    assert not any("broken link" in s for s in d["skipped"])

    # Also verify candidate-loop realpath OSError(ELOOP) handling directly.
    real_realpath = os.path.realpath

    def _loop_realpath(path):
        if os.path.basename(str(path)) == "GEMINI.md":
            raise OSError(errno.ELOOP, "too many levels of symbolic links")
        return real_realpath(path)

    (repo / "CLAUDE.md").unlink()
    (repo / "GEMINI.md").unlink()
    (repo / "GEMINI.md").write_text("trigger\n", encoding="utf-8")
    monkeypatch.setattr(mod.os.path, "realpath", _loop_realpath)
    d2 = compute_instruction_digest(repo, include_home=False)
    assert [(e["scope"], e["label"]) for e in d2["files"]] == [("repo", "AGENTS.md")]
    assert any("GEMINI.md: OSError" in s for s in d2["skipped"])


def test_digest_stat_errors_preserve_error_type_for_candidates_and_extra_files(tmp_path, monkeypatch):
    import errno
    import instruction_digest as mod
    import pytest

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "AGENTS.md").write_text("ok\n", encoding="utf-8")
    target = repo / "GEMINI.md"
    target.write_text("target\n", encoding="utf-8")
    subdir = repo / "subdir"
    subdir.mkdir()

    # Directory passed in extra_files is rejected via stat.S_ISDIR.
    with pytest.raises(ValueError, match="is a directory"):
        compute_instruction_digest(repo, include_home=False, extra_files=[subdir])

    real_stat = os.stat
    cases = [
        (OSError(errno.ELOOP, "too many levels of symbolic links"), "OSError"),
        (PermissionError(errno.EACCES, "permission denied"), "PermissionError"),
    ]
    for exc, expected_name in cases:
        def _fail_stat(path, *args, _exc=exc, **kwargs):
            if os.path.basename(str(path)) == "GEMINI.md":
                raise _exc
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(mod.os, "stat", _fail_stat)
        d = compute_instruction_digest(repo, include_home=False)
        assert [(e["scope"], e["label"]) for e in d["files"]] == [("repo", "AGENTS.md")]
        assert any(f"GEMINI.md: {expected_name}" in s for s in d["skipped"])
        assert not any("broken link" in s for s in d["skipped"])

        with pytest.raises(ValueError, match=f"cannot access .*: {expected_name}"):
            compute_instruction_digest(repo, include_home=False, extra_files=[target])

    for exc in (FileNotFoundError(errno.ENOENT, "missing"), NotADirectoryError(errno.ENOTDIR, "not a dir")):
        def _missing_stat(path, *args, _exc=exc, **kwargs):
            if os.path.basename(str(path)) == "GEMINI.md":
                raise _exc
            return real_stat(path, *args, **kwargs)

        monkeypatch.setattr(mod.os, "stat", _missing_stat)
        d = compute_instruction_digest(repo, include_home=False)
        assert any("GEMINI.md: broken link" in s for s in d["skipped"])

        with pytest.raises(ValueError, match="file does not exist"):
            compute_instruction_digest(repo, include_home=False, extra_files=[target])


def test_digest_survives_unreadable_cursor_rules_and_glob_oserror(tmp_path, monkeypatch):
    import instruction_digest as mod

    repo = tmp_path / "repo"
    rules = repo / ".cursor" / "rules"
    rules.mkdir(parents=True)
    (repo / "AGENTS.md").write_text("ok\n", encoding="utf-8")
    (rules / "rule.mdc").write_text("rule\n", encoding="utf-8")

    # Best-effort chmod 000 check (skipped as effective if running as root).
    rules.chmod(0o000)
    try:
        d = compute_instruction_digest(repo, include_home=False)
        assert any(e["label"] == "AGENTS.md" for e in d["files"])
    finally:
        rules.chmod(0o755)

    # Explicitly exercise glob.glob raising OSError so test holds even under root.
    def _boom_glob(_pattern):
        raise OSError("permission denied")

    monkeypatch.setattr(mod.glob, "glob", _boom_glob)
    d2 = compute_instruction_digest(repo, include_home=False)
    assert [(e["scope"], e["label"]) for e in d2["files"]] == [("repo", "AGENTS.md")]
    assert mod._collect_dir_candidates("bad\x00dir", "repo", "") == []
