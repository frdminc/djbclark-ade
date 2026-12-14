"""Tests for bin/ade-memory-eval and bin/ade_memory_eval.py (docs/memory-eval.md).

All tests run against isolated fixture stores under tmp_path with injected `now`,
never touching the real home directory or network.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_memory_eval as me  # noqa: E402

# Fixed reference clock: 2026-12-14T12:00:00Z
NOW = 1_797_249_600.0
DAY = 86400.0
FAKE_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _git(repo: Path, *args: str, ts: float | None = None) -> None:
    env = me._clean_git_env()
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    })
    if ts is not None:
        stamp = f"{int(ts)} +0000"
        env["GIT_AUTHOR_DATE"] = stamp
        env["GIT_COMMITTER_DATE"] = stamp
    r = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert r.returncode == 0, f"git {args} failed: {r.stderr}"


def _init_git(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")


def _run_cli(argv: list[str], *, now: float = NOW) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = me.main(argv, now=now)
    return rc, out.getvalue(), err.getvalue()


def _tree_snapshot(root: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            snap[rel] = (0, "symlink:" + os.readlink(p))
        elif p.is_file():
            data = p.read_bytes()
            snap[rel] = (len(data), hashlib.sha256(data).hexdigest())
        elif p.is_dir():
            snap[rel] = (-1, "dir")
    return snap


# ---------------------------------------------------------------- entry & date parsing

def test_parse_hermes_section_delimiters_and_prose_section_sign():
    today = me.datetime.date(2026, 12, 14)
    hermes_text = (
        "Fresh fact verified 2026-12-01\n"
        "§\n"
        "Old fact from 2025-01-10\n"
        "§\n"
        "Undated immortal preference\n"
    )
    spans = me.parse_markdown_entries(hermes_text, today)
    assert len(spans) == 3
    assert [(s.line, s.latest_date) for s in spans] == [
        (1, me.datetime.date(2026, 12, 1)),
        (3, me.datetime.date(2025, 1, 10)),
        (5, None),
    ]

    # Inline section reference (§C9) must NOT split a frontmatter note.
    prose_note = (
        "---\n"
        "title: design\n"
        "date: 2026-12-10\n"
        "---\n"
        "See §C9 and §B1 for details.\n"
    )
    spans2 = me.parse_markdown_entries(prose_note, today)
    assert len(spans2) == 1
    assert spans2[0].line == 1
    assert spans2[0].latest_date == me.datetime.date(2026, 12, 10)


def test_parse_bullets_headings_code_fences_and_future_dates():
    today = me.datetime.date(2026, 12, 14)
    bullets_text = (
        "# Notes\n"
        "- Updated on 2026-12-01\n"
        "- Stale item from 2025-05-01\n"
        "  continuation with future target 2030-02-24 and invalid 2026-02-31\n"
        "- Immortal bullet with only fenced date:\n"
        "```text\n"
        "2026-12-12\n"
        "```\n"
    )
    spans = me.parse_markdown_entries(bullets_text, today)
    assert [(s.line, s.latest_date) for s in spans] == [
        (2, me.datetime.date(2026, 12, 1)),
        (3, me.datetime.date(2025, 5, 1)),
        (5, None),
    ]

    headings_text = (
        "# Top\n"
        "## First\n"
        "Checked 2026-11-30\n"
        "## Second\n"
        "No date here\n"
    )
    hspans = me.parse_markdown_entries(headings_text, today)
    assert [(s.line, s.latest_date) for s in hspans] == [
        (2, me.datetime.date(2026, 11, 30)),
        (4, None),
    ]


# ---------------------------------------------------------------- healthy vs warning stores

def test_healthy_git_store_exits_zero(tmp_path: Path):
    store = tmp_path / "healthy-mem"
    _init_git(store)
    (store / "a.md").write_text("---\ndate: 2026-12-01\n---\nFresh fact A\n")
    (store / "old.md").write_text("---\ndate: 2026-11-20\n---\nTemporary fact\n")
    _git(store, "add", ".", ts=NOW - 10 * DAY)
    _git(store, "commit", "-m", "add initial notes", ts=NOW - 10 * DAY)

    (store / "b.md").write_text("---\ndate: 2026-12-10\n---\nFresh fact B\n")
    (store / "old.md").unlink()
    _git(store, "add", "-A", ts=NOW - 2 * DAY)
    _git(store, "commit", "-m", "prune old note and add b", ts=NOW - 2 * DAY)

    rc, out, err = _run_cli(["--home", str(tmp_path / "empty-home"), "--json", str(store)])
    assert err == ""
    assert rc == me.EXIT_OK
    data = json.loads(out)
    assert data["summary"]["total_warnings"] == 0
    st = data["stores"][0]
    assert st["healthy"] is True
    assert st["staleness"]["stale_entries"] == 0
    assert st["staleness"]["undated_entries"] == 0
    assert st["forgetting"]["method"] == "git"
    assert st["forgetting"]["append_only"] is False
    assert st["forgetting"]["files_deleted"] == 1
    assert st["forgetting"]["lines_deleted"] > 0
    assert st["forgetting"]["forgetting_ratio"] > 0.0


def test_append_only_git_store_and_high_churn(tmp_path: Path):
    store = tmp_path / "append-only"
    _init_git(store)
    target = store / "log.md"
    for i in range(5):
        with target.open("a", encoding="utf-8") as fh:
            fh.write(f"- Entry {i} on 2026-12-0{i + 1}\n")
        _git(store, "add", "log.md", ts=NOW - (10 - i) * DAY)
        _git(store, "commit", "-m", f"append {i}", ts=NOW - (10 - i) * DAY)

    rc, out, _ = _run_cli(["--home", str(tmp_path / "empty-home"), "--json", str(store)])
    assert rc == me.EXIT_WARN
    st = json.loads(out)["stores"][0]
    codes = {w["code"] for w in st["warnings"]}
    assert "append_only" in codes
    assert "high_churn" in codes
    assert st["forgetting"]["append_only"] is True
    assert st["forgetting"]["forgetting_ratio"] == 0.0
    assert st["churn"]["high_churn_file_count"] == 1
    assert st["churn"]["high_churn_files"][0]["revisions"] == 5


def test_single_commit_git_store_not_flagged_append_only(tmp_path: Path):
    store = tmp_path / "one-commit"
    _init_git(store)
    (store / "only.md").write_text("---\ndate: 2026-12-10\n---\nInitial note\n")
    _git(store, "add", ".", ts=NOW - 2 * DAY)
    _git(store, "commit", "-m", "initial", ts=NOW - 2 * DAY)

    rc, out, _ = _run_cli(["--home", str(tmp_path / "empty-home"), "--json", str(store)])
    assert rc == me.EXIT_OK
    st = json.loads(out)["stores"][0]
    assert st["forgetting"]["commits_in_window"] == 1
    assert st["forgetting"]["append_only"] is False


def test_non_git_mtime_trend_detects_suspected_append_only(tmp_path: Path):
    store = tmp_path / "non-git-mem"
    store.mkdir()
    # 4 old untouched notes + 2 recent additions => >=5 files, >30d span, >=50% old, recent write
    for i in range(4):
        p = store / f"old_{i}.md"
        p.write_text("---\ndate: 2025-01-01\n---\nOld fact\n")
        os.utime(p, (NOW - 150 * DAY, NOW - 150 * DAY))
    for i in range(2):
        p = store / f"new_{i}.md"
        p.write_text("---\ndate: 2026-12-10\n---\nNew fact\n")
        os.utime(p, (NOW - 2 * DAY, NOW - 2 * DAY))

    rc, out, _ = _run_cli(["--home", str(tmp_path / "empty-home"), "--json", str(store)])
    assert rc == me.EXIT_WARN
    st = json.loads(out)["stores"][0]
    codes = {w["code"] for w in st["warnings"]}
    assert st["forgetting"]["method"] == "mtime_size_trend"
    assert st["forgetting"]["append_only_suspected"] is True
    assert "append_only_suspected" in codes
    assert "stale_entries_high" in codes
    assert st["staleness"]["stale_entries"] == 4
    assert len(st["staleness"]["stale_locations"]) == 4


def test_hermes_config_char_limits_and_cap_pressure(tmp_path: Path):
    home = tmp_path / "home"
    (home / ".hermes" / "memories").mkdir(parents=True)
    # Include nested block with decoy key and a secret key that must never be parsed/leaked.
    (home / ".hermes" / "config.yaml").write_text(
        "api_key: SECRET_MUST_NOT_LEAK_XYZ\n"
        "memory:\n"
        "  nested:\n"
        "    memory_char_limit: 999999\n"
        "  memory_char_limit: 100\n"
        "  user_char_limit: 100\n"
    )
    # 85 chars (>=80% pressure) in MEMORY.md, 110 chars (>=100% exceeded) in USER.md
    (home / ".hermes" / "memories" / "MEMORY.md").write_text("2026-12-10 " + "a" * 74)
    (home / ".hermes" / "memories" / "USER.md").write_text("2026-12-10 " + "b" * 99)

    rc, out, _ = _run_cli(["--home", str(home), "--json"])
    assert rc == me.EXIT_WARN
    assert "SECRET_MUST_NOT_LEAK_XYZ" not in out
    data = json.loads(out)
    st = data["stores"][0]
    assert st["name"] == "hermes"
    caps_by_name = {Path(c["path"]).name: c for c in st["caps"]}
    assert caps_by_name["MEMORY.md"]["limit"] == 100
    assert caps_by_name["MEMORY.md"]["status"] == "pressure"
    assert caps_by_name["MEMORY.md"]["source"].endswith("config.yaml")
    assert caps_by_name["USER.md"]["limit"] == 100
    assert caps_by_name["USER.md"]["status"] == "exceeded"
    codes = {w["code"] for w in st["warnings"]}
    assert "cap_pressure" in codes
    assert "cap_exceeded" in codes


def test_default_discovery_deduplicates_symlinks_and_skips_empty(tmp_path: Path):
    home = tmp_path / "home"
    main_mem = home / "notes" / "main"
    empty_bm = home / "notes" / "empty"
    main_mem.mkdir(parents=True)
    empty_bm.mkdir(parents=True)
    (main_mem / "note.md").write_text("---\ndate: 2026-12-10\n---\nFresh\n")

    # Basic Memory config pointing at main_mem + empty_bm
    bm_dir = home / ".basic-memory"
    bm_dir.mkdir(parents=True)
    (bm_dir / "config.json").write_text(json.dumps({
        "cloud_api_key": "DO_NOT_EMIT_BM_KEY",
        "projects": {
            "main": {"path": str(main_mem)},
            "empty-proj": {"path": str(empty_bm)},
        },
    }))

    # Claude project dir 1: symlink to main_mem (must be deduplicated)
    proj1 = home / ".claude" / "projects" / "-Users-test"
    proj1.mkdir(parents=True)
    (proj1 / "memory").symlink_to(main_mem)

    # Claude project dir 2: distinct non-empty dir with over-cap MEMORY.md (>200 lines)
    proj2_mem = home / ".claude" / "projects" / "-Users-test-app" / "memory"
    proj2_mem.mkdir(parents=True)
    (proj2_mem / "MEMORY.md").write_text("\n".join(f"- 2026-12-10 item {i}" for i in range(205)) + "\n")

    # Claude project dir 3: empty (must be skipped)
    (home / ".claude" / "projects" / "-Users-test-empty" / "memory").mkdir(parents=True)

    rc, out, _ = _run_cli(["--home", str(home), "--json"])
    assert rc == me.EXIT_WARN
    assert "DO_NOT_EMIT_BM_KEY" not in out
    data = json.loads(out)
    names = [s["name"] for s in data["stores"]]
    assert names == ["basic-memory:main", "claude:-Users-test-app"]
    assert data["summary"]["skipped_empty_stores"] == 2
    app_store = data["stores"][1]
    assert app_store["caps"][0]["unit"] == "lines"
    assert app_store["caps"][0]["limit"] == 200
    assert app_store["caps"][0]["status"] == "exceeded"


def test_explicit_glob_and_cli_cap_overrides(tmp_path: Path):
    d = tmp_path / "mix"
    d.mkdir()
    (d / "keep_1.md").write_text("2026-12-10 " + "x" * 50)
    (d / "keep_2.md").write_text("2026-12-10 " + "y" * 10)
    (d / "ignore.md").write_text("undated text that glob excludes")

    rc, out, _ = _run_cli([
        "--home", str(tmp_path / "no-home"),
        "--char-limit", "50",
        "--json",
        str(d / "keep_*.md"),
    ])
    assert rc == me.EXIT_WARN
    data = json.loads(out)
    assert len(data["stores"]) == 1
    st = data["stores"][0]
    assert st["file_count"] == 2
    assert st["staleness"]["undated_entries"] == 0
    assert any(c["status"] == "exceeded" and c["source"] == "cli" for c in st["caps"])


# ---------------------------------------------------------------- hygiene, errors, read-only wrapper

def test_never_emits_memory_contents_and_scrubs_filenames(tmp_path: Path):
    store = tmp_path / "hygiene"
    store.mkdir()
    sentinel_body = "SUPER_PRIVATE_MEMORY_SENTINEL_948271"
    # Filename containing a GitHub token shape and a control char (tab)
    tricky = store / f"note_{FAKE_TOKEN}\tname.md"
    tricky.write_text(f"---\ntitle: {sentinel_body}\ndate: 2024-01-01\n---\n{sentinel_body}\n")

    for extra in ([], ["--json"]):
        rc, out, err = _run_cli(["--home", str(tmp_path / "no-home"), *extra, str(store)])
        assert err == ""
        assert rc == me.EXIT_WARN
        assert sentinel_body not in out
        assert FAKE_TOKEN not in out
        assert "\tname.md" not in out
        assert "[redacted]" in out


def test_usage_and_unreadable_errors(tmp_path: Path):
    rc, _, err = _run_cli(["--stale-warn-ratio", "1.5"])
    assert rc == me.EXIT_USAGE
    assert "0.0 and 1.0" in err

    rc, _, err = _run_cli(["--char-limit", "0"])
    assert rc == me.EXIT_USAGE
    assert "> 0" in err

    # Missing explicit path -> exit 3
    rc, out, _ = _run_cli(["--home", str(tmp_path), "--json", str(tmp_path / "does-not-exist")])
    assert rc == me.EXIT_ERROR
    assert json.loads(out)["summary"]["error_count"] == 1

    # Unmatched glob -> exit 3
    rc, out, _ = _run_cli(["--home", str(tmp_path), "--json", str(tmp_path / "*.md")])
    assert rc == me.EXIT_ERROR
    assert json.loads(out)["summary"]["error_count"] == 1

    # Corrupt basic-memory config.json -> exit 3
    home = tmp_path / "bad-home"
    (home / ".basic-memory").mkdir(parents=True)
    (home / ".basic-memory" / "config.json").write_text("{not valid json")
    rc, out, _ = _run_cli(["--home", str(home), "--json"])
    assert rc == me.EXIT_ERROR
    assert json.loads(out)["summary"]["error_count"] == 1

    # Non-regular file (FIFO) is never opened and returns exit 3
    fifo_dir = tmp_path / "fifo-store"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "hang.md")
    (fifo_dir / "ok.md").write_text("---\ndate: 2026-12-10\n---\nSafe\n")
    rc, out, _ = _run_cli(["--home", str(tmp_path / "no-home"), "--json", str(fifo_dir)])
    assert rc == me.EXIT_ERROR
    data = json.loads(out)
    assert data["stores"][0]["file_count"] == 1
    assert any("not a regular file" in e for e in data["errors"])


def test_unreadable_directory_propagates_traversal_error(tmp_path: Path):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return

    # 1. Explicit store with an unreadable subdirectory still evaluates readable sibling and exits 3.
    store = tmp_path / "partial-store"
    sub = store / "locked"
    sub.mkdir(parents=True)
    (store / "ok.md").write_text("---\ndate: 2026-12-10\n---\nReadable\n")
    (sub / "hidden.md").write_text("---\ndate: 2025-01-01\n---\nLocked\n")

    # 2. Completely unreadable explicit store must exit 3 (never healthy exit 0).
    locked_root = tmp_path / "locked-root"
    locked_root.mkdir()
    (locked_root / "secret.md").write_text("---\ndate: 2025-01-01\n---\nLocked\n")

    # 3. Default discovery with an unreadable Claude memory dir must exit 3 and not count as empty.
    home = tmp_path / "home"
    claude_mem = home / ".claude" / "projects" / "-Users-locked" / "memory"
    claude_mem.mkdir(parents=True)
    (claude_mem / "note.md").write_text("---\ndate: 2026-12-10\n---\nLocked\n")

    sub.chmod(0o000)
    locked_root.chmod(0o000)
    claude_mem.chmod(0o000)
    try:
        rc1, out1, _ = _run_cli(["--home", str(tmp_path / "no-home"), "--json", str(store)])
        assert rc1 == me.EXIT_ERROR
        d1 = json.loads(out1)
        assert d1["stores"][0]["file_count"] == 1
        assert d1["summary"]["error_count"] >= 1

        rc2, out2, _ = _run_cli(["--home", str(tmp_path / "no-home"), "--json", str(locked_root)])
        assert rc2 == me.EXIT_ERROR
        d2 = json.loads(out2)
        assert d2["summary"]["error_count"] >= 1

        rc3, out3, _ = _run_cli(["--home", str(home), "--json"])
        assert rc3 == me.EXIT_ERROR
        d3 = json.loads(out3)
        assert d3["summary"]["error_count"] >= 1
        assert d3["summary"]["skipped_empty_stores"] == 0
    finally:
        sub.chmod(0o755)
        locked_root.chmod(0o755)
        claude_mem.chmod(0o755)


def test_untracked_store_inside_git_repo_uses_mtime_fallback(tmp_path: Path):
    repo = tmp_path / "enclosing-repo"
    _init_git(repo)
    (repo / "README.md").write_text("repo root\n")
    (repo / ".gitignore").write_text("local-mem/\n")
    _git(repo, "add", "README.md", ".gitignore", ts=NOW - 20 * DAY)
    _git(repo, "commit", "-m", "init enclosing repo", ts=NOW - 20 * DAY)

    # Untracked/gitignored store inside enclosing git repo must fall back to mtime_size_trend.
    untracked = repo / "local-mem"
    untracked.mkdir()
    for i in range(4):
        p = untracked / f"old_{i}.md"
        p.write_text("---\ndate: 2025-01-01\n---\nOld fact\n")
        os.utime(p, (NOW - 150 * DAY, NOW - 150 * DAY))
    for i in range(2):
        p = untracked / f"new_{i}.md"
        p.write_text("---\ndate: 2026-12-10\n---\nNew fact\n")
        os.utime(p, (NOW - 2 * DAY, NOW - 2 * DAY))

    rc, out, _ = _run_cli(["--home", str(tmp_path / "no-home"), "--json", str(untracked)])
    assert rc == me.EXIT_WARN
    st = json.loads(out)["stores"][0]
    assert st["forgetting"]["method"] == "mtime_size_trend"
    assert st["forgetting"]["append_only_suspected"] is True
    assert "append_only_suspected" in {w["code"] for w in st["warnings"]}

    # Contrast: a genuinely tracked store with only older commits outside window stays method=git.
    tracked = repo / "tracked-mem"
    tracked.mkdir()
    (tracked / "note.md").write_text("---\ndate: 2026-12-10\n---\nTracked note\n")
    _git(repo, "add", "tracked-mem/note.md", ts=NOW - 200 * DAY)
    _git(repo, "commit", "-m", "old tracked memory commit", ts=NOW - 200 * DAY)

    rc2, out2, _ = _run_cli(["--home", str(tmp_path / "no-home"), "--window-days", "30", "--json", str(tracked)])
    assert rc2 == me.EXIT_OK
    st2 = json.loads(out2)["stores"][0]
    assert st2["forgetting"]["method"] == "git"
    assert st2["forgetting"]["commits_in_window"] == 0


def test_wrapper_end_to_end_is_strictly_readonly(tmp_path: Path):
    home = tmp_path / "home"
    mem = home / ".hermes" / "memories"
    mem.mkdir(parents=True)
    (home / ".hermes" / "config.yaml").write_text("memory:\n  memory_char_limit: 5000\n")
    (mem / "MEMORY.md").write_text("2026-12-10 Healthy entry\n")

    # Copy wrapper + module into a clean dir to prove `-I` + dont_write_bytecode leaves no __pycache__.
    iso_bin = tmp_path / "iso_bin"
    iso_bin.mkdir()
    iso_wrapper = iso_bin / "ade-memory-eval"
    iso_wrapper.write_bytes((ROOT / "bin" / "ade-memory-eval").read_bytes())
    iso_wrapper.chmod(0o755)
    (iso_bin / "ade_memory_eval.py").write_bytes((ROOT / "bin" / "ade_memory_eval.py").read_bytes())

    before = _tree_snapshot(home)
    for exe in (ROOT / "bin" / "ade-memory-eval", iso_wrapper):
        r = subprocess.run(
            [str(exe), "--home", str(home)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r.returncode == me.EXIT_OK, r.stderr + r.stdout
        assert "summary: 1 stores, 0 with warnings" in r.stdout
        assert "Healthy entry" not in r.stdout
    assert _tree_snapshot(home) == before
    assert not (iso_bin / "__pycache__").exists()
