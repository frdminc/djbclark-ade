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
import shutil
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
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    })
    if ts is not None:
        stamp = f"{int(ts)} +0000"
        env["GIT_AUTHOR_DATE"] = stamp
        env["GIT_COMMITTER_DATE"] = stamp
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False, env=env)
    assert r.returncode == 0, f"git {args} failed: {r.stderr}"


def _init_git(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")


def _run_cli(argv: list[str], *, now: float = NOW) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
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


# ---------------------------------------------------------------- Finding 1: offline Git & promisor clones

def test_promisor_clone_writes_zero_git_objects(tmp_path: Path):
    origin = tmp_path / "origin"
    _init_git(origin)
    _git(origin, "config", "uploadpack.allowFilter", "true")
    (origin / "note.md").write_text("---\ndate: 2026-12-10\n---\nFresh note\n")
    _git(origin, "add", "note.md", ts=NOW - 5 * DAY)
    _git(origin, "commit", "-m", "initial", ts=NOW - 5 * DAY)

    clone = tmp_path / "promisor-clone"
    _git(tmp_path, "clone", "--filter=blob:none", "--no-checkout", f"file://{origin}", str(clone))
    (clone / "local.md").write_text("---\ndate: 2026-12-10\n---\nLocal file\n")

    obj_dir = clone / ".git" / "objects"
    before_objs = sorted(p.relative_to(obj_dir).as_posix() for p in obj_dir.rglob("*") if p.is_file())

    rc, out, err = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(clone)])
    assert err == ""
    assert rc == me.EXIT_OK
    after_objs = sorted(p.relative_to(obj_dir).as_posix() for p in obj_dir.rglob("*") if p.is_file())
    assert after_objs == before_objs
    st = json.loads(out)["stores"][0]
    assert st["forgetting"]["method"] == "unavailable"
    assert st["forgetting"]["reason"] == "partial_clone"


# ---------------------------------------------------------------- Finding 2: symlink isolation & descriptor reads

def test_symlinks_never_escape_selected_roots(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "secret.md"
    secret_file.write_text("---\ndate: 2024-01-01\n---\nOUTSIDE_CANARY_9911\n")

    inside = tmp_path / "inside"
    inside.mkdir()
    (inside / "ok.md").write_text("---\ndate: 2026-12-10\n---\nInside note\n")
    (inside / "raw.txt").write_text("NOT_MARKDOWN_CANARY\n")
    (inside / "sublink").symlink_to(outside)
    (inside / "filelink.md").symlink_to(secret_file)

    # 1. Glob `inside/**/*.md` must not follow nested dir symlink or file symlink.
    rc1, out1, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(inside / "**" / "*.md")])
    assert rc1 == me.EXIT_OK
    assert "OUTSIDE_CANARY_9911" not in out1
    assert "secret.md" not in out1
    assert json.loads(out1)["stores"][0]["file_count"] == 1

    # 2. Plain directory scan must skip both directory and Markdown file symlinks.
    rc2, out2, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(inside)])
    assert rc2 == me.EXIT_OK
    assert "OUTSIDE_CANARY_9911" not in out2
    assert json.loads(out2)["stores"][0]["file_count"] == 1

    # 3. Glob `inside/*` filters to regular Markdown only (ignores raw.txt and symlinks).
    rc3, out3, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(inside / "*")])
    assert rc3 == me.EXIT_OK
    assert "raw.txt" not in out3
    assert json.loads(out3)["stores"][0]["file_count"] == 1

    # 4. Explicit file symlink is refused on opened descriptor (O_NOFOLLOW -> exit 3).
    rc4, out4, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(inside / "filelink.md")])
    assert rc4 == me.EXIT_ERROR
    assert "OUTSIDE_CANARY_9911" not in out4
    assert json.loads(out4)["stores"][0]["file_count"] == 0

    # 5. Default Claude discovery skips unconfigured root symlinks; configured Basic Memory root is scanned once.
    home = tmp_path / "home"
    bm_root = home / "configured-mem"
    bm_root.mkdir(parents=True)
    (bm_root / "ok.md").write_text("---\ndate: 2026-12-10\n---\nConfigured note\n")
    (home / ".basic-memory").mkdir(parents=True)
    (home / ".basic-memory" / "config.json").write_text(json.dumps({"projects": {"main": {"path": str(bm_root)}}}))
    evil_claude = home / ".claude" / "projects" / "-Users-evil"
    evil_claude.mkdir(parents=True)
    (evil_claude / "memory").symlink_to(outside)
    dup_claude = home / ".claude" / "projects" / "-Users-main"
    dup_claude.mkdir(parents=True)
    (dup_claude / "memory").symlink_to(bm_root)

    rc5, out5, _ = _run_cli(["--home", str(home), "--json"])
    assert rc5 == me.EXIT_OK
    assert "OUTSIDE_CANARY_9911" not in out5
    assert "outside" not in out5
    data5 = json.loads(out5)
    assert [s["name"] for s in data5["stores"]] == ["basic-memory:main"]


# ---------------------------------------------------------------- Finding 3: strict privacy contract

def test_privacy_never_emits_note_text_dates_or_raw_cli_args(tmp_path: Path):
    store = tmp_path / "privacy"
    store.mkdir()
    body_canary = "SUPER_PRIVATE_MEMORY_SENTINEL_948271"
    note_date = "2024-03-17"
    tricky = store / f"note_{FAKE_TOKEN}\tname.md"
    tricky.write_text(f"---\ntitle: {body_canary}\ndate: {note_date}\n---\n{body_canary}\n")

    for extra in ([], ["--json"]):
        rc, out, err = _run_cli(["--home", str(tmp_path / "empty"), *extra, str(store)])
        assert err == ""
        assert rc == me.EXIT_WARN
        assert body_canary not in out
        assert note_date not in out
        assert FAKE_TOKEN not in out
        assert "\tname.md" not in out
        assert "[redacted]" in out

    # JSON stale locations contain only path, line, age_days (never date).
    _, jout, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(store)])
    loc = json.loads(jout)["stores"][0]["staleness"]["stale_locations"][0]
    assert set(loc.keys()) == {"path", "line", "age_days"}
    assert loc["line"] == 1
    assert loc["age_days"] > 900

    # Argparse & flag validation errors never echo untrusted CLI argument values.
    rc_u1, out_u1, err_u1 = _run_cli(["--unknown-flag=SECRET_CLI_CANARY_1"])
    assert rc_u1 == me.EXIT_USAGE
    assert "SECRET_CLI_CANARY_1" not in out_u1 + err_u1

    rc_u2, out_u2, err_u2 = _run_cli(["--max-age-days", "SECRET_CLI_CANARY_2"])
    assert rc_u2 == me.EXIT_USAGE
    assert "SECRET_CLI_CANARY_2" not in out_u2 + err_u2


# ---------------------------------------------------------------- Finding 4: strict config rejection (exit 2)

def test_hermes_and_basic_memory_config_errors_exit_2(tmp_path: Path):
    # Unsupported or malformed Hermes YAML forms must exit 2 (never silent 5000 or traceback).
    bad_hermes_configs = [
        "memory: {memory_char_limit: 4321}\n",
        "\ufeff\"memory\":\n  \"memory_char_limit\": 4321\n",
        "memory:\n  memory_char_limit: '4321\"\n",
        "memory:\n  memory_char_limit: " + ("9" * 5000) + "\n",
        "memory:\n  - memory_char_limit\n",
        "memory:\n  memory_char_limit: 0\n",
    ]
    for idx, content in enumerate(bad_hermes_configs):
        h = tmp_path / f"bad-hermes-{idx}"
        (h / ".hermes" / "memories").mkdir(parents=True)
        (h / ".hermes" / "memories" / "MEMORY.md").write_text("2026-12-10 ok\n")
        (h / ".hermes" / "config.yaml").write_text(content, encoding="utf-8")
        rc, out, err = _run_cli(["--home", str(h), "--json"])
        assert rc == me.EXIT_USAGE, f"case {idx}: rc={rc} out={out} err={err}"
        assert out == ""
        assert "Traceback" not in err

    # Valid Hermes plain block mapping with BOM + nested decoy key works cleanly.
    good_h = tmp_path / "good-hermes"
    (good_h / ".hermes" / "memories").mkdir(parents=True)
    (good_h / ".hermes" / "config.yaml").write_text(
        "\ufeffapi_key: SECRET_MUST_NOT_LEAK\n"
        "memory:\n"
        "  nested:\n"
        "    memory_char_limit: 999999\n"
        "  memory_char_limit: 100\n"
        "  user_char_limit: 100\n",
        encoding="utf-8",
    )
    (good_h / ".hermes" / "memories" / "MEMORY.md").write_text("2026-12-10 " + "a" * 74)
    (good_h / ".hermes" / "memories" / "USER.md").write_text("2026-12-10 " + "b" * 99)
    rc_g, out_g, _ = _run_cli(["--home", str(good_h), "--json"])
    assert rc_g == me.EXIT_WARN
    assert "SECRET_MUST_NOT_LEAK" not in out_g
    caps = {Path(c["path"]).name: c for c in json.loads(out_g)["stores"][0]["caps"]}
    assert caps["MEMORY.md"]["limit"] == 100 and caps["MEMORY.md"]["status"] == "pressure"
    assert caps["USER.md"]["limit"] == 100 and caps["USER.md"]["status"] == "exceeded"

    # Malformed Basic Memory config.json (deep JSON, embedded NUL path, invalid JSON) -> exit 2, no traceback.
    bad_bm_configs = [
        "{not valid json",
        ("[" * 2000) + ("]" * 2000),
        json.dumps({"projects": {"bad": {"path": "/tmp/a\x00b"}}}),
    ]
    for idx, content in enumerate(bad_bm_configs):
        h = tmp_path / f"bad-bm-{idx}"
        (h / ".basic-memory").mkdir(parents=True)
        (h / ".basic-memory" / "config.json").write_text(content, encoding="utf-8")
        rc, out, err = _run_cli(["--home", str(h), "--json"])
        assert rc == me.EXIT_USAGE, f"bm case {idx}: rc={rc} out={out} err={err}"
        assert out == ""
        assert "Traceback" not in err


# ---------------------------------------------------------------- Finding 5: date precedence, renames, snapshot

def test_frontmatter_date_takes_precedence_over_body_dates():
    today = me.datetime.date(2026, 12, 14)
    note = (
        "---\n"
        "title: old rule\n"
        "date: 2025-01-01\n"
        "---\n"
        "Mentioned in a meeting on 2026-12-10, still never re-verified.\n"
    )
    entries = me.parse_markdown_entries(note, today)
    assert entries == [(1, (today - me.datetime.date(2025, 1, 1)).days)]

    # Frontmatter without recognized date keys falls back to body date.
    note_no_fm_date = "---\ntitle: misc\n---\nChecked 2026-12-10.\n"
    assert me.parse_markdown_entries(note_no_fm_date, today) == [(1, 4)]


def test_parse_hermes_sections_bullets_headings_and_fences():
    today = me.datetime.date(2026, 12, 14)
    hermes_text = "Fresh 2026-12-01\n§\nOld 2025-01-10\n§\nUndated\n"
    assert me.parse_markdown_entries(hermes_text, today) == [
        (1, 13),
        (3, (today - me.datetime.date(2025, 1, 10)).days),
        (5, None),
    ]
    # Inline prose §C9 does not split a frontmatter note.
    assert me.parse_markdown_entries("---\ndate: 2026-12-10\n---\nSee §C9.\n", today) == [(1, 4)]

    # Bullets ignore fenced code dates and future dates (> today + 1d).
    bullets = (
        "# Notes\n"
        "- Updated 2026-12-01\n"
        "- Stale 2025-05-01 target 2030-02-24 invalid 2026-02-31\n"
        "- Fenced only:\n```text\n2026-12-12\n```\n"
    )
    assert me.parse_markdown_entries(bullets, today) == [
        (2, 13),
        (3, (today - me.datetime.date(2025, 5, 1)).days),
        (4, None),
    ]


def test_git_rename_counted_as_move_not_deletion(tmp_path: Path):
    store = tmp_path / "rename-store"
    _init_git(store)
    (store / "a.md").write_text("---\ndate: 2026-12-10\n---\nLine one\nLine two\n")
    _git(store, "add", "a.md", ts=NOW - 10 * DAY)
    _git(store, "commit", "-m", "add a", ts=NOW - 10 * DAY)

    _git(store, "mv", "a.md", "b.md", ts=NOW - 2 * DAY)
    _git(store, "commit", "-m", "rename a to b", ts=NOW - 2 * DAY)

    rc, out, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(store)])
    assert rc == me.EXIT_OK
    forg = json.loads(out)["stores"][0]["forgetting"]
    assert forg["method"] == "git"
    assert forg["files_moved"] == 1
    assert forg["files_deleted"] == 0
    assert forg["lines_deleted"] == 0
    assert forg["forgetting_ratio"] == 0.0
    assert forg["append_only"] is False


def test_non_git_and_untracked_subdir_report_snapshot_unknown_forgetting(tmp_path: Path):
    repo = tmp_path / "enclosing"
    _init_git(repo)
    (repo / ".gitignore").write_text("local-mem/\n")
    _git(repo, "add", ".gitignore", ts=NOW - 20 * DAY)
    _git(repo, "commit", "-m", "init", ts=NOW - 20 * DAY)

    untracked = repo / "local-mem"
    untracked.mkdir()
    for i in range(4):
        p = untracked / f"old_{i}.md"
        p.write_text("---\ndate: 2026-12-10\n---\nFact\n")
        os.utime(p, (NOW - 150 * DAY, NOW - 150 * DAY))
    for i in range(2):
        p = untracked / f"new_{i}.md"
        p.write_text("---\ndate: 2026-12-10\n---\nFact\n")
        os.utime(p, (NOW - 2 * DAY, NOW - 2 * DAY))

    rc, out, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(untracked)])
    assert rc == me.EXIT_OK
    st = json.loads(out)["stores"][0]
    assert st["forgetting"]["method"] == "snapshot"
    assert st["forgetting"]["status"] == "unknown"
    assert st["forgetting"]["append_only"] is False
    assert st["forgetting"]["old_mtime_files"] == 4
    assert st["forgetting"]["fresh_mtime_files"] == 2
    assert st["forgetting"]["median_bytes"] > 0


# ---------------------------------------------------------------- baseline Git health, errors, read-only wrapper

def test_healthy_vs_append_only_and_churn_git_stores(tmp_path: Path):
    # Healthy: additions + real deletions
    healthy = tmp_path / "healthy"
    _init_git(healthy)
    (healthy / "a.md").write_text("---\ndate: 2026-12-01\n---\nFact A\n")
    (healthy / "old.md").write_text("---\ndate: 2026-11-20\n---\nTemp\n")
    _git(healthy, "add", ".", ts=NOW - 10 * DAY)
    _git(healthy, "commit", "-m", "add", ts=NOW - 10 * DAY)
    (healthy / "old.md").unlink()
    _git(healthy, "add", "-A", ts=NOW - 2 * DAY)
    _git(healthy, "commit", "-m", "prune", ts=NOW - 2 * DAY)
    rc, out, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(healthy)])
    assert rc == me.EXIT_OK
    forg = json.loads(out)["stores"][0]["forgetting"]
    assert forg["files_deleted"] == 1 and forg["forgetting_ratio"] > 0.0 and forg["append_only"] is False

    # Append-only + high churn
    ao = tmp_path / "append-only"
    _init_git(ao)
    for i in range(5):
        with (ao / "log.md").open("a", encoding="utf-8") as fh:
            fh.write(f"- Entry {i} on 2026-12-0{i + 1}\n")
        _git(ao, "add", "log.md", ts=NOW - (10 - i) * DAY)
        _git(ao, "commit", "-m", f"append {i}", ts=NOW - (10 - i) * DAY)
    rc2, out2, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(ao)])
    assert rc2 == me.EXIT_WARN
    st2 = json.loads(out2)["stores"][0]
    assert {"append_only", "high_churn"} <= {w["code"] for w in st2["warnings"]}


def test_traversal_fifo_oversized_and_missing_errors(tmp_path: Path):
    # Missing path & unmatched glob -> exit 3
    rc_m, _, _ = _run_cli(["--home", str(tmp_path), "--json", str(tmp_path / "missing")])
    assert rc_m == me.EXIT_ERROR
    rc_g, _, _ = _run_cli(["--home", str(tmp_path), "--json", str(tmp_path / "*.md")])
    assert rc_g == me.EXIT_ERROR

    # FIFO passed explicitly is rejected via descriptor S_ISREG check without blocking.
    fifo_dir = tmp_path / "fifo"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "hang.md")
    rc_f, out_f, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(fifo_dir / "hang.md")])
    assert rc_f == me.EXIT_ERROR
    assert any("not a regular file" in e for e in json.loads(out_f)["errors"])

    # Unreadable subdirectory propagates traversal error (exit 3) while preserving readable siblings.
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        store = tmp_path / "partial"
        sub = store / "locked"
        sub.mkdir(parents=True)
        (store / "ok.md").write_text("---\ndate: 2026-12-10\n---\nReadable\n")
        (sub / "hidden.md").write_text("---\ndate: 2025-01-01\n---\nLocked\n")
        sub.chmod(0o000)
        try:
            rc_u, out_u, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(store)])
            assert rc_u == me.EXIT_ERROR
            data_u = json.loads(out_u)
            assert data_u["stores"][0]["file_count"] == 1
            assert data_u["summary"]["error_count"] >= 1
        finally:
            sub.chmod(0o755)


def test_wrapper_end_to_end_is_strictly_readonly(tmp_path: Path):
    home = tmp_path / "home"
    mem = home / ".hermes" / "memories"
    mem.mkdir(parents=True)
    (home / ".hermes" / "config.yaml").write_text("memory:\n  memory_char_limit: 5000\n")
    (mem / "MEMORY.md").write_text("2026-12-10 Healthy entry\n")

    iso_bin = tmp_path / "iso_bin"
    iso_bin.mkdir()
    iso_wrapper = iso_bin / "ade-memory-eval"
    iso_wrapper.write_bytes((ROOT / "bin" / "ade-memory-eval").read_bytes())
    iso_wrapper.chmod(0o755)
    (iso_bin / "ade_memory_eval.py").write_bytes((ROOT / "bin" / "ade_memory_eval.py").read_bytes())

    before = _tree_snapshot(home)
    for exe in (ROOT / "bin" / "ade-memory-eval", iso_wrapper):
        r = subprocess.run([str(exe), "--home", str(home)], capture_output=True, text=True, check=False)
        assert r.returncode == me.EXIT_OK, r.stderr + r.stdout
        assert "summary: 1 stores, 0 with warnings" in r.stdout
        assert "Healthy entry" not in r.stdout
        assert "2026-12-10" not in r.stdout
    assert _tree_snapshot(home) == before
    assert not (iso_bin / "__pycache__").exists()


# ---------------------------------------------------------------- Round 3 regression tests (findings 1-5)

def test_default_discovery_skips_unconfigured_ancestor_symlinks(tmp_path: Path):
    outside = tmp_path / "outside"
    ext_claude = outside / "projects" / "-Users-ext" / "memory"
    ext_claude.mkdir(parents=True)
    (ext_claude / "note.md").write_text("---\ndate: 2026-12-10\n---\nANCESTOR_CANARY_4411\n")

    ext_hermes = outside / "hermes-dir"
    (ext_hermes / "memories").mkdir(parents=True)
    (ext_hermes / "memories" / "MEMORY.md").write_text("2026-12-10 HERMES_ANCESTOR_CANARY\n")

    ext_bm = outside / "bm-dir"
    ext_bm.mkdir(parents=True)
    bm_target = outside / "bm-notes"
    bm_target.mkdir(parents=True)
    (bm_target / "note.md").write_text("---\ndate: 2026-12-10\n---\nBM_ANCESTOR_CANARY\n")
    (ext_bm / "config.json").write_text(json.dumps({"projects": {"ext": {"path": str(bm_target)}}}))

    home = tmp_path / "home"
    home.mkdir()
    (home / ".claude").symlink_to(outside)
    (home / ".hermes").symlink_to(ext_hermes)
    (home / ".basic-memory").symlink_to(ext_bm)

    rc, out, err = _run_cli(["--home", str(home), "--json"])
    assert err == ""
    assert rc == me.EXIT_OK
    data = json.loads(out)
    assert data["summary"]["stores_evaluated"] == 0
    assert "outside" not in out
    assert "ANCESTOR_CANARY_4411" not in out


def test_markdown_glob_counts_deleted_files_in_git_forgetting(tmp_path: Path):
    store = tmp_path / "glob-git"
    _init_git(store)
    (store / "keep.md").write_text("---\ndate: 2026-12-10\n---\nKeep line\n")
    (store / "drop.md").write_text("---\ndate: 2026-12-01\n---\nDrop line\n")
    _git(store, "add", ".", ts=NOW - 10 * DAY)
    _git(store, "commit", "-m", "add two notes", ts=NOW - 10 * DAY)

    (store / "drop.md").unlink()
    _git(store, "add", "-A", ts=NOW - 2 * DAY)
    _git(store, "commit", "-m", "delete drop.md", ts=NOW - 2 * DAY)

    rc_dir, out_dir, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(store)])
    rc_glob, out_glob, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(store / "**" / "*.md")])
    assert rc_dir == me.EXIT_OK
    assert rc_glob == me.EXIT_OK
    f_dir = json.loads(out_dir)["stores"][0]["forgetting"]
    f_glob = json.loads(out_glob)["stores"][0]["forgetting"]
    assert f_glob["method"] == "git"
    assert f_glob["files_deleted"] == 1
    assert f_glob["lines_deleted"] == f_dir["lines_deleted"]
    assert f_glob["forgetting_ratio"] == f_dir["forgetting_ratio"]


def test_hermes_yaml_merge_key_rejected_with_exit_2(tmp_path: Path):
    h = tmp_path / "merge-hermes"
    (h / ".hermes" / "memories").mkdir(parents=True)
    (h / ".hermes" / "memories" / "MEMORY.md").write_text("2026-12-10 ok\n")
    (h / ".hermes" / "config.yaml").write_text(
        "defaults: &mem_defaults\n"
        "  memory_char_limit: 4321\n"
        "memory:\n"
        "  <<: *mem_defaults\n",
        encoding="utf-8",
    )
    rc, out, err = _run_cli(["--home", str(h), "--json"])
    assert rc == me.EXIT_USAGE
    assert out == ""
    assert "Traceback" not in err


def test_malformed_glob_bracket_range_exits_2_without_traceback(tmp_path: Path):
    store = tmp_path / "bad-glob"
    store.mkdir()
    (store / "note.md").write_text("---\ndate: 2026-12-10\n---\nFresh\n")
    bad_pat = str(store / "[z-a]*.md")

    for extra in ([], ["--json"]):
        rc, out, err = _run_cli(["--home", str(tmp_path / "empty"), *extra, bad_pat])
        assert rc == me.EXIT_USAGE
        assert out == ""
        assert "Traceback" not in err
        assert "[z-a]" not in err


def test_cap_severity_uses_exact_counts_not_rounded_ratio(tmp_path: Path):
    store = tmp_path / "cap-rounding"
    store.mkdir()
    # 29,999 chars under a 30,000-char limit must be cap_pressure, never cap_exceeded.
    (store / "near_max.md").write_text("2026-12-10 " + "a" * (29999 - 11))
    # 23,999 chars under a 30,000-char limit (< 80% exact) must be ok, never cap_pressure.
    (store / "below_pressure.md").write_text("2026-12-10 " + "b" * (23999 - 11))

    rc, out, _ = _run_cli(["--home", str(tmp_path / "empty"), "--char-limit", "30000", "--json", str(store)])
    assert rc == me.EXIT_WARN
    st = json.loads(out)["stores"][0]
    by_name = {Path(c["path"]).name: c for c in st["caps"]}
    assert by_name["near_max.md"]["current"] == 29999
    assert by_name["near_max.md"]["status"] == "pressure"
    assert by_name["below_pressure.md"]["current"] == 23999
    assert by_name["below_pressure.md"]["status"] == "ok"
    codes = [w["code"] for w in st["warnings"]]
    assert codes == ["cap_pressure"]


# ---------------------------------------------------------------- Round 4 regression tests

def _make_git_spy(tmp_path: Path) -> tuple[Path, Path]:
    """Create a real wrapper executable that logs child argv, cwd, and env, then delegates to real git."""
    real_git = shutil.which("git")
    assert real_git is not None
    log_file = tmp_path / "git-spy.jsonl"
    spy = tmp_path / "git-spy"
    spy.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"with open({str(log_file)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'argv': sys.argv[1:], 'cwd': os.getcwd(), 'ceiling': os.environ.get('GIT_CEILING_DIRECTORIES')}) + '\\n')\n"
        f"os.execv({real_git!r}, [{real_git!r}, *sys.argv[1:]])\n",
        encoding="utf-8",
    )
    spy.chmod(0o755)
    return spy, log_file


def test_default_store_stays_anchored_no_absolute_reopen_or_swap_escape(tmp_path: Path):
    home = tmp_path / "home"
    claude_mem = home / ".claude" / "projects" / "-Users-app" / "memory"
    _init_git(claude_mem)
    (claude_mem / "note.md").write_text("---\ndate: 2026-12-10\n---\nLegit note\n")
    (claude_mem / "old.md").write_text("---\ndate: 2026-12-01\n---\nOld note\n")
    _git(claude_mem, "add", ".", ts=NOW - 10 * DAY)
    _git(claude_mem, "commit", "-m", "add two", ts=NOW - 10 * DAY)
    (claude_mem / "old.md").unlink()
    _git(claude_mem, "add", "-A", ts=NOW - 2 * DAY)
    _git(claude_mem, "commit", "-m", "drop old", ts=NOW - 2 * DAY)

    hermes_mem = home / ".hermes" / "memories"
    hermes_mem.mkdir(parents=True)
    (hermes_mem / "MEMORY.md").write_text("2026-12-10 Hermes note\n")

    # Part A: trace os.open AND Git subprocess boundary (via real spy executable, no PATH reordering).
    orig_open = os.open
    orig_run = subprocess.run
    abs_opens: list[str] = []
    spy, spy_log = _make_git_spy(tmp_path)

    def _traced_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is None:
            abs_opens.append(os.fspath(path))
        return orig_open(path, flags, mode, dir_fd=dir_fd)

    def _traced_run(cmd, *args, **kwargs):
        if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "git":
            cmd = [str(spy), *cmd[1:]]
        return orig_run(cmd, *args, **kwargs)

    me.os.open = _traced_open
    me.subprocess.run = _traced_run
    try:
        rc, out, err = _run_cli(["--home", str(home), "--json"])
    finally:
        me.os.open = orig_open
        me.subprocess.run = orig_run
    assert err == ""
    assert rc == me.EXIT_OK
    data = json.loads(out)
    assert data["summary"]["stores_evaluated"] == 2
    claude_rep = next(s for s in data["stores"] if s["kind"] == "claude")
    assert claude_rep["forgetting"]["method"] == "git"
    assert claude_rep["forgetting"]["files_deleted"] == 1

    home_real = os.path.realpath(home)
    claude_real = os.path.realpath(claude_mem)
    for opened in abs_opens:
        assert not opened.startswith(home_real + os.sep), f"unanchored absolute reopen: {opened}"

    git_calls = [json.loads(ln) for ln in spy_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(git_calls) >= 2
    for call in git_calls:
        assert "-C" not in call["argv"], f"default store git used -C: {call}"
        for arg in call["argv"]:
            assert home_real not in arg, f"absolute store path passed in git argv: {call}"
        assert call["ceiling"] == home_real
    assert any(call["cwd"] == claude_real for call in git_calls)

    # Part B: swapping `.claude` to an external symlink after discovery must fail closed on evaluate_store.
    outside = tmp_path / "outside"
    ext_mem = outside / "projects" / "-Users-app" / "memory"
    ext_mem.mkdir(parents=True)
    (ext_mem / "note.md").write_text("---\ndate: 2026-12-10\n---\nSWAP_ESCAPE_CANARY\n")

    specs, _, errs = me.discover_stores([], home)
    assert errs == []
    claude_spec = next(s for s in specs if s.kind == "claude")
    shutil.rmtree(home / ".claude")
    (home / ".claude").symlink_to(outside)

    rep, eval_errs = me.evaluate_store(claude_spec, 90, 90, None, NOW)
    assert rep["file_count"] == 0
    assert len(eval_errs) == 1
    assert rep["forgetting"]["method"] == "unavailable"
    assert "SWAP_ESCAPE_CANARY" not in json.dumps(rep)


def test_default_store_ancestor_swap_before_git_yields_unavailable(tmp_path: Path):
    home = tmp_path / "home"
    claude_mem = home / ".claude" / "projects" / "-Users-app" / "memory"
    _init_git(claude_mem)
    (claude_mem / "note.md").write_text("---\ndate: 2026-12-10\n---\nLegit note\n")
    _git(claude_mem, "add", "note.md", ts=NOW - 5 * DAY)
    _git(claude_mem, "commit", "-m", "init", ts=NOW - 5 * DAY)

    # External repo with distinct append-only history that must NEVER be inspected after swap.
    outside = tmp_path / "outside"
    ext_mem = outside / "projects" / "-Users-app" / "memory"
    _init_git(ext_mem)
    for i in range(3):
        with (ext_mem / "note.md").open("a", encoding="utf-8") as fh:
            fh.write(f"- external {i} 2026-12-0{i + 1}\n")
        _git(ext_mem, "add", "note.md", ts=NOW - (6 - i) * DAY)
        _git(ext_mem, "commit", "-m", f"ext {i}", ts=NOW - (6 - i) * DAY)

    specs, _, errs = me.discover_stores([], home)
    assert errs == []
    claude_spec = next(s for s in specs if s.kind == "claude")

    # Swap `.claude` to symlink `outside` right after reading the note and before _git_history runs.
    orig_read = me._read_regular_beneath
    orig_run = subprocess.run
    spy, spy_log = _make_git_spy(tmp_path)
    swapped = False

    def _swap_after_read(root, rel, limit):
        nonlocal swapped
        res = orig_read(root, rel, limit)
        if not swapped:
            swapped = True
            shutil.rmtree(home / ".claude")
            (home / ".claude").symlink_to(outside)
        return res

    def _traced_run(cmd, *args, **kwargs):
        if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "git":
            cmd = [str(spy), *cmd[1:]]
        return orig_run(cmd, *args, **kwargs)

    me._read_regular_beneath = _swap_after_read
    me.subprocess.run = _traced_run
    try:
        rep, eval_errs = me.evaluate_store(claude_spec, 90, 90, None, NOW)
    finally:
        me._read_regular_beneath = orig_read
        me.subprocess.run = orig_run

    assert eval_errs == []
    assert rep["file_count"] == 1
    assert rep["forgetting"]["method"] == "unavailable"
    assert rep["healthy"] is True
    assert not spy_log.exists()


def test_hermes_block_scalar_merge_text_allowed_while_direct_merge_rejected(tmp_path: Path):
    h = tmp_path / "block-scalar-hermes"
    (h / ".hermes" / "memories").mkdir(parents=True)
    (h / ".hermes" / "memories" / "MEMORY.md").write_text("2026-12-10 ok\n")
    (h / ".hermes" / "config.yaml").write_text(
        "memory:\n"
        "  memory_char_limit: 4321\n"
        "  description: |\n"
        "    <<: literal text inside block scalar\n"
        "    - literal bullet inside block scalar\n",
        encoding="utf-8",
    )
    rc, out, err = _run_cli(["--home", str(h), "--json"])
    assert err == ""
    assert rc == me.EXIT_OK
    cap = json.loads(out)["stores"][0]["caps"][0]
    assert cap["limit"] == 4321

    # Direct mapping merge key at memory child indent is still rejected with exit 2.
    (h / ".hermes" / "config.yaml").write_text("memory:\n  <<: *defaults\n", encoding="utf-8")
    rc2, out2, err2 = _run_cli(["--home", str(h), "--json"])
    assert rc2 == me.EXIT_USAGE and out2 == "" and "Traceback" not in err2


def test_glob_git_history_ignores_deletions_under_hidden_dirs(tmp_path: Path):
    store = tmp_path / "hidden-del-git"
    _init_git(store)
    (store / "visible.md").write_text("---\ndate: 2026-12-10\n---\nVisible\n")
    hidden = store / ".hidden"
    hidden.mkdir()
    (hidden / "secret.md").write_text("---\ndate: 2026-12-10\n---\nHidden\n")
    _git(store, "add", ".", ts=NOW - 10 * DAY)
    _git(store, "commit", "-m", "add visible and hidden", ts=NOW - 10 * DAY)

    (hidden / "secret.md").unlink()
    _git(store, "add", "-A", ts=NOW - 2 * DAY)
    _git(store, "commit", "-m", "delete hidden only", ts=NOW - 2 * DAY)

    for target in (str(store / "**" / "*.md"), str(store)):
        rc, out, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", target])
        assert rc == me.EXIT_OK
        st = json.loads(out)["stores"][0]
        assert st["file_count"] == 1
        assert st["forgetting"]["method"] == "git"
        assert st["forgetting"]["files_added"] == 1
        assert st["forgetting"]["files_deleted"] == 0
        assert st["forgetting"]["lines_deleted"] == 0
