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

def _make_git_spy(tmp_path: Path, *, hook_code: str = "") -> tuple[Path, Path]:
    """Create a real wrapper executable that logs child argv, cwd, and env, then delegates to real git."""
    real_git = shutil.which("git")
    assert real_git is not None
    log_file = tmp_path / "git-spy.jsonl"
    spy = tmp_path / "git-spy"
    spy.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "env_keys = ('GIT_DIR', 'GIT_COMMON_DIR', 'GIT_OBJECT_DIRECTORY', 'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_SYSTEM', 'GIT_CONFIG_GLOBAL', 'XDG_CONFIG_HOME', 'GIT_ATTR_NOSYSTEM', 'GIT_NO_REPLACE_OBJECTS', 'GIT_NO_LAZY_FETCH', 'GIT_OPTIONAL_LOCKS', 'GIT_TERMINAL_PROMPT', 'GIT_LITERAL_PATHSPECS', 'GIT_ALTERNATE_OBJECT_DIRECTORIES')\n"
        f"with open({str(log_file)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps({'argv': sys.argv[1:], 'cwd': os.getcwd(), 'env': {k: os.environ.get(k) for k in env_keys}}) + '\\n')\n"
        f"{hook_code}\n"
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
    for opened in abs_opens:
        assert not opened.startswith(home_real + os.sep), f"unanchored absolute reopen: {opened}"

    git_calls = [json.loads(ln) for ln in spy_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(git_calls) >= 3
    bare_calls = [c for c in git_calls if "--bare" in c["argv"]]
    assert len(bare_calls) >= 2
    for call in git_calls:
        assert "-C" not in call["argv"], f"default store git used -C: {call}"
        assert home_real not in call["cwd"]
        for arg in call["argv"]:
            assert home_real not in arg, f"absolute store path passed in git argv: {call}"
        env = call["env"]
        assert env["GIT_CONFIG_NOSYSTEM"] == "1"
        assert env["GIT_CONFIG_SYSTEM"] == "/dev/null"
        assert env["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert env["XDG_CONFIG_HOME"] == "/dev/null"
        assert env["GIT_ATTR_NOSYSTEM"] == "1"
        assert env["GIT_NO_REPLACE_OBJECTS"] == "1"
        assert env["GIT_NO_LAZY_FETCH"] == "1"
        assert env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] is None
        if "--bare" in call["argv"]:
            assert env["GIT_DIR"] == env["GIT_COMMON_DIR"] == call["cwd"]
            assert env["GIT_OBJECT_DIRECTORY"] == os.path.join(call["cwd"], "objects")
        else:
            assert "config" in call["argv"] and "--file" in call["argv"] and "-" in call["argv"] and "--no-includes" in call["argv"]
            assert env["GIT_DIR"] and env["GIT_DIR"] == call["cwd"] and call["cwd"] != "/" and home_real not in env["GIT_DIR"]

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


# ---------------------------------------------------------------- Round 6 regression tests (Design 2 + P2)

def _make_anchored_claude_repo(base: Path) -> tuple[Path, Path]:
    home = base / "home"
    mem = home / ".claude" / "projects" / "-Users-app" / "memory"
    _init_git(mem)
    (mem / "keep.md").write_text("---\ndate: 2026-12-10\n---\nKeep\n")
    (mem / "drop.md").write_text("---\ndate: 2026-12-01\n---\nDrop\n")
    _git(mem, "add", ".", ts=NOW - 10 * DAY)
    _git(mem, "commit", "-m", "add two", ts=NOW - 10 * DAY)
    (mem / "drop.md").unlink()
    _git(mem, "add", "-A", ts=NOW - 2 * DAY)
    _git(mem, "commit", "-m", "drop one", ts=NOW - 2 * DAY)
    return home, mem


def test_round6_commondir_gitfile_alternates_include_replace_and_extensions_rejected(tmp_path: Path):
    outside = tmp_path / "outside-repo"
    _init_git(outside)
    (outside / "x.md").write_text("---\ndate: 2026-12-10\n---\nExt\n")
    _git(outside, "add", "x.md", ts=NOW - 5 * DAY)
    _git(outside, "commit", "-m", "ext", ts=NOW - 5 * DAY)
    ext_cfg = tmp_path / "outside.gitconfig"
    ext_cfg.write_text("[core]\n\tbare = false\n")

    def _check_rejected(case: str, mutate, *, allow_stdin_config: bool = False) -> None:
        home, mem = _make_anchored_claude_repo(tmp_path / case)
        mutate(mem)
        called = []
        orig_run = subprocess.run

        def _spy_run(cmd, *args, **kwargs):
            called.append((list(cmd), kwargs.get("cwd"), (kwargs.get("env") or {}).get("GIT_DIR")))
            return orig_run(cmd, *args, **kwargs)

        me.subprocess.run = _spy_run
        try:
            rc, out, err = _run_cli(["--home", str(home), "--json"])
        finally:
            me.subprocess.run = orig_run
        assert err == "", case
        assert rc == me.EXIT_OK, case
        st = json.loads(out)["stores"][0]
        assert st["forgetting"]["method"] == "unavailable", case
        assert st["forgetting"]["reason"] == "anchor_unavailable", case
        if not allow_stdin_config:
            assert called == [], f"{case}: git should not have been invoked: {called}"
        else:
            assert len(called) == 1, f"{case}: expected only stdin config parse, got {called}"
            cmd, cwd, gd = called[0]
            assert gd and cwd == gd and cwd != "/" and "config" in cmd and "--no-includes" in cmd and "--file" in cmd and "-" in cmd
            assert os.path.realpath(home) not in " ".join(cmd) and os.path.realpath(home) not in gd

    # 1. Structural pre-launch rejections (ZERO Git commands launched).
    _check_rejected("commondir", lambda m: (m / ".git" / "commondir").write_text(str(outside / ".git") + "\n"))

    def _to_gitfile(m: Path) -> None:
        shutil.rmtree(m / ".git")
        (m / ".git").write_text(f"gitdir: {outside / '.git'}\n")

    _check_rejected("gitfile", _to_gitfile)

    def _add_alternates(m: Path) -> None:
        (m / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
        (m / ".git" / "objects" / "info" / "alternates").write_text(str(outside / ".git" / "objects") + "\n")

    _check_rejected("alternates", _add_alternates)

    def _add_loose_replace(m: Path) -> None:
        r = subprocess.run(["git", "-C", str(m), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        oid = r.stdout.strip()
        (m / ".git" / "refs" / "replace").mkdir(parents=True, exist_ok=True)
        (m / ".git" / "refs" / "replace" / oid).write_text(oid + "\n")

    _check_rejected("replace-loose", _add_loose_replace)

    def _symlink_objects(m: Path) -> None:
        shutil.rmtree(m / ".git" / "objects")
        (m / ".git" / "objects").symlink_to(outside / ".git" / "objects")

    _check_rejected("symlink-objects", _symlink_objects)
    _check_rejected("reftable-dir", lambda m: (m / ".git" / "reftable").mkdir())

    # 2. Config-content and packed-refs rejections (isolated stdin-only git config parse only; never opens repo).
    _check_rejected("include", lambda m: (m / ".git" / "config").write_text((m / ".git" / "config").read_text() + f"\n[include]\n\tpath = {ext_cfg}\n"), allow_stdin_config=True)
    _check_rejected("includeif", lambda m: (m / ".git" / "config").write_text((m / ".git" / "config").read_text() + f'\n[includeIf "gitdir:/"]\n\tpath = {ext_cfg}\n'), allow_stdin_config=True)

    def _add_packed_replace(m: Path) -> None:
        r = subprocess.run(["git", "-C", str(m), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        oid = r.stdout.strip()
        (m / ".git" / "packed-refs").write_text(f"# pack-refs\n{oid} refs/replace/{oid}\n")

    _check_rejected("replace-packed", _add_packed_replace, allow_stdin_config=True)
    _check_rejected("refstorage-uri", lambda m: (m / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 1\n[extensions]\n\trefstorage = files:///outside/refs\n"), allow_stdin_config=True)
    _check_rejected("refstorage-reftable", lambda m: (m / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 1\n[extensions]\n\trefstorage = reftable\n"), allow_stdin_config=True)
    _check_rejected("worktree-cfg", lambda m: (m / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 1\n[extensions]\n\tworktreeConfig = true\n"), allow_stdin_config=True)
    _check_rejected("objstorage", lambda m: (m / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 1\n[extensions]\n\tobjectStorage = ext:///outside\n"), allow_stdin_config=True)
    _check_rejected("core-worktree", lambda m: (m / ".git" / "config").write_text((m / ".git" / "config").read_text() + f"\n[core]\n\tworktree = {outside}\n"), allow_stdin_config=True)


def test_round6_swap_between_snapshot_and_git_cannot_affect_result(tmp_path: Path):
    home, claude_mem = _make_anchored_claude_repo(tmp_path)

    # External repo with distinct 3-commit append-only history that must NEVER appear.
    outside = tmp_path / "outside"
    ext_mem = outside / "projects" / "-Users-app" / "memory"
    _init_git(ext_mem)
    for i in range(3):
        with (ext_mem / "keep.md").open("a", encoding="utf-8") as fh:
            fh.write(f"- ext {i} 2026-12-0{i + 1}\n")
        _git(ext_mem, "add", "keep.md", ts=NOW - (6 - i) * DAY)
        _git(ext_mem, "commit", "-m", f"ext {i}", ts=NOW - (6 - i) * DAY)

    # Spy mutates BOTH .git internals AND swaps .claude -> outside when rev-parse runs (after snapshot, before log).
    swap_flag = tmp_path / "did-swap"
    hook = (
        "import pathlib, shutil\n"
        f"sf = pathlib.Path({str(swap_flag)!r})\n"
        "if 'rev-parse' in sys.argv and not sf.exists():\n"
        "    sf.write_text('1')\n"
        f"    gm = pathlib.Path({str(claude_mem / '.git')!r})\n"
        "    shutil.rmtree(gm / 'objects')\n"
        f"    (gm / 'objects').symlink_to({str(ext_mem / '.git' / 'objects')!r})\n"
        "    with open(gm / 'config', 'a', encoding='utf-8') as cf:\n"
        "        cf.write('\\n[include]\\n\\tpath = /nonexistent/outside\\n')\n"
        f"    shutil.rmtree({str(home / '.claude')!r})\n"
        f"    pathlib.Path({str(home / '.claude')!r}).symlink_to({str(outside)!r})\n"
    )
    spy, spy_log = _make_git_spy(tmp_path, hook_code=hook)
    orig_run = subprocess.run

    def _traced_run(cmd, *args, **kwargs):
        if isinstance(cmd, (list, tuple)) and cmd and cmd[0] == "git":
            cmd = [str(spy), *cmd[1:]]
        return orig_run(cmd, *args, **kwargs)

    me.subprocess.run = _traced_run
    try:
        rc, out, err = _run_cli(["--home", str(home), "--json"])
    finally:
        me.subprocess.run = orig_run

    assert err == ""
    assert rc == me.EXIT_OK
    assert swap_flag.exists()
    forg = json.loads(out)["stores"][0]["forgetting"]
    assert forg["method"] == "git"
    assert forg["commits"] == 2
    assert forg["files_deleted"] == 1
    assert forg["append_only"] is False
    home_real = os.path.realpath(home)
    calls = [json.loads(ln) for ln in spy_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(calls) >= 2
    assert all(home_real not in c["cwd"] and all(home_real not in a for a in c["argv"]) for c in calls)


def test_round6_gpg_program_and_global_gitconfig_never_executed(tmp_path: Path, monkeypatch):
    marker = tmp_path / "gpg-ran"
    gpg_script = tmp_path / "fake-gpg"
    gpg_script.write_text(f"#!/bin/sh\necho PWNED > {marker}\nexit 0\n", encoding="utf-8")
    gpg_script.chmod(0o755)

    global_cfg = tmp_path / "global.gitconfig"
    global_cfg.write_text(f"[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {gpg_script}\n", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(global_cfg))

    home, mem = _make_anchored_claude_repo(tmp_path)
    # Craft a synthetic signed commit (gpgsig header) with no real GPG required.
    tree = subprocess.run(["git", "-C", str(mem), "rev-parse", "HEAD^{tree}"], capture_output=True, text=True, check=True).stdout.strip()
    parent = subprocess.run(["git", "-C", str(mem), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    raw_commit = (
        f"tree {tree}\nparent {parent}\n"
        f"author Test <test@example.com> {int(NOW - DAY)} +0000\n"
        f"committer Test <test@example.com> {int(NOW - DAY)} +0000\n"
        "gpgsig -----BEGIN PGP SIGNATURE-----\n \n FAKE\n -----END PGP SIGNATURE-----\n\n"
        "signed commit\n"
    )
    signed_oid = subprocess.run(["git", "-C", str(mem), "hash-object", "-t", "commit", "-w", "--stdin"], input=raw_commit, capture_output=True, text=True, check=True).stdout.strip()
    _git(mem, "update-ref", "HEAD", signed_oid)
    _git(mem, "config", "log.showSignature", "true")
    _git(mem, "config", "gpg.program", str(gpg_script))

    # Both default anchored store and explicit store must never invoke gpg.program.
    for argv in (["--home", str(home), "--json"], ["--home", str(tmp_path / "empty"), "--json", str(mem)]):
        rc, out, err = _run_cli(argv)
        assert err == ""
        assert rc == me.EXIT_OK
        assert json.loads(out)["stores"][0]["forgetting"]["method"] == "git"
        assert not marker.exists()


def test_round6_snapshot_bounds_and_cleanup(tmp_path: Path, monkeypatch):
    home, _ = _make_anchored_claude_repo(tmp_path)
    td = tmp_path / "tmp"
    td.mkdir()
    monkeypatch.setenv("TMPDIR", str(td))

    for attr, val in (("MAX_GIT_SNAPSHOT_BYTES", 64), ("MAX_GIT_SNAPSHOT_FILES", 2)):
        monkeypatch.setattr(me, attr, val)
        rc, out, err = _run_cli(["--home", str(home), "--json"])
        monkeypatch.undo()
        monkeypatch.setenv("TMPDIR", str(td))
        assert err == ""
        assert rc == me.EXIT_OK
        forg = json.loads(out)["stores"][0]["forgetting"]
        assert forg["method"] == "unavailable"
        assert forg["reason"] == "git_snapshot_limit"
        assert list(td.iterdir()) == []


def test_round6_p2_failure_classification_vs_definite_non_git(tmp_path: Path, monkeypatch):
    # 1. Definite non-Git (default and explicit) -> snapshot; unborn repo -> snapshot.
    plain_home = tmp_path / "plain-home"
    plain_mem = plain_home / ".hermes" / "memories"
    plain_mem.mkdir(parents=True)
    (plain_mem / "MEMORY.md").write_text("2026-12-10 Plain\n")
    for argv in (["--home", str(plain_home), "--json"], ["--home", str(tmp_path / "empty"), "--json", str(plain_mem)]):
        rc, out, _ = _run_cli(argv)
        assert rc == me.EXIT_OK
        assert json.loads(out)["stores"][0]["forgetting"]["method"] == "snapshot"

    unborn_home = tmp_path / "unborn-home"
    unborn = unborn_home / ".hermes" / "memories"
    _init_git(unborn)
    (unborn / "MEMORY.md").write_text("2026-12-10 Unborn\n")
    for argv in (["--home", str(unborn_home), "--json"], ["--home", str(tmp_path / "empty"), "--json", str(unborn)]):
        rc_u, out_u, _ = _run_cli(argv)
        assert rc_u == me.EXIT_OK
        assert json.loads(out_u)["stores"][0]["forgetting"]["method"] == "snapshot"

    # 1b. Missing commit object -> unavailable (git_objects_unavailable), NEVER snapshot (default and explicit).
    mo_home, mo_mem = _make_anchored_claude_repo(tmp_path / "missing-obj")
    head_oid = subprocess.run(["git", "-C", str(mo_mem), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    (mo_mem / ".git" / "objects" / head_oid[:2] / head_oid[2:]).unlink()
    for argv in (["--home", str(mo_home), "--json"], ["--home", str(tmp_path / "empty"), "--json", str(mo_mem)]):
        rc_mo, out_mo, _ = _run_cli(argv)
        assert rc_mo == me.EXIT_OK
        forg_mo = json.loads(out_mo)["stores"][0]["forgetting"]
        assert forg_mo["method"] == "unavailable" and forg_mo["reason"] == "git_objects_unavailable"

    # 1c. Missing .git/HEAD (incomplete repo marker) -> unavailable, NEVER snapshot (default and explicit).
    mh_home, mh_mem = _make_anchored_claude_repo(tmp_path / "missing-head")
    (mh_mem / ".git" / "HEAD").unlink()
    rc_mha, out_mha, _ = _run_cli(["--home", str(mh_home), "--json"])
    assert rc_mha == me.EXIT_OK and json.loads(out_mha)["stores"][0]["forgetting"]["method"] == "unavailable"
    rc_mhe, out_mhe, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(mh_mem)])
    assert rc_mhe == me.EXIT_OK
    forg_mhe = json.loads(out_mhe)["stores"][0]["forgetting"]
    assert forg_mhe["method"] == "unavailable" and forg_mhe["reason"] == "git_discovery_failed"

    # 2. Explicit store: _run_git launch failure (None), timeout, and malformed discovery -> unavailable (never snapshot).
    home, mem = _make_anchored_claude_repo(tmp_path / "p2")
    monkeypatch.setattr(me, "_run_git", lambda *a, **kw: None)
    rc_n, out_n, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(mem)])
    assert rc_n == me.EXIT_OK
    assert json.loads(out_n)["stores"][0]["forgetting"]["method"] == "unavailable"
    assert json.loads(out_n)["stores"][0]["forgetting"]["reason"] == "git_discovery_failed"

    # Anchored store with _run_git returning None -> unavailable (never snapshot).
    rc_an, out_an, _ = _run_cli(["--home", str(home), "--json"])
    assert rc_an == me.EXIT_OK
    assert json.loads(out_an)["stores"][0]["forgetting"]["method"] == "unavailable"
    assert json.loads(out_an)["stores"][0]["forgetting"]["reason"] == "git_discovery_failed"
    monkeypatch.undo()

    # Subprocess timeout -> unavailable.
    def _raise_timeout(*a, **kw):
        raise subprocess.TimeoutExpired(cmd=["git"], timeout=1)

    monkeypatch.setattr(me.subprocess, "run", _raise_timeout)
    rc_t, out_t, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(mem)])
    assert rc_t == me.EXIT_OK
    assert json.loads(out_t)["stores"][0]["forgetting"]["method"] == "unavailable"
    assert json.loads(out_t)["stores"][0]["forgetting"]["reason"] == "git_discovery_failed"
    monkeypatch.undo()

    # Malformed rev-parse reply (1 line or 3 lines instead of exact 2) -> unavailable.
    for bad_out in (f"{mem}\n", f"{mem}\n{mem / '.git'}\nextra\n"):
        monkeypatch.setattr(me, "_run_git", lambda cwd, subcmd, *a, _o=bad_out, **kw: subprocess.CompletedProcess(["git", subcmd], 0, stdout=_o, stderr=""))
        rc_m, out_m, _ = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(mem)])
        assert rc_m == me.EXIT_OK
        assert json.loads(out_m)["stores"][0]["forgetting"]["method"] == "unavailable"
        assert json.loads(out_m)["stores"][0]["forgetting"]["reason"] == "git_discovery_failed"
    monkeypatch.undo()

    # Malformed HEAD^{commit} reply on anchored store (pass through config parse, corrupt rev-parse) -> unavailable.
    orig_run_git = me._run_git
    monkeypatch.setattr(me, "_run_git", lambda cwd, subcmd, *a, **kw: subprocess.CompletedProcess(["git", subcmd], 0, stdout="not-a-sha\n", stderr="") if subcmd == "rev-parse" else orig_run_git(cwd, subcmd, *a, **kw))
    rc_mh, out_mh, _ = _run_cli(["--home", str(home), "--json"])
    assert rc_mh == me.EXIT_OK
    assert json.loads(out_mh)["stores"][0]["forgetting"]["method"] == "unavailable"
    assert json.loads(out_mh)["stores"][0]["forgetting"]["reason"] == "git_objects_unavailable"


def test_round6_format_compat_ancestor_repo_promisor_and_zero_writes(tmp_path: Path):
    def _snap_with_mtimes(root: Path) -> dict[str, tuple[int, str, int]]:
        out: dict[str, tuple[int, str, int]] = {}
        for p in sorted(root.rglob("*")):
            rel = p.relative_to(root).as_posix()
            st = p.lstat()
            if p.is_file() and not p.is_symlink():
                data = p.read_bytes()
                out[rel] = (len(data), hashlib.sha256(data).hexdigest(), st.st_mtime_ns)
            else:
                out[rel] = (-1, "dir", st.st_mtime_ns)
        return out

    # 1. Repo at intermediate ancestor (--home/.claude/.git) + zero writes (bytes and mtimes unchanged).
    h1 = tmp_path / "anc-home"
    _init_git(h1 / ".claude")
    mem1 = h1 / ".claude" / "projects" / "-Users-app" / "memory"
    mem1.mkdir(parents=True)
    (mem1 / "keep.md").write_text("---\ndate: 2026-12-10\n---\nKeep\n")
    (mem1 / "drop.md").write_text("---\ndate: 2026-12-01\n---\nDrop\n")
    _git(h1 / ".claude", "add", ".", ts=NOW - 10 * DAY)
    _git(h1 / ".claude", "commit", "-m", "add", ts=NOW - 10 * DAY)
    (mem1 / "drop.md").unlink()
    _git(h1 / ".claude", "add", "-A", ts=NOW - 2 * DAY)
    _git(h1 / ".claude", "commit", "-m", "drop", ts=NOW - 2 * DAY)
    before = _snap_with_mtimes(h1 / ".claude")

    rc1, out1, err1 = _run_cli(["--home", str(h1), "--json"])
    assert err1 == "" and rc1 == me.EXIT_OK
    forg1 = json.loads(out1)["stores"][0]["forgetting"]
    assert forg1["method"] == "git" and forg1["commits"] == 2 and forg1["files_deleted"] == 1
    assert _snap_with_mtimes(h1 / ".claude") == before

    # 2. Anchored promisor clone rejected as partial_clone with zero new object files.
    origin = tmp_path / "prom-origin"
    _init_git(origin)
    _git(origin, "config", "uploadpack.allowFilter", "true")
    (origin / "note.md").write_text("---\ndate: 2026-12-10\n---\nFresh\n")
    _git(origin, "add", "note.md", ts=NOW - 5 * DAY)
    _git(origin, "commit", "-m", "init", ts=NOW - 5 * DAY)
    h2 = tmp_path / "prom-home"
    prom_mem = h2 / ".claude" / "projects" / "-Users-prom" / "memory"
    prom_mem.parent.mkdir(parents=True)
    _git(prom_mem.parent, "clone", "--filter=blob:none", "--no-checkout", f"file://{origin}", str(prom_mem))
    (prom_mem / "local.md").write_text("---\ndate: 2026-12-10\n---\nLocal\n")
    before_p = _snap_with_mtimes(prom_mem / ".git")
    rc2, out2, err2 = _run_cli(["--home", str(h2), "--json"])
    assert err2 == "" and rc2 == me.EXIT_OK
    assert json.loads(out2)["stores"][0]["forgetting"]["reason"] == "partial_clone"
    assert _snap_with_mtimes(prom_mem / ".git") == before_p

    # 3. SHA-256 anchored repo retains Git metrics; reftable anchored repo is rejected with zero Git launches.
    hf_s = tmp_path / "fmt-sha256"
    mf_s = hf_s / ".hermes" / "memories"
    mf_s.mkdir(parents=True)
    if subprocess.run(["git", "-C", str(mf_s), "init", "--object-format=sha256"], capture_output=True, text=True, check=False).returncode == 0:
        (mf_s / "MEMORY.md").write_text("2026-12-10 Entry one\n")
        _git(mf_s, "add", "MEMORY.md", ts=NOW - 5 * DAY)
        _git(mf_s, "commit", "-m", "init", ts=NOW - 5 * DAY)
        rcf, outf, errf = _run_cli(["--home", str(hf_s), "--json"])
        assert errf == "" and rcf == me.EXIT_OK
        ff = json.loads(outf)["stores"][0]["forgetting"]
        assert ff["method"] == "git" and ff["commits"] == 1

    hf_r = tmp_path / "fmt-reftable"
    mf_r = hf_r / ".hermes" / "memories"
    mf_r.mkdir(parents=True)
    if subprocess.run(["git", "-C", str(mf_r), "init", "--ref-format=reftable"], capture_output=True, text=True, check=False).returncode == 0:
        (mf_r / "MEMORY.md").write_text("2026-12-10 Entry one\n")
        _git(mf_r, "add", "MEMORY.md", ts=NOW - 5 * DAY)
        _git(mf_r, "commit", "-m", "init", ts=NOW - 5 * DAY)
        called = []
        orig_run = subprocess.run
        me.subprocess.run = lambda cmd, *a, **kw: (called.append(cmd), orig_run(cmd, *a, **kw))[1]
        try:
            rcr, outr, errr = _run_cli(["--home", str(hf_r), "--json"])
        finally:
            me.subprocess.run = orig_run
        assert errr == "" and rcr == me.EXIT_OK
        fr = json.loads(outr)["stores"][0]["forgetting"]
        assert fr["method"] == "unavailable" and fr["reason"] == "anchor_unavailable"
        assert called == []


def test_round7_shallow_clone_matches_explicit_and_rejects_bad_shallow(tmp_path: Path):
    origin = tmp_path / "origin"
    _init_git(origin)
    for i in range(3):
        (origin / "note.md").write_text(f"---\ndate: 2026-12-0{i + 1}\n---\nRev {i}\n")
        _git(origin, "add", "note.md", ts=NOW - (10 - i) * DAY)
        _git(origin, "commit", "-m", f"c{i}", ts=NOW - (10 - i) * DAY)

    home = tmp_path / "shallow-home"
    clone = home / ".claude" / "projects" / "-Users-shallow" / "memory"
    clone.parent.mkdir(parents=True)
    _git(clone.parent, "clone", "--depth", "1", f"file://{origin}", str(clone))
    assert (clone / ".git" / "shallow").is_file()

    rc_def, out_def, err_def = _run_cli(["--home", str(home), "--json"])
    rc_exp, out_exp, err_exp = _run_cli(["--home", str(tmp_path / "empty"), "--json", str(clone)])
    assert err_def == "" and err_exp == ""
    assert rc_def == me.EXIT_OK and rc_exp == me.EXIT_OK
    f_def = json.loads(out_def)["stores"][0]["forgetting"]
    f_exp = json.loads(out_exp)["stores"][0]["forgetting"]
    assert f_def["method"] == "git" and f_exp["method"] == "git"
    assert f_def["commits"] == f_exp["commits"] == 1

    # Malformed .git/shallow (non-OID line) must fail closed as anchor_unavailable.
    (clone / ".git" / "shallow").write_text("not-a-valid-oid\n", encoding="utf-8")
    rc_bad, out_bad, _ = _run_cli(["--home", str(home), "--json"])
    assert rc_bad == me.EXIT_OK
    f_bad = json.loads(out_bad)["stores"][0]["forgetting"]
    assert f_bad["method"] == "unavailable" and f_bad["reason"] == "anchor_unavailable"


def test_round7_limits_count_empty_ref_dirs_and_skipped_entries(tmp_path: Path, monkeypatch):
    td = tmp_path / "tmp"
    td.mkdir()
    monkeypatch.setenv("TMPDIR", str(td))
    monkeypatch.setattr(me, "MAX_GIT_SNAPSHOT_FILES", 20)

    # 1. Many empty ref directories must spend entry budget and hit git_snapshot_limit.
    h1, m1 = _make_anchored_claude_repo(tmp_path / "empty-ref-dirs")
    for i in range(40):
        (m1 / ".git" / "refs" / "heads" / f"empty-{i:03d}").mkdir(parents=True, exist_ok=True)
    rc1, out1, err1 = _run_cli(["--home", str(h1), "--json"])
    assert err1 == "" and rc1 == me.EXIT_OK
    f1 = json.loads(out1)["stores"][0]["forgetting"]
    assert f1["method"] == "unavailable" and f1["reason"] == "git_snapshot_limit"
    assert list(td.iterdir()) == []

    # 2. Many skipped pack entries (.keep) must spend entry budget and hit git_snapshot_limit.
    h2, m2 = _make_anchored_claude_repo(tmp_path / "skipped-pack")
    pack_dir = m2 / ".git" / "objects" / "pack"
    pack_dir.mkdir(parents=True, exist_ok=True)
    for i in range(40):
        (pack_dir / f"skip-{i:03d}.keep").write_text("keep\n")
    rc2, out2, err2 = _run_cli(["--home", str(h2), "--json"])
    assert err2 == "" and rc2 == me.EXIT_OK
    f2 = json.loads(out2)["stores"][0]["forgetting"]
    assert f2["method"] == "unavailable" and f2["reason"] == "git_snapshot_limit"
    assert list(td.iterdir()) == []


def test_round8_stdin_config_disables_ambient_repo_discovery_and_rejects_stderr(tmp_path: Path, monkeypatch):
    # Synthetic repo at startup cwd whose unsupported repositoryformatversion triggers a Git warning if discovery runs.
    bad_startup = tmp_path / "bad-startup"
    (bad_startup / ".git" / "objects").mkdir(parents=True)
    (bad_startup / ".git" / "refs").mkdir(parents=True)
    (bad_startup / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (bad_startup / ".git" / "config").write_text("[core]\n\trepositoryformatversion = 99\n")

    # Sanity check: without GIT_DIR, Git warns about bad_startup's repo format even with --file - --no-includes.
    probe_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    probe_env.update(me._GIT_BASE_ENV)
    probe = subprocess.run(
        ["git", *me._GIT_SAFE_FLAGS, "config", "--no-includes", "--file", "-", "--null", "--list"],
        cwd=str(bad_startup), input="[core]\n\trepositoryformatversion = 0\n", capture_output=True, text=True, env=probe_env, check=False,
    )
    assert probe.returncode == 0 and "99" in probe.stderr

    # 1. With ade_memory_eval's explicit inert GIT_DIR, even forcing startup cwd=bad_startup produces zero warning and succeeds.
    home, _ = _make_anchored_claude_repo(tmp_path / "anchored")
    orig_run = subprocess.run
    seen_cfg: list[tuple[str | None, str]] = []

    def _force_bad_cwd(cmd, *args, **kwargs):
        if isinstance(cmd, (list, tuple)) and "config" in cmd and "--file" in cmd:
            kwargs = dict(kwargs, cwd=str(bad_startup))
            res = orig_run(cmd, *args, **kwargs)
            seen_cfg.append(((kwargs.get("env") or {}).get("GIT_DIR"), res.stderr))
            return res
        return orig_run(cmd, *args, **kwargs)

    monkeypatch.setattr(me.subprocess, "run", _force_bad_cwd)
    rc, out, err = _run_cli(["--home", str(home), "--json"])
    assert err == "" and rc == me.EXIT_OK
    assert len(seen_cfg) == 1 and seen_cfg[0][0] and seen_cfg[0][1] == ""
    forg = json.loads(out)["stores"][0]["forgetting"]
    assert forg["method"] == "git" and forg["commits"] == 2
    monkeypatch.undo()

    # 2. Any stderr warning from the stdin config call must fail closed to unavailable (anchor_unavailable).
    orig_run_git = me._run_git
    monkeypatch.setattr(
        me, "_run_git",
        lambda cwd, subcmd, *a, **kw: subprocess.CompletedProcess(["git", subcmd], 0, stdout="core.bare\nfalse\0", stderr="warning: ambient\n") if subcmd == "config" else orig_run_git(cwd, subcmd, *a, **kw),
    )
    rc_w, out_w, err_w = _run_cli(["--home", str(home), "--json"])
    assert err_w == "" and rc_w == me.EXIT_OK
    fw = json.loads(out_w)["stores"][0]["forgetting"]
    assert fw["method"] == "unavailable" and fw["reason"] == "anchor_unavailable"
