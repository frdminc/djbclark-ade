"""Tests for bin/ade_codex_doc_budget.py, bin/ade-codex-doc-budget and the 55-codex-doc-budget unit.

Every test uses a temp CODEX_HOME and temp repos; nothing reads or writes the live ~/.codex.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import ade_codex_doc_budget as b  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_codex_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """F6: isolate HOME and CODEX_HOME so no test can ever read the caller's real ~/.codex."""
    iso_home = tmp_path / "_isolated_home"
    iso_home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(iso_home))
    monkeypatch.setenv("CODEX_HOME", str(iso_home / ".codex"))


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True,
                   env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e", "GIT_COMMITTER_NAME": "t",
                        "GIT_COMMITTER_EMAIL": "t@e"})


def _repo(path: Path, agents_bytes: int) -> Path:
    path.mkdir(parents=True)
    _git("init", "-q", cwd=path)
    (path / "AGENTS.md").write_text("a" * agents_bytes)
    return path


def _home(tmp_path: Path, config: str | None, global_bytes: int = 1000) -> Path:
    home = tmp_path / "codex"
    home.mkdir()
    if config is not None:
        (home / "config.toml").write_text(config)
        os.chmod(home / "config.toml", 0o600)
    if global_bytes:
        (home / "AGENTS.md").write_text("g" * global_bytes)
    return home


# --- sizing / target ------------------------------------------------------------------


def test_combined_bytes_matches_codex_layout() -> None:
    sep = len(b.PROJECT_SEPARATOR)
    assert b.combined_bytes(0, []) == 0
    assert b.combined_bytes(0, [10]) == 10  # no previous entry, no separator
    assert b.combined_bytes(100, [10]) == 100 + sep + 10
    assert b.combined_bytes(100, [10, 20]) == 100 + sep + 10 + 2 + 20
    assert b.combined_bytes(0, [10, 20]) == 10 + 2 + 20


def test_target_rule_floor_pow2_and_cap() -> None:
    assert b.target_limit(1000) == (262144, False)
    assert b.target_limit(131072) == (262144, False)
    assert b.target_limit(131073) == (524288, False)
    assert b.target_limit(300000) == (1048576, False)
    assert b.target_limit(600000) == (b.MAX_TARGET, True)  # 2x does not fit: loud


def test_global_doc_prefers_override_and_trims(tmp_path: Path) -> None:
    home = tmp_path / "h"
    home.mkdir()
    (home / "AGENTS.md").write_text("x" * 50)
    (home / "AGENTS.override.md").write_text("  \n" + "y" * 20 + "\n\n")
    path, size = b.global_doc(home)  # type: ignore[misc]
    assert path.name == "AGENTS.override.md" and size == 20
    (home / "AGENTS.override.md").write_text("   \n")  # blank override falls through
    path, size = b.global_doc(home)  # type: ignore[misc]
    assert path.name == "AGENTS.md" and size == 50


def test_project_docs_walk_root_to_cwd_and_override_wins(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "r", 100)
    sub = repo / "a" / "b"
    sub.mkdir(parents=True)
    (repo / "a" / "AGENTS.md").write_text("m" * 30)
    (sub / "AGENTS.md").write_text("n" * 5)
    (sub / "AGENTS.override.md").write_text("o" * 7)
    docs = b.project_docs(sub, [".git"], b.fallback_names({}))
    assert [(p.parent.name, s) for p, s in docs] == [("r", 100), ("a", 30), ("b", 7)]
    # no marker above -> only the cwd
    loose = tmp_path / "loose"
    loose.mkdir()
    (loose / "AGENTS.md").write_text("z" * 4)
    assert [s for _, s in b.project_docs(loose, [".git"], ["AGENTS.md"])] == [4]


def test_fallback_filenames_are_honoured_and_sanitised() -> None:
    names = b.fallback_names({"project_doc_fallback_filenames": ["CLAUDE.md", "../x", "", "a/b", "AGENTS.md"]})
    assert names == ["AGENTS.override.md", "AGENTS.md", "CLAUDE.md"]


# --- config / limit -------------------------------------------------------------------


def test_effective_limit_default_and_validation() -> None:
    assert b.effective_limit({}) == (32768, False)
    assert b.effective_limit({"project_doc_max_bytes": 5}) == (5, True)
    for bad in (True, "x", -1, 1.5):
        with pytest.raises(b.BudgetError):
            b.effective_limit({"project_doc_max_bytes": bad})


def test_check_reports_below_when_key_absent(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "proj", 60000)
    home = _home(tmp_path, f'model = "x"\n\n[projects."{repo}"]\ntrust_level = "trusted"\n', global_bytes=13000)
    rep = b.check(home, scan=False)
    assert rep["status"] == "below" and rep["limit"] == 32768 and rep["key_present"] is False
    row = next(r for r in rep["projects"] if r["path"] == str(repo))
    assert row["project_truncated"] is True and row["over_warning_threshold"] is True
    assert row["combined_bytes"] == b.combined_bytes(13000, [60000])
    assert rep["target"] == 262144
    assert b.exit_code(rep) == 1


def test_check_ok_when_limit_meets_target_and_untrusted_skipped(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "proj", 1000)
    bad = _repo(tmp_path / "untrusted", 900000)
    home = _home(tmp_path, f'project_doc_max_bytes = 262144\n[projects."{repo}"]\ntrust_level = "trusted"\n'
                           f'[projects."{bad}"]\ntrust_level = "untrusted"\n')
    rep = b.check(home, scan=False)
    assert rep["status"] == "ok" and b.exit_code(rep) == 0
    assert all(r["path"] != str(bad) for r in rep["projects"])
    assert rep["warnings"] == []


def test_check_over_cap_is_loud(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "huge", 600000)
    home = _home(tmp_path, f'project_doc_max_bytes = 100\n[projects."{repo}"]\n')
    rep = b.check(home, scan=False)
    assert rep["target"] == b.MAX_TARGET
    assert any(w.startswith("LOUD") for w in rep["warnings"])


def test_check_not_installed_and_malformed(tmp_path: Path) -> None:
    assert b.check(tmp_path / "nope", scan=False)["status"] == "not-installed"
    home = _home(tmp_path, "project_doc_max_bytes = [\n")
    with pytest.raises(b.BudgetError):
        b.check(home, scan=False)


def test_worktrees_of_a_configured_repo_are_enumerated(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "main", 10)
    _git("add", "-A", cwd=repo)
    _git("commit", "-q", "-m", "x", cwd=repo)
    wt = tmp_path / "linked"
    _git("worktree", "add", "-q", "-b", "br", str(wt), cwd=repo)
    (wt / "AGENTS.md").write_text("w" * 5000)
    home = _home(tmp_path, f'project_doc_max_bytes = 262144\n[projects."{repo}"]\n')
    rep = b.check(home, scan=False)
    by_path = {r["path"]: r for r in rep["projects"]}
    assert by_path[str(wt.resolve())]["source"] == "worktree"
    assert by_path[str(wt.resolve())]["project_bytes"] == 5000
    assert by_path[str(repo.resolve())]["source"] == "config"


def test_nested_instruction_dirs_are_rows(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "mono", 100)
    (repo / "svc").mkdir()
    (repo / "svc" / "AGENTS.md").write_text("s" * 400)
    (repo / "node_modules" / "p").mkdir(parents=True)
    (repo / "node_modules" / "p" / "AGENTS.md").write_text("n" * 9)
    home = _home(tmp_path, f'project_doc_max_bytes = 262144\n[projects."{repo}"]\n', global_bytes=0)
    rep = b.check(home, scan=False)
    paths = {r["path"] for r in rep["projects"]}
    assert str(repo / "svc") in paths and not any("node_modules" in p for p in paths)
    nested = next(r for r in rep["projects"] if r["path"] == str(repo / "svc"))
    assert nested["project_bytes"] == 500 and nested["docs"] == 2


# --- fix --------------------------------------------------------------------------------

CONFIG = '''# my comment
model = "gpt-x"   # keep
notify = [
    "a",
    "b",
]

[marketplaces.openai]
source = "local"

[projects."/tmp/x"]
trust_level = "trusted"
'''


def _fix_home(tmp_path: Path, config: str) -> Path:
    return _home(tmp_path, config, global_bytes=500)


def test_fix_inserts_absent_key_before_first_table_leaving_rest_byte_identical(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, CONFIG)
    res = b.fix(home)
    assert res["action"] == "raised" and res["from"] == 32768 and res["limit"] == 262144
    new = (home / "config.toml").read_text()
    # every original line is still there, in order; only the 2 inserted lines differ
    assert [ln for ln in new.splitlines(keepends=True) if "ade-codex-doc-budget" not in ln
            and not ln.startswith(b.KEY)] == CONFIG.splitlines(keepends=True)
    assert new.index(b.KEY) < new.index("[marketplaces.openai]")
    assert b.read_config(home / "config.toml")[1][b.KEY] == 262144
    assert oct((home / "config.toml").stat().st_mode & 0o777) == "0o600"


def test_fix_appends_when_no_tables_and_creates_missing_config(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, 'model = "x"')  # no trailing newline
    b.fix(home)
    assert (home / "config.toml").read_text().endswith(f"{b.KEY} = 262144\n")
    home2 = tmp_path / "second"
    home2.mkdir()
    res = b.fix(home2)
    assert res["action"] == "raised" and "backup" not in res
    assert oct((home2 / "config.toml").stat().st_mode & 0o777) == "0o600"
    assert b.read_config(home2 / "config.toml")[1] == {b.KEY: 262144}


def test_fix_raises_lower_value_in_place_keeping_comment_and_mode(tmp_path: Path) -> None:
    cfg = 'model = "x"\nproject_doc_max_bytes = 65536  # from #781\n[a]\nk = 1\n'
    home = _fix_home(tmp_path, cfg)
    os.chmod(home / "config.toml", 0o640)
    res = b.fix(home)
    assert res["from"] == 65536
    assert (home / "config.toml").read_text() == cfg.replace("= 65536  # from", "= 262144  # from")
    assert oct((home / "config.toml").stat().st_mode & 0o777) == "0o640"


def test_fix_never_lowers_or_touches_a_higher_value(tmp_path: Path) -> None:
    cfg = "project_doc_max_bytes = 900000\n"
    home = _fix_home(tmp_path, cfg)
    res = b.fix(home)
    assert res["action"] == "noop"
    assert (home / "config.toml").read_text() == cfg
    assert not list(home.glob("config.toml.docbudget-bak-*"))


def test_zero_limit_disables_project_docs_and_is_left_alone(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, "project_doc_max_bytes = 0\n")
    rep = b.check(home, scan=False)
    assert rep["status"] == "disabled" and b.exit_code(rep) == 0
    res = b.fix(home)
    assert res["action"] == "noop" and "disables" in res["reason"]
    assert (home / "config.toml").read_text() == "project_doc_max_bytes = 0\n"


def test_fix_is_idempotent(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, CONFIG)
    assert b.fix(home)["action"] == "raised"
    after = (home / "config.toml").read_bytes()
    assert b.fix(home)["action"] == "noop"
    assert (home / "config.toml").read_bytes() == after


def test_fix_dry_run_writes_nothing(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, CONFIG)
    res = b.fix(home, dry_run=True)
    assert res["action"] == "would-raise"
    assert (home / "config.toml").read_text() == CONFIG
    assert not list(home.glob("config.toml.*"))


def test_fix_malformed_toml_errors_and_writes_nothing(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, "model = [\n")
    with pytest.raises(b.BudgetError):
        b.fix(home)
    assert (home / "config.toml").read_text() == "model = [\n"
    assert not list(home.glob("config.toml.docbudget-bak-*"))
    assert not list(home.glob(".config.toml.*"))


def test_fix_writes_backup_and_keeps_three_newest(tmp_path: Path, monkeypatch) -> None:
    home = _fix_home(tmp_path, "project_doc_max_bytes = 10\n")
    stamps = iter(f"2026121{i}T000000Z" for i in range(1, 7))

    class _Clock:
        @staticmethod
        def now(tz):  # noqa: ANN001
            from datetime import datetime, timezone
            return datetime.strptime(next(stamps), "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)

    monkeypatch.setattr(b, "datetime", _Clock)
    for n in (20, 30, 40, 50, 60):
        (home / "config.toml").write_text(f"project_doc_max_bytes = {n}\n")
        assert b.fix(home, target=1000)["action"] == "raised"
    backups = sorted(p.name for p in home.glob("config.toml.docbudget-bak-*"))
    assert len(backups) == 3 and backups[-1].endswith("20261215T000000Z")
    newest = home / backups[-1]
    assert newest.read_text() == "project_doc_max_bytes = 60\n"
    assert oct(newest.stat().st_mode & 0o777) == "0o600"
    # a hand-made backup with the lead's naming is never pruned
    (home / "config.toml.bak-20261218T142655Z").write_text("keep")
    (home / "config.toml").write_text("project_doc_max_bytes = 1\n")
    b.fix(home, target=2000)
    assert (home / "config.toml.bak-20261218T142655Z").exists()


def test_fix_refuses_symlinked_config_and_leaves_symlink_intact(tmp_path: Path) -> None:
    """F4: fix refuses symlinked config.toml (fail closed) and leaves symlink + target untouched."""
    home = _fix_home(tmp_path, None)
    real = tmp_path / "elsewhere.toml"
    original = "model = 'x'\n"
    real.write_text(original)
    cfg = home / "config.toml"
    cfg.symlink_to(real)

    with pytest.raises(b.BudgetError, match="symlink"):
        b.fix(home)
    assert cfg.is_symlink()
    assert Path(os.readlink(cfg)) == real
    assert real.read_text() == original
    assert not list(home.glob("config.toml.*"))
    assert not list(home.glob(".config.toml.*"))
    assert not list(tmp_path.glob("config.toml.docbudget-bak-*"))

    with pytest.raises(b.BudgetError, match="symlink"):
        b.fix(home, dry_run=True)
    assert cfg.is_symlink() and real.read_text() == original

    r = _run_cli(home, "fix")
    assert r.returncode == 2 and "symlink" in r.stderr
    assert cfg.is_symlink() and real.read_text() == original


def test_fix_refuses_dangling_symlink_and_symlink_lock(tmp_path: Path) -> None:
    """F4: dangling config.toml symlink and symlinked lock file both fail closed."""
    home = _fix_home(tmp_path, None)
    missing_target = tmp_path / "does-not-exist.toml"
    cfg = home / "config.toml"
    cfg.symlink_to(missing_target)
    with pytest.raises(b.BudgetError, match="symlink"):
        b.fix(home)
    assert cfg.is_symlink() and not missing_target.exists()

    home2 = tmp_path / "codex2"
    home2.mkdir()
    (home2 / "config.toml").write_text('model = "x"\n')
    decoy = tmp_path / "decoy.lock"
    decoy.write_text("keep")
    (home2 / "config.toml.ade-lock").symlink_to(decoy)
    with pytest.raises(b.BudgetError, match="symlink"):
        b.fix(home2)
    assert (home2 / "config.toml").read_text() == 'model = "x"\n'
    assert decoy.read_text() == "keep"


def test_concurrent_fixes_are_serialised(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, CONFIG)
    results: list[str] = []
    errors: list[BaseException] = []

    def run() -> None:
        try:
            results.append(b.fix(home)["action"])
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert sorted(results) == ["noop"] * 5 + ["raised"]
    text = (home / "config.toml").read_text()
    assert text.count(f"{b.KEY} =") == 1
    assert len(list(home.glob("config.toml.docbudget-bak-*"))) == 1


def test_lock_contention_times_out_with_exit_2(tmp_path: Path, monkeypatch) -> None:
    import fcntl

    home = _fix_home(tmp_path, CONFIG)
    lock = home / "config.toml.ade-lock"
    fd = os.open(str(lock), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    monkeypatch.setattr(b, "LOCK_WAIT_S", 0.3)
    try:
        with pytest.raises(b.BudgetError):
            b.fix(home)
    finally:
        os.close(fd)
    assert (home / "config.toml").read_text() == CONFIG


# --- session logs -----------------------------------------------------------------------


def _session(home: Path, day: str, name: str, records: list[dict], *, pad: int = 0) -> Path:
    d = home / "sessions" / day
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"rollout-{name}.jsonl"
    with p.open("w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")
        if pad:
            fh.write("x" * pad + "\n")
    return p


def test_scan_sessions_finds_warnings_without_transcript_text(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, "")
    warn = ("Combined user instructions use 36852 bytes, above the 32768-byte `project_doc_max_bytes` setting. "
            "The total includes global and thread instructions.")
    trunc = ("Loaded only 20000 of 60352 bytes from `/x/AGENTS.md` in environment `local` under the 32768-byte "
             "project instruction budget. Trim your project instructions.")
    _session(home, "2026/12/18", "a", [
        {"type": "session_meta", "payload": {"id": "abc"}},
        {"type": "event_msg", "payload": {"type": "warning", "message": warn}},
        {"type": "event_msg", "payload": {"type": "warning", "message": trunc}},
        # an agent merely quoting the warning mid-sentence is not a hit
        {"type": "response_item", "payload": {"text": "the operator saw: " + warn + " SECRET-PROSE"}},
    ])
    _session(home, "2026/12/17", "b", [{"type": "event_msg", "payload": {"message": "hello"}}])
    out = b.scan_sessions(home)
    assert out["scanned_files"] == 2
    kinds = sorted(h["kind"] for h in out["hits"])
    assert kinds == ["combined-over-budget", "project-doc-truncated"]
    combined = next(h for h in out["hits"] if h["kind"] == "combined-over-budget")
    assert combined["bytes"] == 36852 and combined["limit"] == 32768
    assert "SECRET-PROSE" not in json.dumps(out) and "/x/AGENTS.md" not in json.dumps(out)


def test_scan_sessions_caps_files_and_bytes(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, "")
    warn = {"type": "event_msg", "payload": {"message": "Combined user instructions use 5 bytes, above the 3-byte "
                                                         "`project_doc_max_bytes` setting. x"}}
    for i in range(5):
        _session(home, f"2026/12/1{i}", f"n{i}", [warn])
    capped_files = b.scan_sessions(home, max_files=2)
    assert capped_files["scanned_files"] == 2
    assert capped_files["truncated"] is True and capped_files["stop_reason"] == "file_budget"
    # a warning past the per-file head cap is not read
    _session(home, "2026/12/19", "late", [{"type": "pad"}], pad=5000)
    late = home / "sessions" / "2026/12/19" / "rollout-late.jsonl"
    with late.open("a") as fh:
        fh.write(json.dumps(warn) + "\n")
    out = b.scan_sessions(home, max_files=1, head_bytes=2000)
    assert out["hits"] == [] and out["scanned_bytes"] <= 2000
    assert out["truncated"] is True and out["stop_reason"] in ("file_budget", "head_bytes")
    # single-file head cap alone reports stop_reason == "head_bytes"
    single = tmp_path / "single"
    single.mkdir()
    _session(single, "2026/12/19", "only", [{"type": "pad"}], pad=5000)
    out_head = b.scan_sessions(single, max_files=40, head_bytes=2000)
    assert out_head["truncated"] is True and out_head["stop_reason"] == "head_bytes"
    # the total-bytes cap stops the scan early with explicit metadata
    out = b.scan_sessions(home, max_files=40, total_bytes=300)
    assert out["scanned_bytes"] <= 300
    assert out["truncated"] is True and out["stop_reason"] == "byte_budget"
    assert out["budget"]["total_bytes"] == 300


def test_scan_sessions_handles_oversized_decimal_integers_without_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F1: 5,000-digit integers in session logs must never trip int_max_str_digits ValueError."""
    import re as _re

    home = _fix_home(tmp_path, "project_doc_max_bytes = 262144\n")
    big_digits = "9" * 5000
    bogus_warn = (
        f"Combined user instructions use {big_digits} bytes, above the 32768-byte "
        "`project_doc_max_bytes` setting."
    )
    valid_warn = (
        "Combined user instructions use 40000 bytes, above the 32768-byte "
        "`project_doc_max_bytes` setting."
    )
    d = home / "sessions" / "2026" / "12" / "18"
    d.mkdir(parents=True)
    # Line 1: 5000-digit number inside warning string (previously crashed int(m.group(1)))
    # Line 2: 5000-digit raw JSON integer beside a valid warning (handled via parse_int=str)
    (d / "rollout-big-int.jsonl").write_text(
        json.dumps({"type": "event_msg", "payload": {"message": bogus_warn}}) + "\n"
        + f'{{"huge": {big_digits}, "message": {json.dumps(valid_warn)}}}\n',
        encoding="utf-8",
    )
    rep = b.check(home, scan=True)
    assert rep["status"] == "ok"
    hits = rep["sessions"]["hits"]
    assert len(hits) == 1 and hits[0]["bytes"] == 40000 and hits[0]["limit"] == 32768

    # Also verify _parse_session_hit's ValueError guard even if regex captures > 4300 digits
    unbounded = _re.compile(
        rb"Combined user instructions use (\d+) bytes, above the (\d+)-byte `project_doc_max_bytes` setting"
    )
    monkeypatch.setattr(b, "COMBINED_RE", unbounded)
    assert b._parse_session_hit(bogus_warn.encode("utf-8"), "rel.jsonl", "2026-12-18T00:00:00Z") is None


def test_scan_sessions_counts_skipped_project_doc_warning(tmp_path: Path) -> None:
    """F2: Codex's 'Skipped project instructions ... because the N-byte budget was exhausted' is counted."""
    home = _fix_home(tmp_path, "")
    skipped = (
        "Skipped project instructions in environment `local` starting at `/x/sub/AGENTS.md` "
        "because the 32768-byte budget was exhausted. Trim your project instructions to fit the budget."
    )
    env_exhausted = (
        "The 65536-byte project instruction budget was exhausted before checking environment `remote` "
        "or any later environments."
    )
    _session(home, "2026/12/18", "skip", [
        {"type": "event_msg", "payload": {"type": "warning", "message": skipped}},
        {"type": "event_msg", "payload": {"type": "warning", "message": env_exhausted}},
        # mid-sentence quote must still NOT count
        {"type": "response_item", "payload": {"text": "agent quoted: " + skipped}},
    ])
    out = b.scan_sessions(home)
    assert out["truncated"] is False and out["stop_reason"] is None
    hits = out["hits"]
    assert len(hits) == 2
    assert all(h["kind"] == "budget-exhausted" for h in hits)
    assert sorted(h["limit"] for h in hits) == [32768, 65536]
    assert "/x/sub/AGENTS.md" not in json.dumps(out)


def test_scan_sessions_enforces_wall_time_budget(tmp_path: Path) -> None:
    """F3: deterministic wall-time bound stops scan early and records truncation metadata."""
    home = _fix_home(tmp_path, "project_doc_max_bytes = 262144\n")
    warn = {"type": "event_msg", "payload": {"message": "Combined user instructions use 5 bytes, above the 3-byte "
                                                         "`project_doc_max_bytes` setting."}}
    for i in range(6):
        _session(home, f"2026/12/1{i}", f"t{i}", [warn])

    # Immediate zero wall-time budget stops before reading any files
    zero = b.scan_sessions(home, max_seconds=0.0)
    assert zero["scanned_files"] == 0 and zero["scanned_bytes"] == 0
    assert zero["truncated"] is True and zero["stop_reason"] == "time_budget"

    # Fake clock advances past max_seconds mid-scan
    ticks = iter([0.0, 0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 10.0, 10.0, 10.0, 10.0])

    def fake_clock() -> float:
        return next(ticks, 10.0)

    rep = b.check(home, scan=True, session_max_seconds=1.0, clock=fake_clock)
    sess = rep["sessions"]
    assert sess["truncated"] is True and sess["stop_reason"] == "time_budget"
    assert sess["scanned_files"] < 6
    assert sess["budget"]["max_seconds"] == 1.0
    assert "(truncated: time_budget)" in b.format_text(rep)


def test_enumerate_projects_enforces_worktree_wall_time_budget(tmp_path: Path) -> None:
    """F6: check()/doctor worktree enumeration stops cleanly when its wall-time budget expires."""
    r1 = _repo(tmp_path / "r1", 10)
    r2 = _repo(tmp_path / "r2", 20)
    cfg = {"projects": {str(r1): {"trust_level": "trusted"}, str(r2): {"trust_level": "trusted"}}}
    ticks = iter([0.0, 10.0, 10.0, 10.0])
    rows, notes = b.enumerate_projects(cfg, worktree_max_seconds=1.0, clock=lambda: next(ticks, 10.0))
    paths = {p for p, _ in rows}
    assert r1.resolve() in paths and r2.resolve() in paths
    assert any("wall-time budget" in n for n in notes)


def test_tests_are_hermetic_and_never_read_real_codex_home(tmp_path: Path) -> None:
    """F6: autouse fixture isolates CODEX_HOME and HOME inside tmp_path."""
    resolved = b.codex_home().resolve()
    assert resolved.is_relative_to(tmp_path.resolve())
    assert Path.home().resolve().is_relative_to(tmp_path.resolve())
    assert b.check()["status"] == "not-installed"


def test_scan_sessions_tolerates_missing_dir_and_garbage(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, "")
    empty = b.scan_sessions(home)
    assert empty["scanned_files"] == 0 and empty["scanned_bytes"] == 0 and empty["hits"] == []
    assert empty["truncated"] is False and empty["stop_reason"] is None
    d = home / "sessions" / "2026" / "12" / "18"
    d.mkdir(parents=True)
    (d / "rollout-bad.jsonl").write_bytes(b"\xff\xfe Combined user instructions use 1 bytes, above the 2-byte "
                                          b"`project_doc_max_bytes` setting\nnot json\n")
    assert b.scan_sessions(home)["hits"] == []


# --- CLI / updater unit / doctor row ------------------------------------------------------


def _run_cli(home: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-I", str(BIN / "ade-codex-doc-budget"), *args], capture_output=True,
                          text=True, env={"PATH": os.environ["PATH"], "CODEX_HOME": str(home), "HOME": str(home)},
                          check=False)


def test_cli_check_exit_codes_and_json(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, 'model = "x"\n')
    r = _run_cli(home, "check", "--json", "--no-sessions")
    assert r.returncode == 1
    assert json.loads(r.stdout)["status"] == "below"
    assert _run_cli(home, "fix").returncode == 0
    r = _run_cli(home, "check", "--json")
    assert r.returncode == 0 and json.loads(r.stdout)["status"] == "ok"
    (home / "config.toml").write_text("x = [\n")
    r = _run_cli(home, "check")
    assert r.returncode == 2 and "not valid TOML" in r.stderr
    assert _run_cli(home, "fix").returncode == 2


def test_cli_fix_dry_run(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, 'model = "x"\n')
    r = _run_cli(home, "fix", "--dry-run")
    assert r.returncode == 0 and "would-raise" in r.stdout
    assert (home / "config.toml").read_text() == 'model = "x"\n'


def _unit(name: str):
    path = REPO / "libexec" / "ade-updates.d" / "55-codex-doc-budget"
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def test_updater_unit_raises_then_is_a_noop(tmp_path: Path, monkeypatch, capsys) -> None:
    home = _fix_home(tmp_path, 'model = "x"\n')
    monkeypatch.setenv("CODEX_HOME", str(home))
    monkeypatch.delenv("ADE_DRY_RUN", raising=False)
    mod = _unit("unit55")
    assert mod.main() == 0
    assert "UPDATED codex-doc-budget (project_doc_max_bytes 32768 -> 262144)" in capsys.readouterr().out
    before = (home / "config.toml").read_bytes()
    assert mod.main() == 0
    assert "SKIPPED codex-doc-budget (limit 262144 already >= target 262144)" in capsys.readouterr().out
    assert (home / "config.toml").read_bytes() == before


def test_updater_unit_dry_run_skip_and_failure(tmp_path: Path, monkeypatch, capsys) -> None:
    home = _fix_home(tmp_path, 'model = "x"\n')
    monkeypatch.setenv("CODEX_HOME", str(home))
    mod = _unit("unit55b")
    monkeypatch.setattr(mod, "DRY_RUN", True)
    assert mod.main() == 0
    assert "WOULD_UPDATE codex-doc-budget" in capsys.readouterr().out
    assert (home / "config.toml").read_text() == 'model = "x"\n'
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "absent"))
    assert mod.main() == 0
    assert "SKIPPED codex-doc-budget (no Codex home)" in capsys.readouterr().out
    monkeypatch.setenv("CODEX_HOME", str(home))
    (home / "config.toml").write_text("bad = [\n")
    monkeypatch.setattr(mod, "DRY_RUN", False)
    assert mod.main() == 1
    assert capsys.readouterr().out.startswith("FAILED codex-doc-budget")


def test_updater_unit_is_a_valid_dropin_name() -> None:
    import re
    path = REPO / "libexec" / "ade-updates.d" / "55-codex-doc-budget"
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", path.name) and os.access(path, os.X_OK)


def test_doctor_observation_missing_ok_and_absent(tmp_path: Path) -> None:
    import ade_install

    assert ade_install.observe_codex_doc_budget(home=tmp_path) is None  # no ~/.codex
    codex = tmp_path / ".codex"
    codex.mkdir()
    (codex / "config.toml").write_text('model = "x"\n')
    low = ade_install.observe_codex_doc_budget(home=tmp_path)
    assert low is not None and low.status == "missing" and "ade-codex-doc-budget fix" in low.detail
    b.fix(codex)
    ok = ade_install.observe_codex_doc_budget(home=tmp_path)
    assert ok is not None and ok.status == "ok"
    (codex / "config.toml").write_text("bad = [\n")
    err = ade_install.observe_codex_doc_budget(home=tmp_path)
    assert err is not None and err.status == "error"


def test_instruction_lint_size_warning(tmp_path: Path) -> None:
    (tmp_path / "AGENTS.md").write_text("# x\n" + "y" * 100 + "\n")
    lint = REPO / "bin" / "instruction-lint"

    def run(extra: str = "") -> dict:
        r = subprocess.run([sys.executable, str(lint), "--root", str(tmp_path), "--json"],
                           capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stderr
        return json.loads(r.stdout)

    assert not [f for f in run()["findings"] if f["check"] == "size"]
    (tmp_path / "AGENTS.md").write_text("# x\n" + ("line of text\n" * 9000))
    out = run()
    sizes = [f for f in out["findings"] if f["check"] == "size"]
    assert len(sizes) == 1 and sizes[0]["severity"] == "warn" and out["summary"]["error"] == 0


# --- hardening guards -------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_home",
    [
        None,
        "",
        "   ",
        " /example/h",
        "/example/h ",
        "relative/home",
        "/example/h\x00x",
        "/example/h\x1bx",
        "/example/h\nx",
        "/example/h\u202ex",
        "/example/h\u200bx",
        "/example/h\u2028x",
        "/example/h\u2029x",
    ],
)
def test_safe_home_and_codex_home_reject_bad_home_without_pwd_fallback(
    monkeypatch: pytest.MonkeyPatch, bad_home: str | None,
) -> None:
    import pwd

    def _forbid_pwd(*args: object, **kwargs: object) -> object:
        raise AssertionError("pwd fallback must not be called")

    monkeypatch.setattr(pwd, "getpwuid", _forbid_pwd)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    if bad_home is not None and "\x00" in bad_home:
        with pytest.raises(b.BudgetError):
            b._safe_home({"HOME": bad_home})
        with pytest.raises(b.BudgetError):
            b.codex_home({"HOME": bad_home})
        return
    if bad_home is None:
        monkeypatch.delenv("HOME", raising=False)
    else:
        monkeypatch.setenv("HOME", bad_home)

    with pytest.raises(b.BudgetError):
        b._safe_home()
    with pytest.raises(b.BudgetError):
        b.codex_home()


@pytest.mark.parametrize(
    "bad_codex_home",
    [
        "   ",
        " /example/c",
        "/example/c ",
        "/example/c\x00x",
        "/example/c\x1bx",
        "/example/c\u202ex",
        "/example/c\u2028x",
        "~nonexistentuser/.codex",
    ],
)
def test_codex_home_rejects_bad_paths_and_invalid_tilde(
    tmp_path: Path, bad_codex_home: str,
) -> None:
    with pytest.raises(b.BudgetError):
        b.codex_home({"HOME": str(tmp_path), "CODEX_HOME": bad_codex_home})


def test_codex_home_tilde_expansion_uses_safe_home_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import pwd

    monkeypatch.setattr(pwd, "getpwuid", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("pwd called")))
    assert b.codex_home({"HOME": str(tmp_path), "CODEX_HOME": "~/.codex"}) == tmp_path / ".codex"
    assert b.codex_home({"HOME": str(tmp_path), "CODEX_HOME": "~//etc"}) == tmp_path / "etc"
    with pytest.raises(b.BudgetError):
        b.codex_home({"CODEX_HOME": "~/.codex"})


def test_fix_and_acquire_lock_refuse_symlinked_and_nondir_parent(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "config.toml").write_text('model = "x"\n')
    sym = tmp_path / "sym"
    sym.symlink_to(real)

    with pytest.raises(b.BudgetError, match="symlink"):
        b.fix(sym)
    with pytest.raises(b.BudgetError, match="symlink"):
        b.fix(sym, dry_run=True)
    assert (real / "config.toml").read_text() == 'model = "x"\n'
    assert not list(real.glob("config.toml.*"))

    with pytest.raises(b.BudgetError, match="symlink"):
        b._acquire_lock(sym / "config.toml.ade-lock")

    not_dir = tmp_path / "file"
    not_dir.write_text("x")
    with pytest.raises(b.BudgetError, match="non-directory"):
        b._acquire_lock(not_dir / "config.toml.ade-lock")


def test_lockfile_fifo_refusal_and_0600_mode(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, 'model = "x"\n')
    lock = home / "config.toml.ade-lock"
    os.mkfifo(lock)
    with pytest.raises(b.BudgetError, match="non-regular"):
        b._acquire_lock(lock)
    lock.unlink()

    lock.write_text("")
    os.chmod(lock, 0o644)
    fd = b._acquire_lock(lock)
    try:
        assert oct(os.fstat(fd).st_mode & 0o777) == "0o600"
    finally:
        b._release_lock(fd)


def test_backup_refuses_symlink_and_fifo_and_enforces_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import datetime, timezone

    class _FixedClock:
        @staticmethod
        def now(tz):  # noqa: ANN001
            return datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

    monkeypatch.setattr(b, "datetime", _FixedClock)
    stamp = "20261220T120000Z"

    # Symlink backup refused without touching target or config.toml
    home1 = _fix_home(tmp_path, 'model = "x"\n')
    decoy = tmp_path / "decoy.bak"
    decoy.write_text("keep")
    (home1 / f"config.toml.docbudget-bak-{stamp}").symlink_to(decoy)
    with pytest.raises(b.BudgetError, match="symlink"):
        b.fix(home1)
    assert decoy.read_text() == "keep"
    assert (home1 / "config.toml").read_text() == 'model = "x"\n'

    # FIFO backup refused without blocking or mutating config.toml
    home2 = tmp_path / "codex2"
    home2.mkdir()
    (home2 / "config.toml").write_text('model = "x"\n')
    os.mkfifo(home2 / f"config.toml.docbudget-bak-{stamp}")
    with pytest.raises(b.BudgetError, match="non-regular"):
        b.fix(home2)
    assert (home2 / "config.toml").read_text() == 'model = "x"\n'

    # Pre-existing permissive regular backup tightened to 0o600
    home3 = tmp_path / "codex3"
    home3.mkdir()
    (home3 / "config.toml").write_text('model = "x"\n')
    bak3 = home3 / f"config.toml.docbudget-bak-{stamp}"
    bak3.write_text("old")
    os.chmod(bak3, 0o644)
    res = b.fix(home3)
    assert res["action"] == "raised"
    assert oct(bak3.stat().st_mode & 0o777) == "0o600"
    assert bak3.read_text() == 'model = "x"\n'


def test_fdopen_failure_closes_fd_without_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = _fix_home(tmp_path, 'model = "x"\n')
    closed: list[int] = []
    real_close = os.close

    def _track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def _boom_fdopen(_fd: int, _mode: str) -> object:
        raise OSError("fdopen failed")

    monkeypatch.setattr(os, "close", _track_close)
    monkeypatch.setattr(os, "fdopen", _boom_fdopen)
    with pytest.raises(b.BudgetError):
        b._read_config_nofollow(home / "config.toml")
    assert len(closed) == 1


def test_read_config_and_fix_handle_tomllib_recursion_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_loads = b.tomllib.loads
    home = _fix_home(tmp_path, 'model = "x"\n')
    monkeypatch.setattr(
        b.tomllib,
        "loads",
        lambda _s: (_ for _ in ()).throw(RecursionError("deep")),
    )
    with pytest.raises(b.BudgetError, match="not valid TOML"):
        b.read_config(home / "config.toml")
    with pytest.raises(b.BudgetError, match="not valid TOML"):
        b._read_config_nofollow(home / "config.toml")

    # RecursionError during fix()'s post-edit tomllib.loads check
    calls = {"n": 0}

    def _second_recurses(raw: str) -> dict:
        calls["n"] += 1
        if calls["n"] >= 2:
            raise RecursionError("edit deep")
        return real_loads(raw)

    monkeypatch.setattr(b.tomllib, "loads", _second_recurses)
    with pytest.raises(b.BudgetError, match="edited TOML does not parse"):
        b.fix(home, target=262144)


def test_scan_sessions_rejects_non_finite_duplicate_and_recursive_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = _fix_home(tmp_path, "")
    warn = (
        "Combined user instructions use 40000 bytes, above the 32768-byte "
        "`project_doc_max_bytes` setting."
    )
    d = home / "sessions" / "2026" / "12" / "20"
    d.mkdir(parents=True)
    lines = [
        f'{{"x": NaN, "message": {json.dumps(warn)}}}',
        f'{{"x": Infinity, "message": {json.dumps(warn)}}}',
        f'{{"x": 1e999, "message": {json.dumps(warn)}}}',
        f'{{"a": 1, "a": 2, "message": {json.dumps(warn)}}}',
        f'{{"ok": true, "message": {json.dumps(warn)}}}',
    ]
    (d / "rollout-strict.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = b.scan_sessions(home)
    assert len(out["hits"]) == 1
    assert out["hits"][0]["bytes"] == 40000

    # RecursionError in json.loads is skipped cleanly rather than crashing scan_sessions
    monkeypatch.setattr(
        b.json,
        "loads",
        lambda *_a, **_k: (_ for _ in ()).throw(RecursionError("nested")),
    )
    out2 = b.scan_sessions(home)
    assert out2["hits"] == []


@pytest.mark.parametrize("bad_target", [True, False, 0, -1, b.MAX_TARGET + 1, 10**50, 1.5, "1000"])
def test_fix_rejects_invalid_target(tmp_path: Path, bad_target: object) -> None:
    home = _fix_home(tmp_path, 'model = "x"\n')
    with pytest.raises(b.BudgetError, match="target"):
        b.fix(home, target=bad_target)  # type: ignore[arg-type]
    assert (home / "config.toml").read_text() == 'model = "x"\n'


def test_cli_main_keyboard_interrupt_allow_nan_and_sanitized_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(b, "check", lambda **_k: (_ for _ in ()).throw(KeyboardInterrupt()))
    assert b.main(["check"]) == 130

    monkeypatch.setattr(b, "check", lambda **_k: {"status": "ok", "bad": float("nan")})
    assert b.main(["check", "--json"]) == 2
    assert capsys.readouterr().err.startswith("ade-codex-doc-budget:")

    monkeypatch.setattr(
        b,
        "check",
        lambda **_k: (_ for _ in ()).throw(b.BudgetError("boom\x1b[31m\u202e\nend")),
    )
    assert b.main(["check"]) == 2
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\u202e" not in err and "boom[31mend" in err

    assert b.main(["check\u202e"]) == 2
    assert "\u202e" not in capsys.readouterr().err

