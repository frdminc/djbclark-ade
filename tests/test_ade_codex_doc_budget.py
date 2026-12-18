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


def test_fix_follows_a_config_symlink(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, None)
    real = tmp_path / "elsewhere.toml"
    real.write_text("model = 'x'\n")
    (home / "config.toml").symlink_to(real)
    b.fix(home)
    assert (home / "config.toml").is_symlink()
    assert b.read_config(real)[1][b.KEY] == 262144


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
    assert b.scan_sessions(home, max_files=2)["scanned_files"] == 2
    # a warning past the per-file head cap is not read
    _session(home, "2026/12/19", "late", [{"type": "pad"}], pad=5000)
    late = home / "sessions" / "2026/12/19" / "rollout-late.jsonl"
    with late.open("a") as fh:
        fh.write(json.dumps(warn) + "\n")
    out = b.scan_sessions(home, max_files=1, head_bytes=2000)
    assert out["hits"] == [] and out["scanned_bytes"] <= 2000
    # the total-bytes cap stops the scan early
    out = b.scan_sessions(home, max_files=40, total_bytes=300)
    assert out["scanned_bytes"] <= 300


def test_scan_sessions_tolerates_missing_dir_and_garbage(tmp_path: Path) -> None:
    home = _fix_home(tmp_path, "")
    assert b.scan_sessions(home) == {"scanned_files": 0, "scanned_bytes": 0, "hits": []}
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
