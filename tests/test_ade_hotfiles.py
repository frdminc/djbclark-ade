"""Tests for bin/ade-hotfiles (docs/parallel-dev.md section IV.8, IX #16)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "bin" / "ade-hotfiles"


def _git(cwd: Path, *args: str, date: str | None = None) -> str:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR")
    }
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
    )
    if date:
        env["GIT_AUTHOR_DATE"] = date
        env["GIT_COMMITTER_DATE"] = date
    r = subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=env)
    return r.stdout.strip()


def _commit_files(repo: Path, files: dict[str, str], msg: str, *, date: str = "2026-12-15T12:00:00Z") -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        _git(repo, "add", rel)
    _git(repo, "commit", "-q", "-m", msg, date=date)
    return _git(repo, "rev-parse", "HEAD")


def _run(*args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True, env=env, timeout=60)


@pytest.fixture
def sample_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "master")
    # 5 commits spread over different dates
    _commit_files(
        repo,
        {
            "bin/hot.py": "v1\n",
            "docs/cold.md": "v1\n",
            "changelog.d/pr1.md": "- one (#1)\n",
        },
        "c1",
        date="2026-11-01T10:00:00Z",
    )
    _commit_files(
        repo,
        {
            "bin/hot.py": "v2\n",
            "bin/warm.py": "v1\n",
            "changelog.d/pr2.md": "- two (#2)\n",
        },
        "c2",
        date="2026-12-10T10:00:00Z",
    )
    _commit_files(
        repo,
        {
            "bin/hot.py": "v3\n",
            "bin/warm.py": "v2\n",
            "changelog.d/pr3.md": "- three (#3)\n",
        },
        "c3",
        date="2026-12-16T10:00:00Z",
    )
    _commit_files(
        repo,
        {
            "bin/hot.py": "v4\n",
            "changelog.d/pr4.md": "- four (#4)\n",
        },
        "c4",
        date="2026-12-17T10:00:00Z",
    )
    _git(repo, "commit", "-q", "--allow-empty", "-m", "empty commit", date="2026-12-18T10:00:00Z")
    return repo


def test_ranks_files_and_excludes_changelog_by_default(sample_repo: Path) -> None:
    r = _run("--repo", str(sample_repo), "--json")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["commits_scanned"] == 5
    assert data["excludes"] == ["changelog.d/"]
    assert data["files"] == [
        {"path": "bin/hot.py", "commits": 4},
        {"path": "bin/warm.py", "commits": 2},
        {"path": "docs/cold.md", "commits": 1},
    ]


def test_markdown_table_output(sample_repo: Path) -> None:
    r = _run("--repo", str(sample_repo), "--top", "2")
    assert r.returncode == 0, r.stderr
    assert "| File | Commits touching it |" in r.stdout
    assert "| `bin/hot.py` | 4 |" in r.stdout
    assert "| `bin/warm.py` | 2 |" in r.stdout
    assert "docs/cold.md" not in r.stdout
    assert "changelog.d/" not in r.stdout.split("\n\n")[0]


def test_no_default_excludes_and_custom_exclude(sample_repo: Path) -> None:
    r = _run("--repo", str(sample_repo), "--no-default-excludes", "--exclude", "bin/*.py", "--json")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    paths = [row["path"] for row in data["files"]]
    assert "bin/hot.py" not in paths
    assert "bin/warm.py" not in paths
    assert "changelog.d/pr1.md" in paths
    assert "docs/cold.md" in paths


def test_commits_limit_and_since_window(sample_repo: Path) -> None:
    r = _run("--repo", str(sample_repo), "--commits", "2", "--json")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["commits_scanned"] == 2
    assert data["files"] == [{"path": "bin/hot.py", "commits": 1}]

    r2 = _run("--repo", str(sample_repo), "--since", "2026-12-15T00:00:00Z", "--json")
    assert r2.returncode == 0, r2.stderr
    data2 = json.loads(r2.stdout)
    assert data2["commits_scanned"] == 3
    assert data2["files"] == [
        {"path": "bin/hot.py", "commits": 2},
        {"path": "bin/warm.py", "commits": 1},
    ]


def test_since_short_units_and_empty_window(sample_repo: Path) -> None:
    r = _run("--repo", str(sample_repo), "--since", "2030-01-01", "--json")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["commits_scanned"] == 0
    assert data["files"] == []

    # Short unit shorthand accepted (e.g. 7d)
    r2 = _run("--repo", str(sample_repo), "--since", "7d", "--commits", "200")
    assert r2.returncode == 0, r2.stderr


def test_section_file_mode_tracks_markdown_headings_and_ignores_fences(tmp_path: Path) -> None:
    repo = tmp_path / "sec-repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "master")
    base_doc = (
        "Preamble line.\n\n"
        "## Read before acting\n"
        "| Topic | Doc |\n"
        "|---|---|\n"
        "| A | docs/a.md |\n\n"
        "## Standing orders\n"
        "```markdown\n"
        "## Fake heading inside fence\n"
        "```\n"
        "Order 1.\n"
    )
    _commit_files(repo, {"AGENTS.md": base_doc}, "init doc")
    # Touch table only
    doc2 = base_doc.replace("| A | docs/a.md |", "| A | docs/a.md |\n| B | docs/b.md |")
    _commit_files(repo, {"AGENTS.md": doc2}, "add row B")
    # Touch table again
    doc3 = doc2.replace("| B | docs/b.md |", "| B | docs/b.md |\n| C | docs/c.md |")
    _commit_files(repo, {"AGENTS.md": doc3}, "add row C")
    # Touch line after fenced fake heading -> must attribute to `## Standing orders`, not fake heading
    doc4 = doc3.replace("Order 1.", "Order 1 revised.")
    _commit_files(repo, {"AGENTS.md": doc4}, "edit standing order")

    r = _run("--repo", str(repo), "--section-file", "AGENTS.md", "--json")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert data["section_file"] == "AGENTS.md"
    assert data["file_commits"] == 4
    by_sec = {row["section"]: row for row in data["sections"]}
    assert "## Fake heading inside fence" not in by_sec
    assert by_sec["## Read before acting"]["commits"] == 3
    assert by_sec["## Standing orders"]["commits"] == 2
    assert by_sec["(preamble)"]["commits"] == 1
    assert by_sec["## Read before acting"]["share"] == 0.75

    # Human table format
    r_tbl = _run("--repo", str(repo), "--section-file", "AGENTS.md")
    assert r_tbl.returncode == 0, r_tbl.stderr
    assert "| Section (`AGENTS.md`) | Commits touching it | Share |" in r_tbl.stdout
    assert "75.0%" in r_tbl.stdout


def test_ignores_inherited_git_dir_env(sample_repo: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q", "-b", "master")
    _commit_files(other, {"only_in_other.txt": "x\n"}, "other")

    r = _run(
        "--repo",
        str(sample_repo),
        "--json",
        extra_env={"GIT_DIR": str(other / ".git"), "GIT_WORK_TREE": str(other)},
    )
    assert r.returncode == 0, r.stderr
    paths = [row["path"] for row in json.loads(r.stdout)["files"]]
    assert "bin/hot.py" in paths
    assert "only_in_other.txt" not in paths


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--ref", "--all"],
        ["--since", "--all"],
        ["--commits", "-1"],
        ["--top", "-5"],
        ["--section-file", "../AGENTS.md"],
        ["--section-file", "/etc/passwd"],
        ["--section-file", "-AGENTS.md"],
        ["--ref", "nonexistent-ref-xyz"],
    ],
)
def test_invalid_inputs_exit_2(sample_repo: Path, bad_args: list[str]) -> None:
    r = _run("--repo", str(sample_repo), *bad_args)
    assert r.returncode == 2
    assert "ade-hotfiles:" in r.stderr


def test_non_git_directory_exits_2(tmp_path: Path) -> None:
    plain = tmp_path / "not-a-repo"
    plain.mkdir()
    r = _run("--repo", str(plain))
    assert r.returncode == 2
    assert "not a git repository" in r.stderr


def test_section_file_counts_deleted_section_in_replacement_hunk(tmp_path: Path) -> None:
    repo = tmp_path / "sec-replace"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "master")
    doc_v1 = (
        "## Intro\n"
        "Line A.\n"
        "## Removed Section\n"
        "Body to remove.\n"
        "## Footer\n"
        "Keep footer.\n"
    )
    _commit_files(repo, {"DOC.md": doc_v1}, "init")
    # Replace final line of Intro AND delete the entire Removed Section in one hunk.
    doc_v2 = (
        "## Intro\n"
        "Line A updated.\n"
        "## Footer\n"
        "Keep footer.\n"
    )
    _commit_files(repo, {"DOC.md": doc_v2}, "replace intro and drop section")

    r = _run("--repo", str(repo), "--section-file", "DOC.md", "--json")
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    by_sec = {row["section"]: row for row in data["sections"]}
    assert by_sec["## Intro"]["commits"] == 2
    assert by_sec["## Removed Section"]["commits"] == 2
    assert by_sec["## Footer"]["commits"] == 1

