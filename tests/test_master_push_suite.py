"""Exercise the master push suite selector as GitHub Actions runs it."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/test.yml"
SELECTOR = Path(".github/scripts/pytest-suite-needed.sh")
ZERO_SHA = "0" * 40


@pytest.fixture(scope="module")
def suite_step() -> str:
    yaml = pytest.importorskip("yaml")
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return next(
        step["run"] for step in workflow["jobs"]["pytest-linux"]["steps"]
        if step.get("id") == "suite"
    )


@pytest.mark.parametrize(
    ("changed_path", "before", "expected"),
    [
        (".github/workflows/check.yml", "base", "true"),
        ("bin/adversary_marker.py", "base", "true"),
        ("bin/ade_sign.py", "base", "true"),
        ("lib/ade-sign/nested/file", "base", "true"),
        ("lib/ade-coord/nested/file", "base", "true"),
        ("claude/hooks/nested/file", "base", "true"),
        ("libexec/nested/file", "base", "true"),
        ("bin/ordinary.py", "base", "false"),
        ("bin/ordinary.py", ZERO_SHA, "true"),
        ("bin/ordinary.py", "", "true"),
        ("bin/ordinary.py", "1" * 40, "true"),
    ],
)
def test_master_push_suite_selection(
    tmp_path: Path, suite_step: str, changed_path: str, before: str, expected: str,
) -> None:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_AUTHOR_NAME="Fixture",
        GIT_AUTHOR_EMAIL="fixture@example.com",
        GIT_COMMITTER_NAME="Fixture",
        GIT_COMMITTER_EMAIL="fixture@example.com",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=tmp_path, env=env, check=True,
            capture_output=True, text=True, timeout=30,
        ).stdout.strip()

    git("init", "--quiet")
    selector = tmp_path / SELECTOR
    selector.parent.mkdir(parents=True)
    selector.write_bytes((ROOT / SELECTOR).read_bytes())
    git("add", "--", str(SELECTOR))
    git("commit", "-m", "Base")
    base_sha = git("rev-parse", "HEAD")

    changed_file = tmp_path / changed_path
    changed_file.parent.mkdir(parents=True, exist_ok=True)
    changed_file.write_text("changed\n", encoding="utf-8")
    git("add", "--", changed_path)
    git("commit", "-m", "Push")

    output = tmp_path / "github-output"
    result = subprocess.run(
        ["bash", "-c", suite_step],
        cwd=tmp_path,
        env=dict(
            env,
            EVENT_NAME="push",
            BEFORE_SHA=base_sha if before == "base" else before,
            HEAD_SHA=git("rev-parse", "HEAD"),
            GITHUB_OUTPUT=str(output),
            GITHUB_STEP_SUMMARY=str(tmp_path / "github-summary"),
        ),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert output.read_text(encoding="utf-8") == f"needed={expected}\n"
