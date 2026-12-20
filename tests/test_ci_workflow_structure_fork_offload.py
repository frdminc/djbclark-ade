"""Keep required checks and mirror boundaries visible in the workflow YAML."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest
import yaml


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def load(name):
    config = yaml.safe_load((WORKFLOWS / name).read_text())
    config["on"] = config.pop(True)
    return config


def test_mirror_is_default_off_and_passes_only_the_event_sha_and_ref():
    workflow = load("fork-ci-mirror.yml")
    assert workflow["on"] == {"push": {"branches": ["**"]}}
    assert workflow["permissions"] == {}
    job = workflow["jobs"]["mirror"]
    assert job["if"] == (
        "github.repository == 'frdminc/djbclark-ade' "
        "&& vars.ADE_FORK_CI == 'on' && !github.event.deleted"
    )
    step, = job["steps"]
    assert "uses" not in step
    assert step["env"]["MIRROR_TOKEN"] == "${{ secrets.ADE_CI_MIRROR_TOKEN }}"
    assert '"$GITHUB_SHA:$GITHUB_REF"' in step["run"]
    assert "--force-with-lease=" in step["run"]


def test_tests_jobs_keep_the_required_names_and_share_the_verifier():
    workflow = load("test.yml")
    assert workflow["on"]["push"] == {"branches": ["**"]}
    assert "vars.ADE_FORK_CI == 'on'" in workflow["env"]["FORK_CI_VERIFY"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in workflow["env"]["FORK_CI_VERIFY"]
    assert "secrets." not in (WORKFLOWS / "test.yml").read_text()
    jobs = workflow["jobs"]
    assert jobs["pytest-linux"]["steps"][:2] == jobs["context-policy"]["steps"][:2]
    for name in ("pytest-linux", "context-policy"):
        job = jobs[name]
        assert "github.repository == 'danjcla/djbclark-ade'" in job["if"]
        assert "vars.ADE_FORK_CI != 'on'" in job["if"]
        compare, verifier, *native = job["steps"]
        assert compare["if"] == "env.FORK_CI_VERIFY == 'true'"
        assert verifier["if"] == "steps.ci_trees.outputs.match == 'true'"
        assert verifier["env"]["HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
        assert all("steps.ci_trees.outputs.match != 'true'" in step["if"] for step in native)
    for job in jobs.values():
        for step in job["steps"]:
            uses = step.get("uses", "")
            if uses.startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False
            if uses and not uses.startswith("./"):
                assert re.fullmatch(r".+@[0-9a-f]{40}", uses)


@pytest.mark.skipif(not shutil.which("jq"), reason="verifier runs with runner jq")
@pytest.mark.parametrize("scenario", ["success", "wrong-sha", "wrong-path", "wrong-repo",
                                     "wrong-event", "pending", "skipped-job", "api-error"])
def test_verify_step_requires_exact_successful_fork_run(scenario, tmp_path):
    workflow = load("test.yml")
    step = workflow["jobs"]["pytest-linux"]["steps"][1]
    repo = workflow["env"]["FORK_CI_REPO"]
    sha = "a" * 40
    run = {
        "id": 123, "head_sha": sha, "path": ".github/workflows/test.yml",
        "head_branch": "cloud/topic", "event": "push", "status": "completed",
        "conclusion": "success", "head_repository": {"full_name": repo},
        "repository": {"full_name": repo},
    }
    mismatches = {
        "wrong-sha": {"head_sha": "b" * 40},
        "wrong-path": {"path": ".github/workflows/other.yml"},
        "wrong-repo": {"head_repository": {"full_name": "other/repo"}},
        "wrong-event": {"event": "workflow_dispatch"},
        "pending": {"status": "in_progress", "conclusion": None},
    }
    fake_curl = tmp_path / "curl"
    fake_curl.write_text("""#!/bin/sh
if [ "$SCENARIO" = api-error ]; then
    exit 22
fi
case "$*" in
    *'/workflows/test.yml/runs'*) printf '%s\n' "$RUNS" ;;
    *'/runs/123/jobs'*) printf '%s\n' "$JOBS" ;;
    *) exit 1 ;;
esac
""")
    fake_curl.chmod(0o700)
    env = os.environ | {
        "PATH": f"{tmp_path}:{os.environ['PATH']}", "SCENARIO": scenario,
        "FORK_CI_REPO": repo, "FORK_CI_WORKFLOW": "test.yml",
        "HEAD_SHA": sha, "HEAD_BRANCH": "cloud/topic",
        "RUNS": json.dumps({"workflow_runs": [run | mismatches.get(scenario, {})]}),
        "JOBS": json.dumps({"jobs": [
            {"name": "pytest-linux", "conclusion": "success"},
            {"name": "context-policy",
             "conclusion": "skipped" if scenario == "skipped-job" else "success"},
        ]}),
    }
    result = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True,
                            text=True, timeout=10)
    if scenario == "success":
        assert result.returncode == 0, result.stderr
        assert f"https://github.com/{repo}/actions/runs/123" in result.stdout
    else:
        assert result.returncode == 1
        assert "fork CI pending/failed:" in result.stderr
