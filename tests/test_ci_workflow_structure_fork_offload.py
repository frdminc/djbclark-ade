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


def test_only_default_branch_workflow_can_use_the_mirror_environment():
    signal = load("fork-ci-push.yml")
    assert signal["on"] == {"push": {"branches": ["**", "!ci/run/**"]}}
    assert signal["permissions"] == {}
    assert "secrets." not in (WORKFLOWS / "fork-ci-push.yml").read_text()
    assert "vars.ADE_FORK_CI == 'on'" in signal["jobs"]["signal"]["if"]
    assert "!github.event.deleted" in signal["jobs"]["signal"]["if"]

    workflow = load("fork-ci-mirror.yml")
    assert workflow["on"] == {"workflow_run": {
        "workflows": [signal["name"]], "types": ["completed"],
        "branches": ["**", "!ci/run/**"],
    }}
    assert workflow["permissions"] == {}
    job = workflow["jobs"]["mirror"]
    assert job["environment"] == "ci-mirror"
    assert job["if"].split(" && ") == [
        "github.repository == 'frdminc/djbclark-ade'",
        "vars.ADE_FORK_CI == 'on'",
        "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
        "github.event.workflow_run.event == 'push'",
        "github.event.workflow_run.conclusion == 'success'",
        "github.event.workflow_run.head_repository.full_name == github.repository",
        "!startsWith(github.event.workflow_run.head_branch, 'ci/run/')",
    ]
    step, = job["steps"]
    assert "uses" not in step
    assert step["env"]["HEAD_SHA"] == "${{ github.event.workflow_run.head_sha }}"
    assert step["env"]["HEAD_BRANCH"] == "${{ github.event.workflow_run.head_branch }}"
    assert step["env"]["MIRROR_TOKEN"] == "${{ secrets.ADE_CI_MIRROR_TOKEN }}"
    assert '"$HEAD_SHA:$branch_ref"' in step["run"]
    assert "--force-with-lease=" in step["run"]
    all_mirror_secret_references = [
        path.name for path in WORKFLOWS.glob("*.yml")
        for _ in range(path.read_text().count("secrets.ADE_CI_MIRROR_TOKEN"))
    ]
    assert all_mirror_secret_references == ["fork-ci-mirror.yml"]


def test_upstream_tests_triggers_match_master():
    # Keep this baseline in sync with intentional changes to master's Tests
    # workflow. A branch push must never add required checks to a PR head.
    assert load("test.yml")["on"] == {
        "push": {"branches": ["master"]},
        "pull_request": None,
        "schedule": [{"cron": "17 */6 * * *"}],
        "workflow_dispatch": {"inputs": {
            "context_only": {
                "description": "Run only the focused context and Go cost checks",
                "type": "boolean", "default": False,
            },
            "macos": {
                "description": "Also run the suite on the macOS runner (off by default; on request only; ignored when context_only is set)",
                "type": "boolean", "default": False,
            },
        }},
    }


def test_fork_job_names_cannot_satisfy_upstream_gate():
    workflow = load("fork-ci.yml")
    assert workflow["on"] == {"push": {"branches": ["**"]}}
    assert set(workflow["jobs"]) == {"fork-pytest-linux", "fork-context-policy"}
    for key, job in workflow["jobs"].items():
        assert job.get("name", key) not in {"pytest-linux", "context-policy", "adversary-marker"}
        assert "github.repository_owner == 'danjcla'" in job["if"]
        assert job["runs-on"] == "ubuntu-latest"


def test_tests_jobs_share_the_opt_in_verifier():
    workflow = load("test.yml")
    assert workflow["env"]["FORK_CI_WORKFLOW"] == "fork-ci.yml"
    assert "vars.ADE_FORK_CI == 'on'" in workflow["env"]["FORK_CI_VERIFY"]
    assert "github.event_name == 'pull_request'" in workflow["env"]["FORK_CI_VERIFY"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in workflow["env"]["FORK_CI_VERIFY"]
    assert "secrets." not in (WORKFLOWS / "test.yml").read_text()
    jobs = workflow["jobs"]
    linux_compare, linux_verifier, checkout, fragments, *linux_native = jobs["pytest-linux"]["steps"]
    context_compare, context_verifier, *context_native = jobs["context-policy"]["steps"]
    assert (linux_compare, linux_verifier) == (context_compare, context_verifier)
    assert checkout["uses"].startswith("actions/checkout@")
    assert checkout["with"]["fetch-depth"] == "${{ steps.ci_trees.outputs.match == 'true' && 1 || 0 }}"
    assert fragments["name"] == "Validate changelog fragments"
    assert "if" not in checkout and "if" not in fragments
    for name, compare, verifier, native in (
        ("pytest-linux", linux_compare, linux_verifier, linux_native),
        ("context-policy", context_compare, context_verifier, context_native),
    ):
        assert compare["if"] == "env.FORK_CI_VERIFY == 'true'"
        assert verifier["if"] == "steps.ci_trees.outputs.match == 'true'"
        assert verifier["timeout-minutes"] == 12
        assert verifier["env"]["FORK_CI_RUN_WAIT_SECONDS"] == 480
        assert verifier["env"]["FORK_CI_POLL_SECONDS"] == 15
        assert "fork CI run not found after" in verifier["run"]
        assert "fork CI pending/failed" in verifier["run"]
        assert verifier["env"]["FORK_CI_API_TOKEN"] == "${{ github.token }}"
        assert workflow["permissions"] == {"contents": "read"}
        assert "permissions" not in jobs[name]
        assert verifier["env"]["HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"
        assert all(
            "steps.ci_trees.outputs.match != 'true'" in step["if"]
            or (name == "pytest-linux" and "steps.suite.outputs.needed == 'true'" in step["if"])
            for step in native
        )
    for job in [*jobs.values(), *load("fork-ci.yml")["jobs"].values()]:
        for step in job["steps"]:
            uses = step.get("uses", "")
            if uses.startswith("actions/checkout@"):
                assert step["with"]["persist-credentials"] is False
            if uses and not uses.startswith("./"):
                assert re.fullmatch(r".+@[0-9a-f]{40}", uses)


def test_fork_runs_the_same_native_commands():
    fork = load("fork-ci.yml")["jobs"]
    upstream = load("test.yml")["jobs"]
    assert [step.get("run") for step in fork["fork-context-policy"]["steps"]] == [
        step.get("run") for step in upstream["context-policy"]["steps"][2:]
    ]
    native = {step.get("name", step.get("uses")): step.get("run") for step in upstream["pytest-linux"]["steps"]}
    for step in fork["fork-pytest-linux"]["steps"]:
        if step.get("name") == "Run the test suite":
            assert step["run"] in native["Run the test suite"]
        else:
            assert step.get("run") == native[step.get("name", step.get("uses"))]


@pytest.mark.skipif(not shutil.which("jq"), reason="verifier runs with runner jq")
@pytest.mark.parametrize("scenario", ["success", "wrong-sha", "wrong-path", "wrong-repo",
                                     "wrong-event", "pending", "skipped-job", "api-error",
                                     "self-hosted", "missing-group", "partial-jobs",
                                     "failed-run", "missing-run", "rate-limit-then-success",
                                     "jobs-network-then-success", "persistent-429", "distant-reset"])
def test_verify_step_requires_exact_successful_fork_run(scenario, tmp_path):
    workflow = load("test.yml")
    step = next(step for step in workflow["jobs"]["pytest-linux"]["steps"]
                if step.get("name") == "Verify fork CI")
    repo = workflow["env"]["FORK_CI_REPO"]
    sha = "a" * 40
    run = {
        "id": 123, "head_sha": sha, "path": ".github/workflows/fork-ci.yml",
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
        "failed-run": {"conclusion": "failure"},
    }
    fake_curl = tmp_path / "curl"
    fake_curl.write_text(r"""#!/usr/bin/env python3
import os
from pathlib import Path
import sys
import time

args = sys.argv[1:]
def option(name):
    return args[args.index(name) + 1]

token = os.environ["FORK_CI_API_TOKEN"]
assert "-H" in args and "@-" in args
assert sys.stdin.read().strip() == f"Authorization: Bearer {token}"
assert not any(token in arg for arg in args)
assert 0 < int(option("--max-time")) <= 10
endpoint = "runs" if any("/workflows/fork-ci.yml/runs" in arg for arg in args) else "jobs"
assert endpoint == "runs" or any("/runs/123/jobs" in arg for arg in args)
calls = Path(os.environ["CALLS"])
with calls.open("a") as log:
    log.write(endpoint + "\n")
attempt = calls.read_text().splitlines().count(endpoint)
scenario = os.environ["SCENARIO"]
status, headers, body = 200, "", os.environ[endpoint.upper()]
if scenario == "api-error":
    status = 403
elif scenario == "rate-limit-then-success" and endpoint == "runs" and attempt == 1:
    status, headers = 403, "Retry-After: 0\r\n"
elif scenario == "jobs-network-then-success" and endpoint == "jobs" and attempt == 1:
    sys.exit(28)
elif scenario == "persistent-429":
    status, headers = 429, "retry-after: 0\r\n"
elif scenario == "distant-reset":
    status = 403
    headers = f"X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: {int(time.time()) + 600}\r\n"

Path(option("--dump-header")).write_text(headers)
Path(option("--output")).write_text(body)
print(status, end="")
""")
    fake_curl.chmod(0o700)
    jobs = [
        {"name": name, "conclusion": "success", "runner_group_name": "GitHub Actions", "runner_group_id": 0}
        for name in ("fork-pytest-linux", "fork-context-policy")
    ]
    if scenario == "skipped-job":
        jobs[0]["conclusion"] = "skipped"
    elif scenario == "self-hosted":
        jobs[0]["runner_group_id"] = 1
    elif scenario == "missing-group":
        jobs[0].pop("runner_group_name")
    calls = tmp_path / "calls"
    token = "local-test-token"
    env = os.environ | {
        "ADE_FORK_CI_CURL": str(fake_curl), "SCENARIO": scenario,
        "CALLS": str(calls), "FORK_CI_API_TOKEN": token,
        "FORK_CI_REPO": repo, "FORK_CI_WORKFLOW": "fork-ci.yml",
        "FORK_CI_RUN_WAIT_SECONDS": "0", "FORK_CI_POLL_SECONDS": "1",
        "HEAD_SHA": sha, "HEAD_BRANCH": "cloud/topic",
        "RUNS": json.dumps({"workflow_runs": [] if scenario == "missing-run" else [
            run | mismatches.get(scenario, {})
        ]}),
        "JOBS": json.dumps({"total_count": 101 if scenario == "partial-jobs" else 2, "jobs": jobs}),
    }
    result = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True,
                            text=True, timeout=10)
    expected_calls = {
        "success": ["runs", "jobs"],
        "rate-limit-then-success": ["runs", "runs", "jobs"],
        "jobs-network-then-success": ["runs", "jobs", "jobs"],
        "persistent-429": ["runs", "runs", "runs"],
        "skipped-job": ["runs", "jobs"],
        "self-hosted": ["runs", "jobs"],
        "missing-group": ["runs", "jobs"],
        "partial-jobs": ["runs", "jobs"],
    }
    assert calls.read_text().splitlines() == expected_calls.get(scenario, ["runs"])
    assert token not in result.stdout + result.stderr
    if scenario in {"success", "rate-limit-then-success", "jobs-network-then-success"}:
        assert result.returncode == 0, result.stderr
        assert f"https://github.com/{repo}/actions/runs/123" in result.stdout
    else:
        assert result.returncode == 1
        if scenario == "missing-run":
            assert "fork CI run not found after" in result.stderr
        else:
            assert "fork CI pending/failed:" in result.stderr
