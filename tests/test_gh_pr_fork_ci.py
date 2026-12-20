"""Exact-head evidence and lead-side retry behavior."""
import sys
from pathlib import Path
from unittest.mock import Mock, call

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import gh_pr_fork_ci as ci  # noqa: E402

SHA = "a" * 40
BRANCH = "cloud/slice"
PR = 42


def run(repo, trigger, **overrides):
    return {
        "id": 123, "head_sha": SHA, "head_branch": BRANCH,
        "path": f".github/workflows/{ci.FORK_WORKFLOW if repo == ci.FORK else ci.UPSTREAM_WORKFLOW}",
        "event": trigger,
        "repository": {"full_name": repo}, "head_repository": {"full_name": repo},
        "pull_requests": [{"number": PR}], "status": "completed", "conclusion": "success",
    } | overrides


@pytest.mark.parametrize("field,value", [
    ("head_sha", "b" * 40),
    ("head_branch", "other"),
    ("path", ".github/workflows/spoof.yml"),
    ("event", "workflow_dispatch"),
    ("head_repository", {"full_name": ci.UPSTREAM}),
    ("repository", {"full_name": ci.UPSTREAM}),
])
def test_lookup_rejects_mismatched_fork_evidence(monkeypatch, field, value):
    monkeypatch.setattr(ci, "api", Mock(return_value={
        "workflow_runs": [run(ci.FORK, "push", **{field: value})]
    }))
    assert ci.latest_run(ci.FORK, SHA, BRANCH, "push") is None


def test_lookup_binds_retry_to_this_pr_and_prefers_newest_run(monkeypatch):
    prior = run(ci.UPSTREAM, "pull_request")
    newest = prior | {"id": 124, "status": "queued"}
    other = newest | {"id": 125, "pull_requests": [{"number": PR + 1}]}
    api = Mock(return_value={"workflow_runs": [other, prior, newest]})
    monkeypatch.setattr(ci, "api", api)
    assert ci.latest_run(ci.UPSTREAM, SHA, BRANCH, "pull_request", PR) == newest
    assert api.call_args == call(
        f"repos/{ci.UPSTREAM}/actions/workflows/test.yml/runs",
        head_sha=SHA, branch=BRANCH, event="pull_request", per_page=20,
    )


@pytest.mark.parametrize("scenario,expected", [
    ("ready", ci.DONE), ("queued", ci.PENDING), ("missing", ci.PENDING),
    ("red", ci.FAILED), ("missing-job", ci.FAILED),
    ("missing-group", ci.FAILED), ("self-hosted", ci.FAILED), ("extra-job", ci.FAILED), ("real-failure", ci.FAILED),
    ("superseded-head", ci.PENDING), ("rerunning", ci.PENDING),
])
def test_rerun_only_failed_verifiers_on_current_green_head(monkeypatch, scenario, expected):
    upstream = run(ci.UPSTREAM, "pull_request", conclusion="failure")
    fork = run(ci.FORK, "push")
    verifier_job = {
        "name": "pytest-linux", "conclusion": "failure",
        "steps": [{"name": "Verify fork CI", "conclusion": "failure"}],
    }
    fork_jobs = [
        {"name": name, "conclusion": "success", "runner_group_name": "GitHub Actions", "runner_group_id": 0}
        for name in sorted(ci.FORK_JOBS)
    ]
    fresh = upstream
    head = (SHA, BRANCH)
    if scenario == "queued":
        fork["status"] = "queued"
    elif scenario == "missing":
        fork = None
    elif scenario == "red":
        fork["conclusion"] = "failure"
    elif scenario == "missing-job":
        fork_jobs.pop()
    elif scenario == "missing-group":
        fork_jobs[0].pop("runner_group_name")
    elif scenario == "self-hosted":
        fork_jobs[0]["runner_group_id"] = 1
    elif scenario == "extra-job":
        fork_jobs.append({"name": "extra", "conclusion": "success"})
    elif scenario == "real-failure":
        verifier_job["steps"][0]["name"] = "Run the test suite"
    elif scenario == "superseded-head":
        head = ("b" * 40, BRANCH)
    elif scenario == "rerunning":
        fresh = upstream | {"status": "queued"}

    monkeypatch.setattr(ci, "latest_run", Mock(side_effect=[upstream, fork, fresh]))
    monkeypatch.setattr(ci, "jobs", Mock(side_effect=[[verifier_job], fork_jobs]))
    monkeypatch.setattr(ci, "current_head", Mock(return_value=head))
    gh = Mock()
    monkeypatch.setattr(ci, "gh", gh)
    assert ci.reconcile(PR, (SHA, BRANCH)) == expected
    if scenario == "ready":
        gh.assert_called_once_with(
            "run", "rerun", "123", "--failed", "--repo", f"github.com/{ci.UPSTREAM}"
        )
    else:
        gh.assert_not_called()
