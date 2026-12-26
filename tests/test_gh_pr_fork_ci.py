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


def test_gh_passes_utf8_encoding_with_replace(monkeypatch):
    mock_run = Mock(return_value=Mock(stdout="ok"))
    monkeypatch.setattr(ci.subprocess, "run", mock_run)
    assert ci.gh("api", "rate_limit") == "ok"
    assert mock_run.call_args.kwargs["encoding"] == "utf-8"
    assert mock_run.call_args.kwargs["errors"] == "replace"
    assert mock_run.call_args.kwargs["check"] is True
    assert mock_run.call_args.kwargs["text"] is True


@pytest.mark.parametrize("payload", [
    None,
    [],
    "bad",
    {},
    {"workflow_runs": None},
    {"workflow_runs": {}},
    {"workflow_runs": "bad"},
])
def test_latest_run_rejects_malformed_payload(monkeypatch, payload):
    monkeypatch.setattr(ci, "api", Mock(return_value=payload))
    with pytest.raises(ValueError, match="invalid workflow runs payload"):
        ci.latest_run(ci.UPSTREAM, SHA, BRANCH, "pull_request", PR)


@pytest.mark.parametrize("row", [
    None,
    "bad",
    {},
    run(ci.UPSTREAM, "pull_request", id=True),
    run(ci.UPSTREAM, "pull_request", id=0),
    run(ci.UPSTREAM, "pull_request", id=-1),
    run(ci.UPSTREAM, "pull_request", id="123"),
    run(ci.UPSTREAM, "pull_request", repository=None),
    run(ci.UPSTREAM, "pull_request", repository="bad"),
    run(ci.UPSTREAM, "pull_request", head_repository=None),
    run(ci.UPSTREAM, "pull_request", head_repository=[]),
    run(ci.UPSTREAM, "pull_request", pull_requests=None),
    run(ci.UPSTREAM, "pull_request", pull_requests="bad"),
    run(ci.UPSTREAM, "pull_request", pull_requests=[None, "bad", {"number": True}]),
])
def test_latest_run_skips_malformed_rows(monkeypatch, row):
    good = run(ci.UPSTREAM, "pull_request", id=50)
    monkeypatch.setattr(ci, "api", Mock(return_value={"workflow_runs": [row, good]}))
    assert ci.latest_run(ci.UPSTREAM, SHA, BRANCH, "pull_request", PR) == good


def test_latest_run_rejects_bool_pr_number_matching_pr_one(monkeypatch):
    spoof = run(ci.UPSTREAM, "pull_request", id=99, pull_requests=[{"number": True}])
    monkeypatch.setattr(ci, "api", Mock(return_value={"workflow_runs": [spoof]}))
    assert ci.latest_run(ci.UPSTREAM, SHA, BRANCH, "pull_request", 1) is None


@pytest.mark.parametrize("result", [
    None,
    [],
    {"total_count": True, "jobs": [{"name": "a"}]},
    {"total_count": False, "jobs": []},
    {"total_count": "1", "jobs": [{"name": "a"}]},
    {"total_count": 1, "jobs": "not-a-list"},
    {"total_count": 1, "jobs": ["not-a-dict"]},
    {"total_count": 1, "jobs": [None]},
])
def test_jobs_rejects_malformed_payload(monkeypatch, result):
    monkeypatch.setattr(ci, "api", Mock(return_value=result))
    with pytest.raises(ValueError, match="invalid workflow jobs payload"):
        ci.jobs(ci.UPSTREAM, {"id": 123})


def test_successful_fork_jobs_rejects_bool_runner_group_id_and_bad_shapes():
    bool_id = [
        {"name": name, "conclusion": "success", "runner_group_name": "GitHub Actions", "runner_group_id": False}
        for name in sorted(ci.FORK_JOBS)
    ]
    assert not ci.successful_fork_jobs(bool_id)
    assert not ci.successful_fork_jobs(None)
    assert not ci.successful_fork_jobs({})
    assert not ci.successful_fork_jobs("bad")
    assert not ci.successful_fork_jobs(["bad", "row"])
    assert not ci.successful_fork_jobs([
        {"name": ["unhashable"], "conclusion": "success", "runner_group_name": "GitHub Actions", "runner_group_id": 0},
        {"name": "fork-context-policy", "conclusion": "success", "runner_group_name": "GitHub Actions", "runner_group_id": 0},
    ])


@pytest.mark.parametrize("rows", [
    None,
    {},
    "bad",
    ["not-a-dict"],
    [{"name": 123, "conclusion": "failure", "steps": []}],
    [{"name": "pytest-linux", "conclusion": "failure", "steps": "not-a-list"}],
    [{"name": "pytest-linux", "conclusion": "failure", "steps": ["not-a-dict"]}],
    [{"name": "pytest-linux", "conclusion": "success", "steps": "not-a-list"}],
    [{"name": "pytest-linux", "conclusion": ["unhashable"], "steps": []}],
])
def test_failed_verifiers_fails_closed_on_malformed_rows(rows):
    assert not ci.failed_verifiers(rows)


@pytest.mark.parametrize("payload", [
    None,
    [],
    {},
    {"state": "open", "head": None},
    {"state": "open", "head": "bad"},
    {"state": "open", "head": {"repo": {"full_name": ci.UPSTREAM}, "sha": 123, "ref": BRANCH}},
    {"state": "open", "head": {"repo": {"full_name": ci.UPSTREAM}, "sha": SHA, "ref": ""}},
    {"state": "open", "head": {"repo": {"full_name": ci.UPSTREAM}, "sha": SHA, "ref": 123}},
    {"state": "open", "head": {"repo": {"full_name": ci.UPSTREAM}, "sha": SHA, "ref": "bad\nref"}},
    {"state": "open", "head": {"repo": {"full_name": ci.UPSTREAM}, "sha": SHA, "ref": "bad\x00ref"}},
    {"state": "open", "head": {"repo": {"full_name": ci.UPSTREAM}, "sha": SHA, "ref": "bad\x7fref"}},
])
def test_current_head_rejects_malformed_payload(monkeypatch, payload):
    monkeypatch.setattr(ci, "api", Mock(return_value=payload))
    with pytest.raises(ValueError):
        ci.current_head(PR)


@pytest.mark.parametrize("bad_id", [True, False, 0, -1, "--flag", "123", None])
@pytest.mark.parametrize("which", ["upstream", "fork"])
def test_reconcile_rejects_invalid_run_ids_without_calling_gh(monkeypatch, bad_id, which):
    upstream = run(ci.UPSTREAM, "pull_request", conclusion="failure")
    fork = run(ci.FORK, "push")
    verifier_job = {
        "name": "pytest-linux", "conclusion": "failure",
        "steps": [{"name": "Verify fork CI", "conclusion": "failure"}],
    }
    if which == "upstream":
        upstream["id"] = bad_id
        monkeypatch.setattr(ci, "latest_run", Mock(side_effect=[upstream]))
    else:
        fork["id"] = bad_id
        monkeypatch.setattr(ci, "latest_run", Mock(side_effect=[upstream, fork]))
        monkeypatch.setattr(ci, "jobs", Mock(side_effect=[[verifier_job]]))
    gh = Mock()
    monkeypatch.setattr(ci, "gh", gh)
    with pytest.raises(ValueError, match="invalid workflow run id"):
        ci.reconcile(PR, (SHA, BRANCH))
    gh.assert_not_called()


def test_main_rejects_wait_over_max():
    with pytest.raises(SystemExit) as excinfo:
        ci.main([str(PR), "--wait", str(ci.MAX_WAIT_MINUTES + 1)])
    assert excinfo.value.code == 2


@pytest.mark.parametrize("rl", [
    None,
    {},
    {"resources": None},
    {"resources": {}},
    {"resources": {"core": None}},
    {"resources": {"core": {}}},
    {"resources": {"core": {"remaining": True}}},
    {"resources": {"core": {"remaining": "1000"}}},
])
def test_main_rejects_malformed_rate_limit(monkeypatch, rl):
    monkeypatch.setattr(ci, "api", Mock(return_value=rl))
    assert ci.main([str(PR)]) == ci.FAILED


@pytest.mark.parametrize("exc,expected", [
    (RecursionError("deep"), ci.FAILED),
    (AttributeError("missing"), ci.FAILED),
    (KeyboardInterrupt(), 130),
])
def test_main_catches_errors_and_keyboard_interrupt(monkeypatch, exc, expected):
    monkeypatch.setattr(ci, "api", Mock(side_effect=exc))
    assert ci.main([str(PR)]) == expected
