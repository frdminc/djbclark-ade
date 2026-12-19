"""Issue #1144 addendum: runner-capacity classification, one rerun, superseded queued-run cancel, queued timeouts."""
import importlib.machinery
import importlib.util
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "bin"))
import gh_pr_infra as infra  # noqa: E402

_loader = importlib.machinery.SourceFileLoader("gh_pr_wait_under_test", str(REPO / "bin" / "gh-pr-wait"))
wait = importlib.util.module_from_spec(importlib.util.spec_from_loader(_loader.name, _loader))
sys.modules[_loader.name] = wait
_loader.exec_module(wait)

HEAD, OLD = "a" * 40, "b" * 40
PR = SimpleNamespace(host="github.com", owner="frdminc", repo="demo", number=7)
NOTE = [{"message": "The job was not acquired by Runner of type hosted even after multiple attempts"}]


class Api:
    """Fake `gh api`: routes by the path after repos/<o>/<r>/; records POSTs."""

    def __init__(self, routes):
        self.routes, self.posts = routes, []

    def __call__(self, args, timeout):
        method, path = args[args.index("-X") + 1], args[-1].split("/", 3)[3]
        if method == "POST":
            self.posts.append(path)
            return 0, "", ""
        if path not in self.routes:
            return 1, "", "not found"
        return 0, json.dumps(self.routes[path]), ""


def _listing(key, rows):
    return {key: rows, "total_count": len(rows)}


def _failed_routes(attempt=1, steps=(), notes=NOTE, extra_jobs=(), event="pull_request", job_extra=None):
    run = {"id": 5, "run_attempt": attempt, "status": "completed", "conclusion": "failure",
           "head_sha": HEAD, "event": event}
    job = {"id": 50, "name": "macos", "status": "completed", "conclusion": "failure", "steps": list(steps)}
    if job_extra:
        job.update(job_extra)
    return {
        f"actions/runs?head_sha={HEAD}&per_page=100": _listing("workflow_runs", [run]),
        "actions/runs/5/jobs?filter=latest&per_page=100": _listing("jobs", [job, *extra_jobs]),
        "check-runs/50/annotations?per_page=50": notes,
        "check-runs/51/annotations?per_page=50": [],
    }


def _sibling(steps=(), conclusion="cancelled"):
    return {"id": 51, "name": "linux", "status": "completed", "conclusion": conclusion, "steps": list(steps)}


def test_a_never_acquired_job_is_infra_even_with_a_zero_step_cancelled_sibling():
    api = Api(_failed_routes(extra_jobs=[_sibling()]))
    assert infra.infra_failed_runs(api, PR, HEAD, ["macos", "linux"], 5) == [(5, 1)]


@pytest.mark.parametrize("routes,failed", [
    (_failed_routes(steps=[{"name": "x"}]), ["macos"]),                       # a step ran
    (_failed_routes(notes=[{"message": "Process completed with exit code 1"}]), ["macos"]),
    (_failed_routes(extra_jobs=[_sibling(conclusion="failure")]), ["macos"]),  # a second, unexplained failure
    (_failed_routes(extra_jobs=[_sibling(steps=[{"name": "t"}])]), ["macos"]),
    (_failed_routes(), ["macos", "external-check"]),                          # a failed check no run explains
    (_failed_routes(), ["macos", "macos"]),
    ({}, ["macos"]),                                                          # unreadable
], ids=["steps", "no-annotation", "second-failure", "cancelled-after-steps", "foreign", "same-name", "unreadable"])
def test_anything_else_stays_a_check_failure(routes, failed):
    assert infra.infra_failed_runs(Api(routes), PR, HEAD, failed, 5) is None


def test_rerun_once_only_for_attempt_one_and_our_repositories(tmp_path):
    api, log = Api({}), []
    assert infra.rerun_once(api, PR, tmp_path, 5, 1, 5, log.append)
    assert not infra.rerun_once(api, PR, tmp_path, 5, 1, 5, log.append)
    assert not infra.rerun_once(api, PR, tmp_path, 6, 2, 5, log.append)
    other = SimpleNamespace(host="github.com", owner="someone", repo="demo", number=7)
    assert not infra.rerun_once(api, other, tmp_path, 8, 1, 5, log.append)
    assert api.posts == ["actions/runs/5/rerun-failed-jobs"]
    assert len(log) == 1


def _run(run_id, sha, status, created, event="pull_request", repo="frdminc/demo", branch="feat/x"):
    return {"id": run_id, "head_sha": sha, "status": status, "event": event, "head_branch": branch,
            "head_repository": {"full_name": repo}, "created_at": f"2026-12-01T00:{created:02d}:00Z"}


def _sweep_routes(rows, jobs=None):
    routes = {
        "pulls/7": {"head": {"sha": HEAD, "ref": "feat/x", "repo": {"full_name": "frdminc/demo"}}},
        "actions/runs?branch=feat%2Fx&per_page=100": {"workflow_runs": rows},
    }
    for r in rows:
        routes[f"actions/runs/{r['id']}"] = r
        routes[f"actions/runs/{r['id']}/jobs?filter=latest&per_page=100"] = _listing(
            "jobs", (jobs or {}).get(r["id"], [{"status": "queued"}]))
    return routes


def test_only_queued_unstarted_runs_of_older_heads_are_cancelled():
    rows = [
        _run(1, OLD, "queued", 1),
        _run(2, OLD, "in_progress", 1),
        _run(3, OLD, "queued", 1),                                  # has a started job
        _run(4, HEAD, "queued", 10),                                # current head
        _run(5, "c" * 40, "queued", 20),                            # newer than the current head
        _run(6, OLD, "queued", 1, event="pull_request_target"),
        _run(7, OLD, "queued", 1, repo="someone/demo"),
        _run(8, OLD, "queued", 1, branch="other"),
        _run(9, OLD, "queued", 1),                                  # a job already finished
    ]
    api = Api(_sweep_routes(rows, jobs={3: [{"status": "in_progress"}, {"status": "queued"}],
                                        9: [{"status": "completed"}]}))
    assert infra.cancel_superseded(api, PR, HEAD, 5, lambda m: None) == [1]
    assert api.posts == ["actions/runs/1/cancel"]


@pytest.mark.parametrize("change", ["moved-head", "no-current-run", "started-meanwhile"])
def test_the_sweep_leaves_github_alone_when_unsure(change):
    rows = [_run(1, OLD, "queued", 1), _run(4, HEAD, "queued", 10)]
    routes = _sweep_routes(rows)
    if change == "moved-head":
        routes["pulls/7"]["head"]["sha"] = "c" * 40
    elif change == "no-current-run":
        routes = _sweep_routes(rows[:1])
    else:
        routes["actions/runs/1"] = {**rows[0], "status": "in_progress"}
    api = Api(routes)
    assert not infra.cancel_superseded(api, PR, HEAD, 5, lambda m: None)
    assert api.posts == []


def _pr(status, conclusion=""):
    return {"state": "OPEN", "headRefOid": HEAD, "statusCheckRollup": [
        {"__typename": "CheckRun", "name": "macos", "status": status, "conclusion": conclusion}]}


def _policy(monkeypatch, tmp_path, api, state):
    monkeypatch.setattr(wait, "run_gh", lambda args, timeout: api(args, timeout))
    monkeypatch.setenv("GH_PR_WAIT_STATE_DIR", str(tmp_path))
    pr = _pr("COMPLETED", "FAILURE")
    failed = wait.EvalDecision(done=True, exit_code=1, reason="checks_failed")
    return wait._apply_infra_policy(PR, pr, state, failed, deadline_mono=time.monotonic() + 30, log_fn=None)


def test_wait_reruns_once_then_surfaces_infra_not_acquired(monkeypatch, tmp_path):
    api = Api(_failed_routes())
    state = wait.EvalState(for_mode="checks", auto_rerun=True)
    first = _policy(monkeypatch, tmp_path, api, state)
    assert (first.done, first.reason) == (False, "infra_rerun_pending")
    assert _policy(monkeypatch, tmp_path, api, state).done is False  # GitHub has not shown the new attempt yet
    api.routes.update(_failed_routes(attempt=2))
    last = _policy(monkeypatch, tmp_path, api, state)
    assert (last.done, last.ok, last.exit_code, last.reason) == (True, False, 1, "infra_not_acquired")
    assert api.posts == ["actions/runs/5/rerun-failed-jobs"]


def test_without_auto_rerun_the_verdict_is_immediate_and_real_failures_are_unchanged(monkeypatch, tmp_path):
    api = Api(_failed_routes())
    state = wait.EvalState(for_mode="checks")
    assert _policy(monkeypatch, tmp_path, api, state).reason == "infra_not_acquired"
    real = Api(_failed_routes(steps=[{"name": "pytest"}]))
    assert _policy(monkeypatch, tmp_path, real, state).reason == "checks_failed"
    assert api.posts == [] and real.posts == []


@pytest.mark.parametrize("status,conclusion,expected", [
    ("QUEUED", "", ("timeout_queued_runner_capacity", "runner_queue")),
    ("WAITING", "", ("timeout_queued_runner_capacity", "runner_queue")),
    ("IN_PROGRESS", "", ("timeout", "checks_in_progress")),
    ("COMPLETED", "SUCCESS", ("timeout", "unknown")),
    ("UNRECOGNIZED", "", ("timeout", "unknown")),
])
def test_timeout_observes_checks_without_changing_legacy_reason(status, conclusion, expected):
    log = []
    assert wait._timeout_details("checks", _pr(status, conclusion), log.append) == expected
    assert bool(log) is (expected[0] != "timeout")


@pytest.mark.parametrize("head", [OLD, "", "x" * 40, "head\nextra"])
def test_active_observation_requires_a_valid_snapshot_head(head):
    pr = {**_pr("IN_PROGRESS"), "headRefOid": head}
    expected = "checks_in_progress" if head == OLD else "unknown"
    assert wait._timeout_details("checks", pr, lambda _: None) == ("timeout", expected)


def test_adversary_marker_must_be_the_only_pending_status_context():
    marker = {"__typename": "StatusContext", "context": "adversary-marker", "state": "PENDING"}
    pr = _pr("COMPLETED", "SUCCESS")
    pr["statusCheckRollup"].append(marker)
    assert wait._timeout_details("checks", pr, lambda _: None) == ("timeout", "adversary_marker_pending")

    pr["statusCheckRollup"].append({"__typename": "StatusContext", "context": "other", "state": "EXPECTED"})
    assert wait._timeout_details("checks", pr, lambda _: None) == ("timeout", "unknown")

    pr["statusCheckRollup"] = [{"__typename": "CheckRun", "name": "adversary-marker", "status": "QUEUED"}]
    assert wait._timeout_details("checks", pr, lambda _: None) == ("timeout_queued_runner_capacity", "runner_queue")


def test_review_waits_keep_the_plain_timeout():
    assert wait._timeout_details("review", _pr("QUEUED"), lambda _: None) == ("timeout", None)


def test_mixed_failed_and_queued_checks_keep_plain_timeout():
    """Codex P2 regression: never report capacity-only timeout when any check already failed."""
    pr = {
        "state": "OPEN",
        "headRefOid": HEAD,
        "statusCheckRollup": [
            {"__typename": "CheckRun", "name": "linux", "status": "COMPLETED", "conclusion": "FAILURE"},
            {"__typename": "CheckRun", "name": "macos", "status": "QUEUED", "conclusion": ""},
        ],
    }
    log = []
    assert wait._timeout_details("checks", pr, log.append) == ("timeout", "unknown")
    assert log == []


def test_the_cli_documents_both_switches():
    parsed = wait._build_wait_parser().parse_args(["frdminc/demo#7", "--no-auto-rerun", "--no-cancel-superseded"])
    assert parsed.no_auto_rerun and parsed.no_cancel_superseded


def test_workflow_dispatch_warpbuild_run_is_never_auto_rerun_beside_hosted_run(monkeypatch, tmp_path):
    """B1 regression: a paid WarpBuild workflow_dispatch run on the same SHA must never be rerun."""
    hosted_run = {"id": 5, "run_attempt": 1, "status": "completed", "conclusion": "failure",
                  "head_sha": HEAD, "event": "pull_request"}
    warp_run = {"id": 6, "run_attempt": 1, "status": "completed", "conclusion": "failure",
                "head_sha": HEAD, "event": "workflow_dispatch"}
    routes = {
        f"actions/runs?head_sha={HEAD}&per_page=100": _listing("workflow_runs", [hosted_run, warp_run]),
        "actions/runs/5/jobs?filter=latest&per_page=100": _listing(
            "jobs", [{"id": 50, "name": "macos", "status": "completed", "conclusion": "failure", "steps": [],
                      "labels": ["macos-26"]}]),
        "actions/runs/6/jobs?filter=latest&per_page=100": _listing(
            "jobs", [{"id": 60, "name": "macos [fallback run]", "status": "completed", "conclusion": "failure",
                      "steps": [], "labels": ["warp-macos-26-arm64-6x"]}]),
        "check-runs/50/annotations?per_page=50": NOTE,
        "check-runs/60/annotations?per_page=50": [
            {"message": "The job was not acquired by Runner of type self-hosted even after multiple attempts"}],
    }
    api = Api(routes)
    assert infra.infra_failed_runs(api, PR, HEAD, ["macos"], 5) == [(5, 1)]
    state = wait.EvalState(for_mode="checks", auto_rerun=True)
    dec = _policy(monkeypatch, tmp_path, api, state)
    assert (dec.done, dec.reason) == (False, "infra_rerun_pending")
    assert api.posts == ["actions/runs/5/rerun-failed-jobs"]


@pytest.mark.parametrize("routes", [
    _failed_routes(event="workflow_dispatch"),
    _failed_routes(event="push"),
    _failed_routes(event="schedule"),
    _failed_routes(job_extra={"labels": ["warp-macos-26-arm64-6x"]}),
    _failed_routes(job_extra={"labels": ["self-hosted", "macos"]}),
    _failed_routes(job_extra={"runner_group_name": "WarpBuild"}),
    _failed_routes(notes=[{"message": "The job was not acquired by Runner of type self-hosted"}]),
], ids=["workflow-dispatch", "push", "schedule", "warp-label", "self-hosted-label", "custom-group", "self-hosted-note"])
def test_non_pull_request_or_non_hosted_runs_are_never_classified_for_auto_rerun(routes):
    assert infra.infra_failed_runs(Api(routes), PR, HEAD, ["macos"], 5) is None


def test_concurrent_waiter_treats_fresh_rerun_marker_as_pending_until_settled(monkeypatch, tmp_path):
    """L1 regression: second waiter sharing state_dir waits while peer's rerun marker is fresh."""
    api = Api(_failed_routes())
    waiter1 = wait.EvalState(for_mode="checks", auto_rerun=True)
    waiter2 = wait.EvalState(for_mode="checks", auto_rerun=True)
    d1 = _policy(monkeypatch, tmp_path, api, waiter1)
    assert (d1.done, d1.reason) == (False, "infra_rerun_pending")
    d2 = _policy(monkeypatch, tmp_path, api, waiter2)
    assert (d2.done, d2.reason) == (False, "infra_rerun_pending")
    assert api.posts == ["actions/runs/5/rerun-failed-jobs"]
    # Once the marker ages past RERUN_SETTLE_S, waiter2 surfaces infra_not_acquired.
    marker = tmp_path / "infra-rerun" / "frdminc__demo__5"
    old_t = time.time() - (infra.RERUN_SETTLE_S + 5)
    import os
    os.utime(marker, (old_t, old_t))
    d2_late = _policy(monkeypatch, tmp_path, api, waiter2)
    assert (d2_late.done, d2_late.reason) == (True, "infra_not_acquired")


def test_ghes_host_is_refused_for_auto_rerun_and_cancel(tmp_path):
    """L2 regression: auto actions require host == github.com even for owned orgs."""
    ghes_pr = SimpleNamespace(host="ghes.example.com", owner="frdminc", repo="demo", number=7)
    api, log = Api(_sweep_routes([_run(1, OLD, "queued", 1), _run(4, HEAD, "queued", 10)])), []
    assert not infra.rerun_once(api, ghes_pr, tmp_path, 5, 1, 5, log.append)
    assert infra.cancel_superseded(api, ghes_pr, HEAD, 5, log.append) == []
    assert api.posts == []


# --- Issue #1270: active/queued/mixed/terminal/marker/unknown classification & URL validation ---

def test_1270_classify_older_head_canceled_while_current_pending():
    """Case (1): older-head cancel leaves current head pending and classifies as active_timeout."""
    rows = [_run(1, OLD, "queued", 1), _run(4, HEAD, "in_progress", 10)]
    api = Api(_sweep_routes(rows))
    assert infra.cancel_superseded(api, PR, HEAD, 5, lambda _: None) == [1]
    assert api.posts == ["actions/runs/1/cancel"]

    res = infra.classify_check_wait(
        [("CheckRun", "pytest-linux", "IN_PROGRESS", "")],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
    )
    assert res["classification"] == "active_timeout"
    assert res["legacy_reason"] == "timeout"
    assert res["last_observed_check_state"] == "checks_in_progress"
    assert res["resumable"] is True
    assert res["check_breakdown"] == {
        "active": 1,
        "queued": 0,
        "marker_pending": 0,
        "unknown_pending": 0,
        "active_workflow_runs": 0,
    }


def test_1270_classify_latest_head_hard_failure():
    """Case (2): latest-head hard failure classifies as terminal_failure on fail exit and on timeout."""
    # (a) Direct checks_failed exit
    res_fail = infra.classify_check_wait(
        [("CheckRun", "pytest-linux", "COMPLETED", "FAILURE")],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="checks_failed",
    )
    assert res_fail["classification"] == "terminal_failure"
    assert res_fail["resumable"] is False
    assert res_fail["last_observed_check_state"] is None

    # (b) Hard failure alongside queued sibling when timeout fires (never queued_timeout!)
    res_mixed_fail = infra.classify_check_wait(
        [
            ("CheckRun", "pytest-linux", "COMPLETED", "FAILURE"),
            ("CheckRun", "macos", "QUEUED", ""),
        ],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
    )
    assert res_mixed_fail["classification"] == "terminal_failure"
    assert res_mixed_fail["legacy_reason"] == "timeout"
    assert res_mixed_fail["last_observed_check_state"] == "unknown"
    assert res_mixed_fail["resumable"] is False
    assert res_mixed_fail["queue_log_count"] == 0

    # (c) Unresolved hard-failing Actions run on same head while rollup lags
    res_lag = infra.classify_check_wait(
        [("CheckRun", "fast", "COMPLETED", "SUCCESS")],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
        unresolved_fail_runs=((303, "FAILURE"),),
    )
    assert res_lag["classification"] == "terminal_failure"
    assert res_lag["resumable"] is False


def test_1270_classify_current_workflow_before_rollup_registration():
    """Case (3): same-head workflow run before rollup registration classifies active, queued, or mixed."""
    res_active = infra.classify_check_wait(
        [],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
        active_workflow_runs=((701, "in_progress"),),
    )
    assert res_active["classification"] == "active_timeout"
    assert res_active["legacy_reason"] == "timeout"
    assert res_active["last_observed_check_state"] == "checks_in_progress"
    assert res_active["resumable"] is True
    assert res_active["check_breakdown"]["active"] == 1
    assert res_active["check_breakdown"]["active_workflow_runs"] == 1

    res_queued = infra.classify_check_wait(
        [("CheckRun", "fast", "COMPLETED", "SUCCESS")],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
        active_workflow_runs=((702, "queued"),),
    )
    assert res_queued["classification"] == "queued_timeout"
    assert res_queued["legacy_reason"] == "timeout_queued_runner_capacity"
    assert res_queued["last_observed_check_state"] == "runner_queue"
    assert res_queued["resumable"] is True
    assert res_queued["queue_log_count"] == 1

    res_mixed = infra.classify_check_wait(
        [],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
        active_workflow_runs=((701, "in_progress"), (702, "queued")),
    )
    assert res_mixed["classification"] == "mixed_active_queued_timeout"
    assert res_mixed["legacy_reason"] == "timeout"
    assert res_mixed["last_observed_check_state"] == "checks_in_progress"
    assert res_mixed["resumable"] is True
    assert res_mixed["check_breakdown"]["active"] == 1
    assert res_mixed["check_breakdown"]["queued"] == 1


def test_1270_classify_queue_only_timeout():
    """Case (4): all pending checks stuck queued/waiting reports queued_timeout."""
    res = infra.classify_check_wait(
        [
            ("CheckRun", "linux", "QUEUED", ""),
            ("CheckRun", "macos", "WAITING", ""),
            ("CheckRun", "lint", "COMPLETED", "SUCCESS"),
        ],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
    )
    assert res["classification"] == "queued_timeout"
    assert res["legacy_reason"] == "timeout_queued_runner_capacity"
    assert res["last_observed_check_state"] == "runner_queue"
    assert res["resumable"] is True
    assert res["check_breakdown"]["active"] == 0
    assert res["check_breakdown"]["queued"] == 2
    assert res["queue_log_count"] == 2


def test_1270_classify_mixed_active_and_queued_timeout():
    """Case (5): mixed active + queued timeout reports mixed_active_queued_timeout without runner-capacity reason."""
    res = infra.classify_check_wait(
        [
            ("CheckRun", "linux", "IN_PROGRESS", ""),
            ("CheckRun", "macos", "QUEUED", ""),
        ],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
    )
    assert res["classification"] == "mixed_active_queued_timeout"
    assert res["legacy_reason"] == "timeout"
    assert res["last_observed_check_state"] == "checks_in_progress"
    assert res["resumable"] is True
    assert res["check_breakdown"]["active"] == 1
    assert res["check_breakdown"]["queued"] == 1
    assert res["queue_log_count"] == 0


@pytest.mark.parametrize("marker_state", ["PENDING", "EXPECTED"])
def test_1270_classify_marker_pending(marker_state):
    """Case (6): CI green with adversary-marker pending classifies as marker_pending."""
    res = infra.classify_check_wait(
        [
            ("CheckRun", "pytest-linux", "COMPLETED", "SUCCESS"),
            ("StatusContext", "adversary-marker", marker_state, ""),
        ],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
    )
    assert res["classification"] == "marker_pending"
    assert res["legacy_reason"] == "timeout"
    assert res["last_observed_check_state"] == "adversary_marker_pending"
    assert res["resumable"] is True
    assert res["check_breakdown"]["marker_pending"] == 1


@pytest.mark.parametrize(
    "tuples,rollup_valid,pr_state,head_sha",
    [
        ([], False, "OPEN", HEAD),                                                     # malformed rollup
        ([("CheckRun", "linux", "IN_PROGRESS", "")], True, "OPEN", ""),               # missing head
        ([("CheckRun", "linux", "IN_PROGRESS", "")], True, "OPEN", "not-a-sha"),      # invalid head
        ([("CheckRun", "linux", "IN_PROGRESS", "")], True, "CLOSED", HEAD),           # non-open PR
        ([], True, "OPEN", HEAD),                                                      # empty rollup, no runs
        ([("CheckRun", "linux", "COMPLETED", "SUCCESS")], True, "OPEN", HEAD),        # all-green on timeout
        ([("CheckRun", "linux", "UNRECOGNIZED", "")], True, "OPEN", HEAD),            # unknown check status
        (
            [
                ("CheckRun", "linux", "COMPLETED", "SUCCESS"),
                ("StatusContext", "adversary-marker", "PENDING", ""),
                ("StatusContext", "other", "EXPECTED", ""),
            ],
            True,
            "OPEN",
            HEAD,
        ),
    ],
    ids=[
        "malformed-rollup",
        "missing-head",
        "invalid-head",
        "non-open",
        "empty-rollup",
        "green-on-timeout",
        "unrecognized-status",
        "marker-plus-other",
    ],
)
def test_1270_classify_ambiguous_metadata_fails_closed(tuples, rollup_valid, pr_state, head_sha):
    """Case (7): missing, stale, or ambiguous metadata always yields unknown_metadata and resumable=False."""
    res = infra.classify_check_wait(
        tuples,
        rollup_valid=rollup_valid,
        pr_state=pr_state,
        head_sha=head_sha,
        reason="timeout",
    )
    assert res["classification"] == "unknown_metadata"
    assert res["resumable"] is False


def test_1270_sanitize_same_repo_url_allows_only_canonical_check_and_run_urls():
    """URL sanitization accepts same-repo Actions/check URLs and rejects foreign, injected, or oversized URLs."""
    assert infra.sanitize_same_repo_url(
        "https://github.com/frdminc/demo/actions/runs/12345/job/67890", PR
    ) == "https://github.com/frdminc/demo/actions/runs/12345/job/67890"
    assert infra.sanitize_same_repo_url(
        "https://github.com/frdminc/demo/runs/67890", PR
    ) == "https://github.com/frdminc/demo/runs/67890"
    assert infra.sanitize_same_repo_url(
        "https://github.com/frdminc/demo/pull/7/checks?check_run_id=67890", PR
    ) == "https://github.com/frdminc/demo/pull/7/checks?check_run_id=67890"
    assert infra.workflow_run_url(PR, 999) == "https://github.com/frdminc/demo/actions/runs/999"

    for bad in (
        "https://evil.example.com/frdminc/demo/actions/runs/12345",
        "http://github.com/frdminc/demo/actions/runs/12345",
        "https://github.com/other/demo/actions/runs/12345",
        "https://github.com/frdminc/demo/actions/runs/12345?evil=1",
        "https://github.com/frdminc/demo/actions/runs/12345\nINJECT",
        "https://github.com/frdminc/demo/actions/runs/../issues/1",
        "https://user@github.com/frdminc/demo/actions/runs/12345",
        "https://github.com/frdminc/demo/actions/runs/12345#frag",
        "https://[bad::host/frdminc/demo/actions/runs/12345",
        "https://[::1]extra/frdminc/demo/actions/runs/12345",
        "",
        None,
    ):
        assert infra.sanitize_same_repo_url(bad, PR) is None


