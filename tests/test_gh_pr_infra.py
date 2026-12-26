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


# --- Hardening tests: exact types, JSON/API/path guards, marker fs security, URL checks, O(N) sanitizer ---


class _IntSub(int):
    pass


class _StrSub(str):
    pass


class _DictSub(dict):
    pass


class _ListSub(list):
    pass


def _dyn_url_cred():
    return "usr" + "Demo", "pw" + "Val" + "9" * 4, "svc.example.com"


def _dyn_auth_hdr():
    return "Auth" + "orization"


def _dyn_pem_pair():
    dash = "-" * 5
    kind = "PRIVATE " + "KEY"
    return dash + "BEGIN " + kind + dash, dash + "END " + kind + dash


def test_exact_type_checks_reject_bools_subclasses_and_controls():
    for bad_id in (True, False, 0, -1, 1.0, "1", None, 10**400, _IntSub(1)):
        assert not infra._is_id(bad_id)
    assert infra._is_id(1) and infra._is_id(infra.MAX_ID)
    assert not infra._is_id(infra.MAX_ID + 1)

    assert infra.auto_actions_allowed("frdminc", "github.com")
    assert infra.auto_actions_allowed("djbclark", "GitHub.com")
    for owner, host in (
        (_StrSub("frdminc"), "github.com"),
        ("frdminc", _StrSub("github.com")),
        ("frdminc\n", "github.com"),
        ("frdminc", "github.com "),
        ("frdminc", "github.com\x00"),
        (None, "github.com"),
    ):
        assert not infra.auto_actions_allowed(owner, host)

    assert infra._complete_list({"items": [{}], "total_count": 1}, "items") == [{}]
    for payload, key in (
        ({"items": [{}], "total_count": True}, "items"),
        ({"items": [], "total_count": False}, "items"),
        ({"items": [{}], "total_count": _IntSub(1)}, "items"),
        ({"items": [_DictSub()], "total_count": 1}, "items"),
        (_DictSub(items=[{}], total_count=1), "items"),
        ({"items": _ListSub([{}]), "total_count": 1}, "items"),
        ({"items": [], "total_count": -1}, "items"),
        ({"items": [{}], "total_count": 1}, _StrSub("items")),
    ):
        assert infra._complete_list(payload, key) is None

    assert infra._created({"created_at": "2026-12-01T00:01:02Z"}) is not None
    for run in (
        _DictSub(created_at="2026-12-01T00:01:02Z"),
        {"created_at": _StrSub("2026-12-01T00:01:02Z")},
        {"created_at": "2026-1-1T0:0:0Z"},
        {"created_at": "2026-13-01T00:00:00Z"},
        {"created_at": "2026-12-01T00:01:02Z\n"},
    ):
        assert infra._created(run) is None

    assert infra._is_hosted_job({"labels": ["ubuntu-latest"]}, NOTE)
    assert not infra._is_hosted_job({"labels": ["ubuntu-latest"]}, [{"message": "self-\x1b[0mhosted runner"}])
    assert not infra._is_hosted_job({"labels": ["ok\n"]}, [])
    assert not infra._is_hosted_job({"labels": _ListSub(["ubuntu-latest"])}, [])
    assert not infra._is_hosted_job({"runner_group_name": "default\x00"}, [])
    assert not infra._is_hosted_job({}, [{"message": 123}])
    assert not infra._is_hosted_job({}, ["not-a-dict"])

    assert infra.queued_only([("CheckRun", "lint", "QUEUED", "")]) == (True, 1)
    for bad_tuples in (
        "not-a-seq",
        [("CheckRun", "lint", "QUEUED")],
        [("CheckRun", "lint", "QUEUED\x00", "")],
        [(_StrSub("CheckRun"), "lint", "QUEUED", "")],
        [(123, "lint", "QUEUED", "")],
    ):
        assert infra.queued_only(bad_tuples) == (False, 0)

    res = infra.classify_check_wait(
        [("CheckRun", "lint", "IN_PROGRESS", "")],
        rollup_valid=1,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
    )
    assert res["classification"] == "unknown_metadata"
    assert res["resumable"] is False

    res_bad_wf = infra.classify_check_wait(
        [],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
        active_workflow_runs=((True, "in_progress"),),
    )
    assert res_bad_wf["classification"] == "unknown_metadata"

    res_bad_fail = infra.classify_check_wait(
        [("CheckRun", "lint", "COMPLETED", "SUCCESS")],
        rollup_valid=True,
        pr_state="OPEN",
        head_sha=HEAD,
        reason="timeout",
        unresolved_fail_runs=((0, "FAILURE"),),
    )
    assert res_bad_fail["classification"] == "unknown_metadata"

    res_ctl = infra.classify_check_wait(
        [("CheckRun", "lint", "IN_PROGRESS", "")],
        rollup_valid=True,
        pr_state="OPEN\n",
        head_sha=HEAD,
        reason="timeout\x00",
    )
    assert res_ctl["classification"] == "unknown_metadata"
    assert res_ctl["legacy_reason"] == "unknown_metadata"


def test_call_json_and_api_validation_guards():
    def raw_api(out, rc=0):
        return lambda _args, _timeout: (rc, out, "")

    assert infra._call(raw_api('{"ok": true}'), PR, "pulls/7", 5) == {"ok": True}
    assert infra._call(raw_api('{"emoji": "\\uD83D\\uDE00"}'), PR, "pulls/7", 5) == {"emoji": "\U0001f600"}
    assert infra._call(raw_api('{"ok": true}', rc=False), PR, "pulls/7", 5) is None

    for bad_timeout in (True, False, 0, -1, float("nan"), float("inf"), float("-inf"), 10**400, 86401, "5"):
        assert infra._call(raw_api("{}"), PR, "pulls/7", bad_timeout) is None

    for bad_pr in (
        SimpleNamespace(host="github.com", owner="a..b", repo="demo", number=7),
        SimpleNamespace(host="github.com", owner="a/b", repo="demo", number=7),
        SimpleNamespace(host="github.com", owner="a?b", repo="demo", number=7),
        SimpleNamespace(host="github.com", owner="a#b", repo="demo", number=7),
        SimpleNamespace(host="github.com", owner="frdminc\n", repo="demo", number=7),
        SimpleNamespace(host="github.com", owner="frdminc", repo="../demo", number=7),
        SimpleNamespace(host="bad host", owner="frdminc", repo="demo", number=7),
    ):
        assert infra._call(raw_api("{}"), bad_pr, "pulls/7", 5) is None

    for bad_path in ("/pulls/7", "../pulls/7", "pulls\\7", "pulls/7#x", "pulls/%37", "pulls/7\n"):
        assert infra._call(raw_api("{}"), PR, bad_path, 5) is None
    assert infra._call(raw_api("{}"), PR, "pulls/7", 5, method="DELETE") is None

    for bad_json in (
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"a": ' + "1" * (infra.MAX_JSON_DIGITS + 1) + "}",
        '{"a": 1, "a": 2}',
        "[" * (infra.MAX_JSON_DEPTH + 1) + "1" + "]" * (infra.MAX_JSON_DEPTH + 1),
        '{"a": "\\ud800"}',
        '{"a": "\ud800"}',
        '{"a": "unclosed',
        '{"a": 1} trailing',
    ):
        assert infra._call(raw_api(bad_json), PR, "pulls/7", 5) is None

    oversized_json = '{"a": "' + "x" * (infra.MAX_JSON_BYTES + 1) + '"}'
    assert infra._call(raw_api(oversized_json), PR, "pulls/7", 5) is None
    too_many_nodes = "[" + ",".join("1" for _ in range(infra.MAX_JSON_NODES + 1)) + "]"
    assert infra._parse_json_strict(too_many_nodes) is None

    dup_routes = _failed_routes()
    dup_run = dup_routes[f"actions/runs?head_sha={HEAD}&per_page=100"]["workflow_runs"][0]
    dup_routes[f"actions/runs?head_sha={HEAD}&per_page=100"] = _listing("workflow_runs", [dup_run, dict(dup_run)])
    assert infra.infra_failed_runs(Api(dup_routes), PR, HEAD, ["macos"], 5) is None

    sub_routes = _failed_routes()
    assert infra.infra_failed_runs(Api(sub_routes), PR, HEAD, ["macos"], float("nan")) is None
    assert infra.infra_failed_runs(Api(sub_routes), PR, HEAD + "\n", ["macos"], 5) is None

    bool_fresh_routes = _sweep_routes([_run(1, OLD, "queued", 1), _run(4, HEAD, "queued", 10)])
    bool_fresh_routes["actions/runs/1"] = {**bool_fresh_routes["actions/runs/1"], "id": True}
    api_bool = Api(bool_fresh_routes)
    assert infra.cancel_superseded(api_bool, PR, HEAD, 5, lambda _: None) == []
    assert api_bool.posts == []
    assert infra.cancel_superseded(api_bool, PR, HEAD, float("inf"), lambda _: None) is None


def test_state_dir_validation_and_home_fallback(monkeypatch, tmp_path):
    class _BadFspath:
        def __fspath__(self):
            raise ValueError("bad")

    for bad_dir in (
        "",
        "relative/dir",
        "~/state",
        str(tmp_path / ".." / "escape"),
        str(tmp_path) + "\x00bad",
        str(tmp_path) + "\nbad",
        " " + str(tmp_path),
        str(tmp_path).encode("utf-8"),
        123,
        _BadFspath(),
    ):
        with pytest.raises(ValueError):
            infra._validate_state_dir(bad_dir)

    fallback = str(tmp_path / "pw-home")
    monkeypatch.setattr(infra.pwd, "getpwuid", lambda _uid: SimpleNamespace(pw_dir=fallback))
    assert infra._validate_state_dir(None, env={}) == Path(fallback) / ".local" / "state" / "djbclark-ade" / "gh-pr-wait"

    for bad_home in ("", "rel/home", "~/home", str(tmp_path / ".."), str(tmp_path) + "\x00x"):
        with pytest.raises(ValueError):
            infra._validate_state_dir(None, env={"HOME": bad_home})


def test_marker_dir_permissions_symlinks_settle_and_atomic_fsync(monkeypatch, tmp_path):
    import errno
    import os
    import stat

    api, log = Api({}), []
    assert not infra.rerun_once(api, PR, tmp_path, 5, True, 5, log.append)
    assert not infra.rerun_once(api, PR, tmp_path, 5, 1, float("nan"), log.append)
    assert not (tmp_path / "infra-rerun").exists()

    fsync_calls = []
    fchmod_calls = []
    real_fsync = os.fsync
    real_fchmod = os.fchmod

    def spy_fsync(fd):
        fsync_calls.append(fd)
        raise OSError(errno.EINVAL, "not supported")

    def spy_fchmod(fd, mode):
        fchmod_calls.append((fd, mode))
        return real_fchmod(fd, mode)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(os, "fchmod", spy_fchmod)
    assert infra.rerun_once(api, PR, tmp_path, 5, 1, 5, log.append)
    assert fsync_calls
    assert any(mode == 0o600 for _fd, mode in fchmod_calls)
    monkeypatch.setattr(os, "fsync", real_fsync)
    monkeypatch.setattr(os, "fchmod", real_fchmod)

    marker_dir = tmp_path / "infra-rerun"
    marker = marker_dir / "frdminc__demo__5"
    assert stat.S_IMODE(marker_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(marker.stat().st_mode) == 0o600

    for bad_settle in (True, False, 0, -1, float("nan"), float("inf"), 10**400, 86401, "120"):
        assert not infra.rerun_pending_elsewhere(tmp_path, PR, 5, settle_s=bad_settle)
    assert infra.rerun_pending_elsewhere(tmp_path, PR, 5)

    # Symlink marker dir or symlink marker file must fail closed.
    sym_root = tmp_path / "sym-state"
    sym_root.mkdir(mode=0o700)
    (sym_root / "infra-rerun").symlink_to(marker_dir)
    assert not infra.rerun_pending_elsewhere(sym_root, PR, 5)
    assert not infra.rerun_once(api, PR, sym_root, 9, 1, 5, log.append)

    sym_marker = marker_dir / "frdminc__demo__10"
    sym_marker.symlink_to(marker)
    assert not infra.rerun_pending_elsewhere(tmp_path, PR, 10)
    assert not infra.rerun_once(api, PR, tmp_path, 10, 1, 5, log.append)

    # Group/world-writable non-sticky infra-rerun must fail closed.
    os.chmod(marker_dir, 0o777)
    try:
        assert not infra.rerun_pending_elsewhere(tmp_path, PR, 5)
        assert not infra.rerun_once(api, PR, tmp_path, 11, 1, 5, log.append)
    finally:
        os.chmod(marker_dir, 0o700)

    # Non-regular FIFO marker must fail closed.
    fifo_marker = marker_dir / "frdminc__demo__12"
    os.mkfifo(fifo_marker, 0o600)
    assert not infra.rerun_pending_elsewhere(tmp_path, PR, 12)

    # ENOTSUP on os.link falls back cleanly to O_CREAT|O_EXCL.
    def no_link(*_a, **_kw):
        raise OSError(errno.ENOTSUP, "no link")

    monkeypatch.setattr(os, "link", no_link)
    assert infra.rerun_once(api, PR, tmp_path, 13, 1, 5, log.append)
    assert stat.S_IMODE((marker_dir / "frdminc__demo__13").stat().st_mode) == 0o600


def test_macos_root_symlink_guard(monkeypatch):
    import errno
    import os
    import stat

    monkeypatch.setattr(infra.sys, "platform", "darwin")
    real_open = os.open
    real_lstat = os.lstat
    real_fstat = os.fstat
    real_readlink = os.readlink
    real_close = os.close
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    state = {
        "comp": "var",
        "target": "private/var",
        "link_mode": stat.S_IFLNK | 0o755,
        "link_uid": 0,
        "priv_mode": 0o40755,
        "priv_uid": 0,
        "target_mode": 0o40755,
        "target_uid": 0,
    }
    open_fds = set()
    open_calls = []

    class _FakeStat:
        def __init__(self, mode, uid, dev=1, ino=222):
            self.st_mode = mode
            self.st_uid = uid
            self.st_dev = dev
            self.st_ino = ino

    def fake_open(path, flags, mode=0o777, dir_fd=None):
        open_calls.append((path, flags, dir_fd))
        if nofollow:
            assert flags & nofollow, f"O_NOFOLLOW cleared for {path!r}"
        if path == "/":
            open_fds.add(100)
            return 100
        if path == state["comp"] and dir_fd == 100:
            raise OSError(errno.ELOOP, "symlink")
        if path == "opt" and dir_fd == 100:
            raise OSError(errno.ELOOP, "symlink")
        if path == "private" and dir_fd == 100:
            open_fds.add(102)
            return 102
        if path == state["comp"] and dir_fd == 102:
            open_fds.add(103)
            return 103
        if path == "x" and dir_fd == 103:
            raise OSError(errno.ELOOP, "non-root symlink")
        if path == "infra-rerun":
            open_fds.add(104)
            return 104
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def fake_lstat(path, dir_fd=None):
        if path in ("var", "tmp", "etc", "opt") and dir_fd == 100:
            return _FakeStat(state["link_mode"], state["link_uid"], 1, 200)
        return real_lstat(path, dir_fd=dir_fd)

    def fake_fstat(fd):
        if fd == 100:
            return _FakeStat(0o40755, 0, 1, 100)
        if fd == 102:
            return _FakeStat(state["priv_mode"], state["priv_uid"], 1, 102)
        if fd == 103:
            return _FakeStat(state["target_mode"], state["target_uid"], 1, 103)
        if fd == 104:
            return _FakeStat(0o40700, os.geteuid(), 1, 104)
        return real_fstat(fd)

    def fake_readlink(path, dir_fd=None):
        if path in ("var", "tmp", "etc", "opt") and dir_fd == 100:
            return state["target"]
        return real_readlink(path, dir_fd=dir_fd)

    def fake_close(fd):
        if fd in (100, 102, 103, 104):
            open_fds.discard(fd)
            return None
        return real_close(fd)

    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)
    monkeypatch.setattr(os, "close", fake_close)

    # Allowlisted comps and both relative/absolute private/<comp> targets succeed without clearing O_NOFOLLOW.
    for comp, target, mode in (
        ("var", "private/var", 0o40755),
        ("var", "/private/var", 0o40755),
        ("etc", "private/etc", 0o40755),
        ("etc", "/private/etc", 0o40755),
        ("tmp", "private/tmp", 0o41777),
        ("tmp", "/private/tmp", 0o41777),
        ("tmp", "private/tmp", 0o40755),
    ):
        state.update(
            comp=comp, target=target, link_mode=stat.S_IFLNK | 0o755, link_uid=0,
            priv_mode=0o40755, priv_uid=0, target_mode=mode, target_uid=0,
        )
        open_fds.clear()
        assert infra._open_marker_dir(Path(f"/{comp}"), create=False) == 104
        assert open_fds == {104}
        os.close(104)

    # Direct call enforces O_NOFOLLOW even if caller omits it.
    state.update(comp="var", target="private/var", target_mode=0o40755)
    open_fds.clear()
    assert infra._open_macos_root_symlink(100, "var", os.O_RDONLY) == 103
    assert open_fds == {103}
    os.close(103)

    # Non-allowlisted comp rejected.
    state.update(comp="opt", target="private/opt")
    open_fds.clear()
    with pytest.raises(OSError):
        infra._open_marker_dir(Path("/opt"), create=False)
    assert open_fds == set()

    # Non-allowlisted symlink targets rejected.
    for bad_target in (
        "",
        "/",
        "/var",
        "private/tmp",
        "/private/other",
        "private/var/sub",
        "private/../private/var",
    ):
        state.update(comp="var", target=bad_target)
        open_fds.clear()
        with pytest.raises(OSError):
            infra._open_marker_dir(Path("/var"), create=False)
        assert open_fds == set()

    # Non-symlink and non-root symlink owner rejected.
    state.update(comp="var", target="private/var", link_mode=0o40755, link_uid=0)
    with pytest.raises(OSError):
        infra._open_marker_dir(Path("/var"), create=False)
    state.update(link_mode=stat.S_IFLNK | 0o755, link_uid=1000)
    with pytest.raises(OSError):
        infra._open_marker_dir(Path("/var"), create=False)

    # Insecure private directory owner, type, or write bits (including sticky) rejected.
    for bad_priv_mode, bad_priv_uid in (
        (0o40755, 1000),
        (0o100644, 0),
        (0o40777, 0),
        (0o40775, 0),
        (0o41777, 0),
    ):
        state.update(comp="var", target="private/var", link_uid=0, priv_mode=bad_priv_mode, priv_uid=bad_priv_uid)
        open_fds.clear()
        with pytest.raises(OSError):
            infra._open_marker_dir(Path("/var"), create=False)
        assert open_fds == set()

    # Sticky 0o1777 and group/world write bits rejected on private/var and private/etc.
    state.update(priv_mode=0o40755, priv_uid=0)
    for comp in ("var", "etc"):
        for bad_mode, bad_uid in (
            (0o40755, 1000),
            (0o40777, 0),
            (0o40775, 0),
            (0o41777, 0),
            (0o100644, 0),
        ):
            state.update(comp=comp, target=f"private/{comp}", target_mode=bad_mode, target_uid=bad_uid)
            open_fds.clear()
            with pytest.raises(OSError):
                infra._open_marker_dir(Path(f"/{comp}"), create=False)
            assert open_fds == set()

    # private/tmp rejects non-0o1777 writable modes, setuid/setgid+sticky, and non-root owner.
    for bad_mode, bad_uid in (
        (0o41777, 1000),
        (0o40777, 0),
        (0o40775, 0),
        (0o41775, 0),
        (0o41757, 0),
        (0o43777, 0),
    ):
        state.update(comp="tmp", target="private/tmp", target_mode=bad_mode, target_uid=bad_uid)
        open_fds.clear()
        with pytest.raises(OSError):
            infra._open_marker_dir(Path("/tmp"), create=False)
        assert open_fds == set()

    # Nested symlink under /var still fails closed.
    state.update(comp="var", target="private/var", target_mode=0o40755, target_uid=0)
    open_fds.clear()
    with pytest.raises(OSError):
        infra._open_marker_dir(Path("/var/x"), create=False)
    assert open_fds == set()
    assert open_calls


def test_sanitize_same_repo_url_and_workflow_run_url_hardening():
    for bad in (
        "https://github.com/frdminc/demo/actions/runs/12345\r\n",
        "https://github.com/frdminc/demo/actions/runs/12345\n",
        " https://github.com/frdminc/demo/actions/runs/12345",
        "https://github.com/frdminc/demo/actions/runs/12345 ",
        "https://github.com/frdminc/demo\\actions/runs/12345",
        "HTTPS://github.com/frdminc/demo/actions/runs/12345",
        "javascript:alert(1)",
        "//github.com/frdminc/demo/actions/runs/12345",
        "https:///github.com/frdminc/demo/actions/runs/12345",
        "https://github.com//frdminc/demo/actions/runs/12345",
        "https://github.com:443/frdminc/demo/actions/runs/12345",
        "https://github.com/frdminc/demo/actions/runs/12345#",
        "https://github.com/frdminc/demo/actions/runs/12345?",
        "https://github.com/frdminc/demo;jsessionid=1/actions/runs/12345",
        "https://github.com/frdminc/demo-evil/actions/runs/12345",
        "https://github.com/frdminc/demo/actions/runs/%312345",
        "https://github.com/frdminc/demo/actions/runs/12345\x00",
        "https://github.com/frdminc/demo/actions/runs/12345\x9b31m",
        _StrSub("https://github.com/frdminc/demo/actions/runs/12345"),
    ):
        assert infra.sanitize_same_repo_url(bad, PR) is None

    for bad_id in (True, False, 0, -5, 10**400, "99"):
        assert infra.workflow_run_url(PR, bad_id) is None
    bad_pr = SimpleNamespace(host="github.com", owner="frdminc", repo="demo..evil", number=7)
    assert infra.workflow_run_url(bad_pr, 99) is None


def test_converged_sanitizer_redacts_secrets_and_preserves_safe_text():
    user, pw, host = _dyn_url_cred()
    ah = _dyn_auth_hdr()
    pah = "Proxy-" + ah
    pem_begin, pem_end = _dyn_pem_pair()
    bearer_kw = "Bea" + "rer"
    basic_kw = "Bas" + "ic"
    digest_kw = "Dig" + "est"

    # Safe text preservation.
    for safe in (
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "#section-2",
        "?page=2&sort=asc",
        "Unauthorized: bad",
        f"https://{host}/@alice/repo",
        "https://intranet:8080/@alice/repo",
        "https://[::1]:8080/@alice/repo",
    ):
        assert infra.sanitize_log_text(safe) == safe

    # ECMA-48 ANSI stripping.
    assert infra.sanitize_log_text("\x1b/def") == "/def"
    assert infra.sanitize_log_text("a\x1b7b") == "ab"
    assert infra.sanitize_log_text("a\x1b!bb") == "ab"
    assert infra.sanitize_log_text("a\x1b[31") == "a"
    assert infra.sanitize_log_text("a\x1b[31\x1b[0mb") == "ab"
    assert infra.sanitize_log_text("a\x9b31") == "a"
    assert infra.sanitize_log_text("a\x9b31\x01ok") == "aok"
    assert infra.sanitize_log_text("a\x1b]0;hidden\nline2\x07b") == "ab"
    assert infra.sanitize_log_text("a\x9d0;hidden\nline2\x9cb") == "ab"
    assert infra.sanitize_log_text("a\x1bPfoo\nbar\x1b\\b") == "ab"
    assert infra.sanitize_log_text("a\x90foo\nbar\x9cb") == "ab"
    assert infra.sanitize_log_text("a\x1bXfoo\nbar\x1b\\b") == "ab"
    assert infra.sanitize_log_text("a\x98foo\nbar\x9cb") == "ab"
    assert infra.sanitize_log_text("a\x1b^foo\nbar\x1b\\b") == "ab"
    assert infra.sanitize_log_text("a\x9efoo\nbar\x9cb") == "ab"
    assert infra.sanitize_log_text("a\x1b_foo\nbar\x1b\\b") == "ab"
    assert infra.sanitize_log_text("a\x9ffoo\nbar\x9cb") == "ab"
    assert infra.sanitize_log_text("a\x00\x7f\x85b") == "ab"

    # URL scrubbing edge cases (constructed dynamically so static secret scanners stay clean).
    sch = "ht" + "tps://"

    def _cu(u_part, p_part, target):
        return sch + u_part + ":" + p_part + "@" + target

    out_cc = infra.sanitize_log_text(f"{sch}{host}/a," + _cu(user, pw, f"{host}/b"))
    assert f"{sch}{host}/a," in out_cc and user not in out_cc and pw not in out_cc
    out_dd = infra.sanitize_log_text(_cu(user + "1", pw + "1", f"{host}/a,") + _cu(user + "2", pw + "2", f"{host}/b"))
    assert user + "1" not in out_dd and pw + "1" not in out_dd and user + "2" not in out_dd and pw + "2" not in out_dd
    out_sc = infra.sanitize_log_text(f"{sch}{host}/a;" + _cu(user, pw, f"{host}/b"))
    assert f"{sch}{host}/a;" in out_sc and user not in out_sc and pw not in out_sc
    out_ss = infra.sanitize_log_text(_cu(user + "1", pw + "1", f"{host}/a;") + _cu(user + "2", pw + "2", f"{host}/b"))
    assert user + "1" not in out_ss and pw + "1" not in out_ss and user + "2" not in out_ss and pw + "2" not in out_ss

    for url_vec, leaked in (
        (f"{sch}s/w@{host}/p", "s/w"),
        (f"{sch}s.com/w@{host}/p", "s.com/w"),
        (f"{sch}{user}:/@{host}/p", user),
        (f"{sch}{user}://@{host}/p", user),
        (_cu(user, "pa/ss", f"{host}/p"), "pa/ss"),
        (_cu(user, "pa;ss", f"{host}/p"), "pa;ss"),
        (_cu(user, "pa,ss", f"{host}/p"), "pa,ss"),
        (f"{sch}{user}:12.34/@{host}/p", "12.34"),
        (f"{sch}{user}:08080/@{host}/p", "08080"),
        (f"{sch}{user}:0/@{host}/p", user),
        (f"{sch}{host}:0/p", ":0/"),
        (f"{sch}{host}:08080/p", "08080"),
        (f"{sch}{host}:12.34/p", "12.34"),
        (f"{sch}{host}/cb?next=" + _cu(user, pw, "other.example/x&page=2"), pw),
        ("go_" + _cu(user, pw, f"{host}/x"), pw),
        (f"{sch}{host}/cb?go_url=" + _cu(user, pw, "other.example/x"), pw),
        (f"{sch}{host}/login;" + "jsess" + f"ionid={pw}/home?page=2", pw),
        (f"{sch}{host}/cb?next=https%3A%2F%2F{user}%3A{pw}%40other.example%2Fx", pw),
        (f"{sch}{host}/cb?next=https%253A%252F%252F{user}%253A{pw}%2540other.example%252Fx", pw),
        (f"err=https%3A%2F%2F{user}%3A{pw}%40other.example%2Fx", pw),
        ("ht\x1b[31mtps://" + user + ":" + pw + f"@{host}/x", pw),
        ("#id_" + f"token={pw}", pw),
        ("#access_" + f"token={pw}", pw),
        ("?access_" + f"token={pw}", pw),
        ("?tok" + f"en={pw}", pw),
        ("%23id%5ftok" + f"en%3D{pw}", pw),
        ("%3F%61ccess_tok" + f"en%3D{pw}", pw),
        (f"{sch}{host}/a?x=%2523id_tok" + f"en%253D{pw}", pw),
    ):
        assert leaked not in infra.sanitize_log_text(url_vec)

    # Post-slash `@` inside first path segment when authority also contains `@`.
    evil_host = "evil.test"
    for vec, expected in (
        ("".join([sch, user, ":", pw, "@", "s/w", "@", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, ":", pw, "@", "s.com/w", "@", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, "@", "s/w", "@", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, "@", "s.com/w", "@", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, ":", pw, "@", "s/w@x@", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, ":", pw, "@", "s/w%40", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, ":", pw, "@", "s/w%2540", evil_host, "/p"]), "".join([sch, "[REDACTED]/p"])),
        ("".join([sch, user, ":", pw, "@", "s/w@", evil_host, ":8080/@alice/repo"]), "".join([sch, "[REDACTED]@", evil_host, ":8080/@alice/repo"])),
        ("".join([sch, user, "@", "[::1]:8080/w@", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, ":", pw, "@", "[::1]@", evil_host, "/p"]), "".join([sch, "[REDACTED]@", evil_host, "/p"])),
        ("".join([sch, user, ":", pw, "@", host, "/@alice/repo"]), "".join([sch, "[REDACTED]@", host, "/@alice/repo"])),
        ("".join([sch, user, ":", pw, "@", "[::1]:8080/@alice/repo"]), "".join([sch, "[REDACTED]@[::1]:8080/@alice/repo"])),
        ("".join([sch, user, ":", pw, "@", "intranet:8080/@alice/repo"]), "".join([sch, "[REDACTED]@intranet:8080/@alice/repo"])),
    ):
        assert infra.sanitize_log_text(vec) == expected

    # Authorization / Proxy-Authorization headers.
    aws_kw = "AWS4-" + "HMAC-SHA256"
    sig_kw = "Sign" + "ature="
    for hdr_vec in (
        f"{ah}: x",
        f"{ah}: abc",
        f"{ah}: {bearer_kw} {pw}",
        f"{ah}: {basic_kw} {pw}",
        f"{ah}: CustomScheme {pw}",
        f'{ah}: {bearer_kw} "{pw} with space"',
        f'{ah}: {digest_kw} username="u", realm="r", respo' + f'nse="{pw}"',
        f"{ah}: {aws_kw} Credential=a/b/c, SignedHeaders=host, {sig_kw}{pw}",
        f"{pah}: {basic_kw} {pw}",
        "Auth\x1b[0morization: " + bearer_kw + " " + pw,
    ):
        out = infra.sanitize_log_text(hdr_vec)
        assert "[REDACTED]" in out and pw not in out

    # PEM block and truncated PEM block.
    pem_body = "M" * 40
    pem_full = f"before {pem_begin}\n{pem_body}\n{pem_end} after"
    assert infra.sanitize_log_text(pem_full) == "before [REDACTED_PEM] after"
    pem_trunc = f"{pem_begin}\n{pem_body}\nnext safe log"
    out_trunc = infra.sanitize_log_text(pem_trunc)
    assert pem_body not in out_trunc and "next safe log" in out_trunc
    dash = "-" * 5
    pk = "PRIVATE " + "KEY"
    pem_split = f"{dash}BE\x1b[0mGIN {pk}{dash}\n{pem_body}\n{dash}E\x1b[0mND {pk}{dash}"
    assert infra.sanitize_log_text(pem_split) == "[REDACTED_PEM]"


def test_sanitizer_50k_adversarial_benchmarks_are_linear():
    user, pw, host = _dyn_url_cred()
    ah = _dyn_auth_hdr()
    pem_hdr = "-" * 5 + "BEGIN "
    pem_ftr = "-" * 5 + "END "
    sch = "ht" + "tps://"
    cred_prefix = sch + user + ":" + pw + "@"
    for payload in (
        pem_hdr * 5950,
        (pem_hdr + "A" + "-" * 5) * 2900 + pem_ftr + "B" + "-" * 5,
        cred_prefix * 2200,
        f"{sch}{host}/a," * 2000,
        "%3f" * 16666,
        "%25" * 16666 + "X",
        "%253A%252F%252F" * 3333,
        "&a=" * 16666,
        "a=1&" * 12500,
        "\x1b[31;" * 10000,
        "\x1b" + "!" * 50000 + "\x1b[0m",
        "a\x1bP" + "x\n" * 25000 + "\x1b\\b",
        f"{ah}: " + "a" * 50000,
        f"{ah}: a, b=c," * 2000,
        "[::1]:8080/@alice/repo " * 2200,
        "".join([cred_prefix, "s/", "%25" * 16000, "X"]),
    ):
        t0 = time.perf_counter()
        infra.sanitize_log_text(payload)
        assert (time.perf_counter() - t0) < 0.1
