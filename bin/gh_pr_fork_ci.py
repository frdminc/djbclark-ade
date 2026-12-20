"""Lead-side reconciliation of fork-backed required checks."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time

UPSTREAM = "frdminc/djbclark-ade"
FORK = "danjcla/djbclark-ade"
UPSTREAM_WORKFLOW = "test.yml"
FORK_WORKFLOW = "fork-ci.yml"
FORK_JOBS = {"fork-pytest-linux", "fork-context-policy"}
REQUIRED = {"pytest-linux", "context-policy"}
PENDING, FAILED, DONE = 1, 2, 0


def gh(*args: str) -> str:
    return subprocess.run(
        ["gh", *args], check=True, capture_output=True, text=True, timeout=30
    ).stdout


def api(endpoint: str, **query):
    fields = [arg for key, value in query.items() for arg in ("-f", f"{key}={value}")]
    return json.loads(gh("api", "--hostname", "github.com", "--method", "GET", endpoint, *fields))


def latest_run(repo, sha, branch, event, pr=None):
    workflow = FORK_WORKFLOW if repo == FORK else UPSTREAM_WORKFLOW
    rows = api(
        f"repos/{repo}/actions/workflows/{workflow}/runs",
        head_sha=sha, branch=branch, event=event, per_page=20,
    )["workflow_runs"]
    return max((
        row for row in rows
        if row["head_sha"] == sha
        and row["head_branch"] == branch
        and row["path"] == f".github/workflows/{workflow}"
        and row["event"] == event
        and row["repository"]["full_name"] == repo
        and (row["head_repository"] or {}).get("full_name") == repo
        and (pr is None or any(item["number"] == pr for item in row["pull_requests"]))
    ), key=lambda row: row["id"], default=None)


def jobs(repo, run):
    result = api(f"repos/{repo}/actions/runs/{run['id']}/jobs", per_page=100)
    if result["total_count"] != len(result["jobs"]):
        raise ValueError("incomplete workflow jobs page")
    return result["jobs"]


def successful_fork_jobs(rows):
    return (
        len(rows) == len(FORK_JOBS)
        and {row["name"] for row in rows} == FORK_JOBS
        and all(
            row["conclusion"] == "success"
            and row.get("runner_group_name") == "GitHub Actions"
            and row.get("runner_group_id") == 0
            for row in rows
        )
    )


def failed_verifiers(rows):
    failures = [row for row in rows if row["conclusion"] not in {"success", "skipped"}]
    return bool(failures) and all(
        row["name"] in REQUIRED and row["conclusion"] == "failure"
        and any(
            step["name"] == "Verify fork CI" and step["conclusion"] == "failure"
            for step in (row["steps"] or [])
        )
        for row in failures
    )


def current_head(pr):
    data = api(f"repos/{UPSTREAM}/pulls/{pr}")
    head = data["head"]
    if data["state"] != "open" or (head["repo"] or {}).get("full_name") != UPSTREAM:
        return None
    if not re.fullmatch(r"[a-f0-9]{40}", head["sha"]):
        raise ValueError("invalid PR head SHA")
    return head["sha"], head["ref"]


def reconcile(pr, head):
    sha, branch = head
    upstream = latest_run(UPSTREAM, sha, branch, "pull_request", pr)
    if not upstream or upstream["status"] != "completed":
        return PENDING
    url = f"https://github.com/{UPSTREAM}/actions/runs/{upstream['id']}"
    if upstream["conclusion"] == "success":
        print(f"Tests already passed: {url}")
        return DONE
    if upstream["conclusion"] != "failure" or not failed_verifiers(jobs(UPSTREAM, upstream)):
        print(f"No retryable verifier failure: {url}", file=sys.stderr)
        return FAILED

    fork = latest_run(FORK, sha, branch, "push")
    if not fork or fork["status"] != "completed":
        return PENDING
    fork_url = f"https://github.com/{FORK}/actions/runs/{fork['id']}"
    if fork["conclusion"] != "success" or not successful_fork_jobs(jobs(FORK, fork)):
        print(f"Fork CI failed: {fork_url}", file=sys.stderr)
        return FAILED

    # Recheck both the PR head and the upstream run before making a write.
    fresh = latest_run(UPSTREAM, sha, branch, "pull_request", pr)
    if current_head(pr) != head or fresh != upstream:
        return PENDING
    gh("run", "rerun", str(upstream["id"]), "--failed", "--repo", f"github.com/{UPSTREAM}")
    print(f"Requested verifier retry: {url} (fork evidence: {fork_url})")
    return DONE


def main(argv):
    parser = argparse.ArgumentParser(prog="gh-pr-wait fork-ci")
    parser.add_argument("pr", type=int, help=f"PR number in {UPSTREAM}")
    parser.add_argument("--wait", type=int, metavar="MINUTES", default=0,
                        help="retry pending lookups every minute for up to MINUTES")
    args = parser.parse_args(argv)
    if args.pr < 1 or args.wait < 0:
        parser.error("PR number must be positive and wait must be nonnegative")
    deadline = time.monotonic() + 60 * args.wait
    try:
        while True:
            if api("rate_limit")["resources"]["core"]["remaining"] < 500:
                print("GitHub REST quota below 500; retry after reset", file=sys.stderr)
                return PENDING
            head = current_head(args.pr)
            if head is None:
                print("PR closed or outside the upstream repository", file=sys.stderr)
                return FAILED
            result = reconcile(args.pr, head)
            if result != PENDING:
                return result
            if time.monotonic() + 60 > deadline:
                print("Fork CI or upstream verifier pending", file=sys.stderr)
                return PENDING
            time.sleep(60)
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError) as exc:
        # API/CLI errors are never permission to rerun a job.
        print(f"Fork CI lookup or retry failed ({type(exc).__name__})", file=sys.stderr)
        return FAILED
