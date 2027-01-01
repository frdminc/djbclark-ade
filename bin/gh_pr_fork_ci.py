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
MAX_WAIT_MINUTES = 1440


def _is_int(v: object) -> bool:
    return type(v) is int


def _is_pos_int(v: object) -> bool:
    return type(v) is int and v > 0


def gh(*args: str) -> str:
    return subprocess.run(
        ["gh", *args], check=True, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=30,
    ).stdout


def api(endpoint: str, **query):
    fields = [arg for key, value in query.items() for arg in ("-f", f"{key}={value}")]
    return json.loads(gh("api", "--hostname", "github.com", "--method", "GET", endpoint, *fields))


def latest_run(repo, sha, branch, event, pr=None):
    workflow = FORK_WORKFLOW if repo == FORK else UPSTREAM_WORKFLOW
    payload = api(
        f"repos/{repo}/actions/workflows/{workflow}/runs",
        head_sha=sha, branch=branch, event=event, per_page=20,
    )
    if not isinstance(payload, dict) or not isinstance(payload.get("workflow_runs"), list):
        raise ValueError("invalid workflow runs payload")
    rows = payload["workflow_runs"]
    return max((
        row for row in rows
        if isinstance(row, dict)
        and _is_pos_int(row.get("id"))
        and isinstance(row.get("repository"), dict)
        and isinstance(row.get("head_repository"), dict)
        and row.get("head_sha") == sha
        and row.get("head_branch") == branch
        and row.get("path") == f".github/workflows/{workflow}"
        and row.get("event") == event
        and row["repository"].get("full_name") == repo
        and row["head_repository"].get("full_name") == repo
        and (
            pr is None
            or (
                isinstance(row.get("pull_requests"), list)
                and any(
                    isinstance(item, dict)
                    and _is_int(item.get("number"))
                    and item.get("number") == pr
                    for item in row["pull_requests"]
                )
            )
        )
    ), key=lambda row: row["id"], default=None)


def jobs(repo, run):
    result = api(f"repos/{repo}/actions/runs/{run['id']}/jobs", per_page=100)
    if (
        not isinstance(result, dict)
        or not _is_int(result.get("total_count"))
        or not isinstance(result.get("jobs"), list)
        or not all(isinstance(j, dict) for j in result["jobs"])
    ):
        raise ValueError("invalid workflow jobs payload")
    if result["total_count"] != len(result["jobs"]):
        raise ValueError("incomplete workflow jobs page")
    return result["jobs"]


def successful_fork_jobs(rows):
    if not isinstance(rows, list) or len(rows) != len(FORK_JOBS):
        return False
    if not all(isinstance(row, dict) and isinstance(row.get("name"), str) for row in rows):
        return False
    return (
        {row["name"] for row in rows} == FORK_JOBS
        and all(
            row.get("conclusion") == "success"
            and row.get("runner_group_name") == "GitHub Actions"
            and _is_int(row.get("runner_group_id"))
            and row.get("runner_group_id") == 0
            for row in rows
        )
    )


def failed_verifiers(rows):
    if not isinstance(rows, list):
        return False
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            return False
        steps = row.get("steps")
        if steps is not None and (
            not isinstance(steps, list)
            or not all(isinstance(step, dict) for step in steps)
        ):
            return False
    failures = [
        row for row in rows
        if not (isinstance(row.get("conclusion"), str) and row["conclusion"] in {"success", "skipped"})
    ]
    return bool(failures) and all(
        row["name"] in REQUIRED
        and row.get("conclusion") == "failure"
        and any(
            step.get("name") == "Verify fork CI"
            and step.get("conclusion") == "failure"
            for step in (row.get("steps") or [])
        )
        for row in failures
    )


def current_head(pr):
    data = api(f"repos/{UPSTREAM}/pulls/{pr}")
    if not isinstance(data, dict) or not isinstance(data.get("head"), dict):
        raise ValueError("invalid PR payload")
    head = data["head"]
    repo = head.get("repo")
    if data.get("state") != "open" or not isinstance(repo, dict) or repo.get("full_name") != UPSTREAM:
        return None
    sha = head.get("sha")
    if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("invalid PR head SHA")
    ref = head.get("ref")
    if not isinstance(ref, str) or not ref or not all(ord(c) >= 32 and ord(c) != 127 for c in ref):
        raise ValueError("invalid PR head ref")
    return sha, ref


def reconcile(pr, head):
    sha, branch = head
    upstream = latest_run(UPSTREAM, sha, branch, "pull_request", pr)
    if not upstream:
        return PENDING
    if not _is_pos_int(upstream.get("id")):
        raise ValueError("invalid workflow run id")
    if upstream.get("status") != "completed":
        return PENDING
    url = f"https://github.com/{UPSTREAM}/actions/runs/{upstream['id']}"
    if upstream.get("conclusion") == "success":
        print(f"Tests already passed: {url}")
        return DONE
    if upstream.get("conclusion") != "failure" or not failed_verifiers(jobs(UPSTREAM, upstream)):
        print(f"No retryable verifier failure: {url}", file=sys.stderr)
        return FAILED

    fork = latest_run(FORK, sha, branch, "push")
    if not fork:
        return PENDING
    if not _is_pos_int(fork.get("id")):
        raise ValueError("invalid workflow run id")
    if fork.get("status") != "completed":
        return PENDING
    fork_url = f"https://github.com/{FORK}/actions/runs/{fork['id']}"
    if fork.get("conclusion") != "success" or not successful_fork_jobs(jobs(FORK, fork)):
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
    if args.pr < 1 or args.wait < 0 or args.wait > MAX_WAIT_MINUTES:
        parser.error(
            f"PR number must be positive and wait must be between 0 and {MAX_WAIT_MINUTES}"
        )
    deadline = time.monotonic() + 60 * args.wait
    try:
        while True:
            rl = api("rate_limit")
            if (
                not isinstance(rl, dict)
                or not isinstance(rl.get("resources"), dict)
                or not isinstance(rl["resources"].get("core"), dict)
                or not _is_int(rl["resources"]["core"].get("remaining"))
            ):
                raise ValueError("invalid rate_limit payload")
            if rl["resources"]["core"]["remaining"] < 500:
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
    except KeyboardInterrupt:
        return 130
    except (subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        # API/CLI errors are never permission to rerun a job.
        print(f"Fork CI lookup or retry failed ({type(exc).__name__})", file=sys.stderr)
        return FAILED
