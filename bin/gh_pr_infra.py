"""gh_pr_infra: gh-pr-wait's handling of GitHub-hosted runner capacity and check-wait status (#1144, #1270; docs/ci-runners.md section F).

    infra_failed_runs     are ALL failed checks jobs that never got a runner (zero steps + acquisition annotation)?
    rerun_once            `rerun-failed-jobs`, only for run attempt 1, once per run on this machine
    cancel_superseded     cancel `queued` pull_request runs of older heads of this PR; never one with started work
    queued_only           are the pending checks all waiting for a runner?
    classify_check_wait   classify `--for checks` status/timeout into active, queued, mixed, terminal failure, marker pending, or unknown metadata
    sanitize_same_repo_url validate a same-repo GitHub Actions/check URL for bounded status output

Every read fails closed: anything unreadable, truncated or unexpected leaves GitHub alone and the caller's verdict as it
was. Reruns and cancels happen only in repositories of AUTO_ACTION_OWNERS. Only numeric ids are logged: names from
GitHub are untrusted text. `api(args, timeout)` is `gh api` and returns (returncode, stdout, stderr).
"""
import json
import os
import re
import sys
import time
import urllib.parse
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_capacity_fallback as ccf  # noqa: E402

AUTO_ACTION_OWNERS = ("djbclark", "frdminc")
PASSING = ("success", "skipped", "neutral")
UNSTARTED = ("queued", "waiting", "pending")
QUEUED_STATUSES = frozenset(("queued", "waiting", "pending", "requested"))
ACTIVE_STATUSES = frozenset(("in_progress",))
HOSTED_RUNNER_GROUPS = ("github actions", "default")
SELF_HOSTED_NOTE_RE = re.compile(r"\bself[- ]hosted\b", re.IGNORECASE)
HEAD_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")
_PRINTABLE_ASCII_RE = re.compile(r"^[\x21-\x7e]+\Z")
_REPO_CHECK_URL_SUFFIX_RE = re.compile(
    r"^(?:"
    r"actions/runs/[1-9][0-9]*(?:/(?:job|attempts)/[1-9][0-9]*)?"
    r"|runs/[1-9][0-9]*"
    r"|pull/[1-9][0-9]*/checks(?:\?check_run_id=[1-9][0-9]*)?"
    r"|commit/(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})/checks"
    r")\Z"
)
RERUN_SETTLE_S = 120.0
MAX_RUNS = 10          # failed runs examined per verdict, and superseded runs cancelled per sweep
MAX_JOBS = 40          # non-passing jobs examined per verdict
MAX_STATUS_URLS = 5    # bounded check/run URLs emitted in structured JSON status
MAX_STATUS_URL_LEN = 256
FALLBACK_HINT = "surface the fallback: bin/load-watch ci fallback (docs/ci-runners.md sections F and G)"

CLASSIFICATION_ACTIVE_TIMEOUT = "active_timeout"
CLASSIFICATION_QUEUED_TIMEOUT = "queued_timeout"
CLASSIFICATION_MIXED_ACTIVE_QUEUED_TIMEOUT = "mixed_active_queued_timeout"
CLASSIFICATION_TERMINAL_FAILURE = "terminal_failure"
CLASSIFICATION_MARKER_PENDING = "marker_pending"
CLASSIFICATION_UNKNOWN_METADATA = "unknown_metadata"
CLASSIFICATION_CHECKS_PASSED = "checks_passed"
CLASSIFICATION_INFRA_NOT_ACQUIRED = "infra_not_acquired"
RESUMABLE_CLASSIFICATIONS = frozenset((
    CLASSIFICATION_ACTIVE_TIMEOUT,
    CLASSIFICATION_QUEUED_TIMEOUT,
    CLASSIFICATION_MIXED_ACTIVE_QUEUED_TIMEOUT,
    CLASSIFICATION_MARKER_PENDING,
))


def auto_actions_allowed(owner, host="github.com"):
    return str(host).lower() == "github.com" and str(owner).lower() in AUTO_ACTION_OWNERS


def _is_hosted_job(job, notes):
    """False when a job targets WarpBuild/self-hosted runners or carries a self-hosted annotation."""
    labels = job.get("labels")
    if labels is not None:
        if not isinstance(labels, list):
            return False
        for lbl in labels:
            low = str(lbl or "").strip().lower()
            if low == "self-hosted" or low.startswith("warp-"):
                return False
    group = job.get("runner_group_name")
    if group is not None and str(group).strip():
        if str(group).strip().lower() not in HOSTED_RUNNER_GROUPS:
            return False
    for note in notes:
        if isinstance(note, dict):
            text = " ".join(str(note.get(k) or "") for k in ("title", "message", "raw_details"))
            if SELF_HOSTED_NOTE_RE.search(text):
                return False
    return True


def _call(api, pr_ref, path, timeout, method="GET"):
    """The parsed JSON of one `gh api` call, or None on any failure."""
    endpoint = f"repos/{pr_ref.owner}/{pr_ref.repo}/{path}"
    rc, out, _err = api(["api", f"--hostname={pr_ref.host}", "-X", method, "-H", "Accept: application/vnd.github+json",
                         "--", endpoint], timeout)
    if rc != 0:
        return None
    if method != "GET" and not out.strip():
        return {}
    try:
        return json.loads(out)
    except (ValueError, RecursionError):
        return None


def _complete_list(payload, key):
    """payload[key] when it is the whole list (total_count agrees) of objects, else None."""
    if not isinstance(payload, dict):
        return None
    rows, total = payload.get(key), payload.get("total_count")
    if not isinstance(rows, list) or not isinstance(total, int) or total != len(rows):
        return None
    return rows if all(isinstance(r, dict) for r in rows) else None


def _is_id(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def infra_failed_runs(api, pr_ref, head_sha, failed_names, timeout):
    """[(run_id, run_attempt)] when every failed check is explained by runner-acquisition capacity, else None.

    `failed_names` are the failed rollup entries' names. A zero-step cancelled sibling (fail-fast) is tolerated beside
    a capacity job; any job that ran a step, or failed without the annotation, means None."""
    if not failed_names or not re.fullmatch(r"[0-9a-fA-F]{40}", head_sha or ""):
        return None
    runs = _complete_list(_call(api, pr_ref, f"actions/runs?head_sha={head_sha}&per_page=100", timeout), "workflow_runs")
    if runs is None:
        return None
    bad = [r for r in runs if r.get("status") == "completed" and r.get("conclusion") not in PASSING
           and r.get("event") == "pull_request"
           and str(r.get("head_sha", "")).lower() == head_sha.lower()]
    if not bad or len(bad) > MAX_RUNS:
        return None
    found, explained, examined = [], Counter(), 0
    for run in bad:
        run_id, attempt = run.get("id"), run.get("run_attempt")
        if not _is_id(run_id) or not _is_id(attempt):
            return None
        jobs = _complete_list(_call(api, pr_ref, f"actions/runs/{run_id}/jobs?filter=latest&per_page=100", timeout), "jobs")
        if jobs is None:
            return None
        capacity = 0
        for job in jobs:
            if job.get("conclusion") in PASSING:
                continue
            examined += 1
            job_id, steps = job.get("id"), job.get("steps")
            if examined > MAX_JOBS or not _is_id(job_id) or not isinstance(steps, list) or steps:
                return None
            notes = _call(api, pr_ref, f"check-runs/{job_id}/annotations?per_page=50", timeout)
            if not isinstance(notes, list) or not _is_hosted_job(job, notes):
                return None
            verdict = ccf.classify_ci_attempt({"status": job.get("status"), "conclusion": job.get("conclusion"),
                                               "steps": steps, "annotations": notes}).classification
            if verdict == "capacity":
                capacity += 1
            elif verdict != "cancelled":
                return None
            explained[str(job.get("name") or "")] += 1
        if not capacity:
            return None
        found.append((run_id, attempt))
    if any(n > explained[name] for name, n in Counter(failed_names).items()):
        return None
    return found


def _rerun_marker(state_dir, pr_ref, run_id):
    return Path(state_dir) / "infra-rerun" / f"{pr_ref.owner}__{pr_ref.repo}__{int(run_id)}"


def rerun_pending_elsewhere(state_dir, pr_ref, run_id, settle_s=RERUN_SETTLE_S):
    """True when another local waiter created the rerun marker for `run_id` within `settle_s`."""
    try:
        st = _rerun_marker(state_dir, pr_ref, run_id).stat()
    except OSError:
        return False
    return (time.time() - st.st_mtime) < settle_s


def rerun_once(api, pr_ref, state_dir, run_id, attempt, timeout, log_fn):
    """Request `rerun-failed-jobs` for a first attempt, at most once per run on this machine. True when accepted."""
    if attempt != 1 or not auto_actions_allowed(pr_ref.owner, pr_ref.host):
        return False
    marker = _rerun_marker(state_dir, pr_ref, run_id)
    try:
        marker.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.close(os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except OSError:
        return False
    ok = _call(api, pr_ref, f"actions/runs/{int(run_id)}/rerun-failed-jobs", timeout, method="POST") is not None
    log_fn(f"infra_not_acquired: run {int(run_id)} never got a runner; one automatic rerun "
           f"{'requested' if ok else 'FAILED'}")
    return ok


def queued_only(check_tuples):
    """(True, n) when there are pending checks and every one is waiting to start (none running)."""
    pending = []
    for kind, _name, state, _conclusion in check_tuples:
        if kind == "CheckRun" and state != "COMPLETED":
            pending.append(state.lower() in UNSTARTED + ("requested",))
        elif kind == "StatusContext" and state in ("PENDING", "EXPECTED"):
            pending.append(False)
    return (bool(pending) and all(pending)), len(pending)


def _created(run):
    value = run.get("created_at")
    try:
        return time.strptime(value, "%Y-%m-%dT%H:%M:%SZ") if isinstance(value, str) else None
    except ValueError:
        return None


def cancel_superseded(api, pr_ref, head_sha, timeout, log_fn):
    """Cancel queued pull_request runs of older heads of this PR. Returns the cancelled run ids, or None when the
    sweep could not be judged yet (so the caller may try again).

    A run is cancelled only if: same head branch and head repository, event `pull_request`, another head_sha, created
    before the current head's first run, status `queued` with no job started (re-read just before the cancel), and the
    PR head is still `head_sha`. GitHub has no conditional cancel, so a job starting inside that last gap is possible."""
    if not auto_actions_allowed(pr_ref.owner, pr_ref.host) or not re.fullmatch(r"[0-9a-fA-F]{40}", head_sha or ""):
        return []

    def _head():
        pr = _call(api, pr_ref, f"pulls/{int(pr_ref.number)}", timeout)
        head = pr.get("head") if isinstance(pr, dict) else None
        if not isinstance(head, dict) or str(head.get("sha", "")).lower() != head_sha.lower():
            return None
        repo = head.get("repo")
        ref, full = head.get("ref"), repo.get("full_name") if isinstance(repo, dict) else None
        return (ref, full) if isinstance(ref, str) and ref and isinstance(full, str) and full else None

    where = _head()
    if where is None:
        return None
    ref, full = where
    page = _call(api, pr_ref, f"actions/runs?branch={urllib.parse.quote(ref, safe='')}&per_page=100", timeout)
    rows = page.get("workflow_runs") if isinstance(page, dict) else None
    if not isinstance(rows, list):
        return None
    mine = [r for r in rows if isinstance(r, dict) and r.get("event") == "pull_request" and r.get("head_branch") == ref
            and isinstance(r.get("head_repository"), dict) and r["head_repository"].get("full_name") == full]
    current = [t for r in mine if str(r.get("head_sha", "")).lower() == head_sha.lower() and (t := _created(r))]
    if not current:
        return None
    first = min(current)
    old = [r for r in mine if r.get("status") == "queued" and _is_id(r.get("id")) and _created(r)
           and _created(r) < first and str(r.get("head_sha", "")).lower() != head_sha.lower()]
    done = []
    for run in old[:MAX_RUNS]:
        run_id = run["id"]
        jobs = _complete_list(_call(api, pr_ref, f"actions/runs/{run_id}/jobs?filter=latest&per_page=100", timeout), "jobs")
        if jobs is None or any(j.get("status") not in UNSTARTED for j in jobs):
            continue
        fresh = _call(api, pr_ref, f"actions/runs/{run_id}", timeout)
        if not isinstance(fresh, dict) or fresh.get("status") != "queued" or _head() != where:
            continue
        ok = _call(api, pr_ref, f"actions/runs/{run_id}/cancel", timeout, method="POST") is not None
        log_fn(f"superseded head: cancel of queued run {run_id} {'requested' if ok else 'FAILED'}")
        if ok:
            done.append(run_id)
    return done


def sanitize_same_repo_url(url, pr_ref):
    """Validate and canonicalize a same-repo GitHub Actions/check web URL, or return None.

    Rejects foreign hosts, non-HTTPS schemes, userinfo, fragments, control/non-ASCII bytes,
    path traversal, oversized strings, and non-check/run paths.
    """
    if not isinstance(url, str) or pr_ref is None:
        return None
    raw = url.strip()
    if not raw or len(raw) > MAX_STATUS_URL_LEN or not _PRINTABLE_ASCII_RE.fullmatch(raw):
        return None
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.fragment or "@" in parsed.netloc:
        return None
    want_host = str(getattr(pr_ref, "host", "") or "").strip().lower()
    want_owner = str(getattr(pr_ref, "owner", "") or "").strip()
    want_repo = str(getattr(pr_ref, "repo", "") or "").strip()
    if not want_host or not want_owner or not want_repo:
        return None
    if parsed.netloc.lower() != want_host:
        return None
    segments = parsed.path.split("/")
    if len(segments) < 4 or segments[0] != "" or ".." in segments:
        return None
    if segments[1].lower() != want_owner.lower() or segments[2].lower() != want_repo.lower():
        return None
    suffix_path = "/".join(segments[3:])
    suffix = f"{suffix_path}?{parsed.query}" if parsed.query else suffix_path
    if not _REPO_CHECK_URL_SUFFIX_RE.fullmatch(suffix):
        return None
    return f"https://{want_host}/{want_owner}/{want_repo}/{suffix}"


def workflow_run_url(pr_ref, run_id):
    """Build a canonical same-repo GitHub Actions workflow run URL from a validated numeric ID."""
    if pr_ref is None or not _is_id(run_id):
        return None
    host = str(getattr(pr_ref, "host", "") or "").strip().lower()
    owner = str(getattr(pr_ref, "owner", "") or "").strip()
    repo = str(getattr(pr_ref, "repo", "") or "").strip()
    if not host or not owner or not repo:
        return None
    return f"https://{host}/{owner}/{repo}/actions/runs/{int(run_id)}"


def classify_check_wait(
    check_tuples,
    *,
    rollup_valid,
    pr_state,
    head_sha,
    reason,
    active_workflow_runs=(),
    unresolved_fail_runs=(),
):
    """Classify `--for checks` wait status without altering merge verdicts or exit codes.

    Distinguishes:
      - active_timeout: healthy check(s) or same-head workflow run(s) actively running past wait budget
      - queued_timeout: all pending checks/runs waiting to start (queued/waiting/pending/requested)
      - mixed_active_queued_timeout: both actively running and queued pending checks/runs exist
      - terminal_failure: latest-head hard failure (exit 1 or observed alongside pending checks on timeout)
      - marker_pending: CI green on current head, waiting solely on pending `adversary-marker` status
      - unknown_metadata: missing/malformed rollup, invalid head, non-open PR on timeout, empty rollup with
        no workflow runs, unrecognized check status, or ambiguous pending status contexts
      - checks_passed / infra_not_acquired / pr_closed / pr_merged for non-timeout terminal outcomes
    """
    failed_checks = 0
    active_checks = 0
    queued_checks = 0
    unknown_checks = 0
    marker_pending = 0
    other_status_pending = 0

    if rollup_valid:
        for kind, name, state, conclusion in check_tuples:
            if kind == "CheckRun":
                if state != "COMPLETED":
                    st_l = str(state or "").strip().lower()
                    if st_l in ACTIVE_STATUSES:
                        active_checks += 1
                    elif st_l in QUEUED_STATUSES:
                        queued_checks += 1
                    else:
                        unknown_checks += 1
                elif str(conclusion or "").strip().lower() not in PASSING:
                    failed_checks += 1
            elif kind == "StatusContext":
                if state in ("PENDING", "EXPECTED"):
                    if name == "adversary-marker":
                        marker_pending += 1
                    else:
                        other_status_pending += 1
                elif state != "SUCCESS":
                    failed_checks += 1

    active_runs = 0
    queued_runs = 0
    unknown_runs = 0
    for _rid, st in active_workflow_runs:
        st_l = str(st or "").strip().lower()
        if st_l in ACTIVE_STATUSES:
            active_runs += 1
        elif st_l in QUEUED_STATUSES:
            queued_runs += 1
        else:
            unknown_runs += 1

    active_total = active_checks + active_runs
    queued_total = queued_checks + queued_runs
    unknown_pending_total = unknown_checks + unknown_runs + other_status_pending
    breakdown = {
        "active": active_total,
        "queued": queued_total,
        "marker_pending": marker_pending,
        "unknown_pending": unknown_pending_total,
        "active_workflow_runs": len(active_workflow_runs),
    }

    has_valid_head = isinstance(head_sha, str) and bool(HEAD_SHA_RE.fullmatch(head_sha.strip()))
    is_open = str(pr_state or "").strip().upper() == "OPEN"
    has_unresolved_fail = bool(unresolved_fail_runs)

    if reason not in ("timeout", "timeout_queued_runner_capacity"):
        if reason == "infra_not_acquired":
            cls = CLASSIFICATION_INFRA_NOT_ACQUIRED
        elif reason == "checks_failed":
            cls = CLASSIFICATION_TERMINAL_FAILURE if (rollup_valid or has_unresolved_fail) else CLASSIFICATION_UNKNOWN_METADATA
        elif reason in ("checks_passed", "checks_empty_allowed"):
            cls = CLASSIFICATION_CHECKS_PASSED
        elif reason in ("pr_closed", "pr_merged"):
            cls = reason
        else:
            cls = CLASSIFICATION_UNKNOWN_METADATA
        return {
            "classification": cls,
            "legacy_reason": reason,
            "last_observed_check_state": None,
            "resumable": False,
            "check_breakdown": breakdown,
            "queue_log_count": 0,
            "queue_log_unit": "check(s)",
        }

    # Timeout classification (fail-closed: never declare pass from stale head, empty rollup, or timeout).
    legacy_reason = "timeout"
    check_state = "unknown"
    cls = CLASSIFICATION_UNKNOWN_METADATA
    queue_log_count = 0
    queue_log_unit = "check(s)"

    if not rollup_valid:
        pass
    elif failed_checks > 0 or has_unresolved_fail:
        cls = CLASSIFICATION_TERMINAL_FAILURE if (has_valid_head and is_open) else CLASSIFICATION_UNKNOWN_METADATA
    else:
        rollup_only_queued, rollup_pending_n = queued_only(check_tuples)
        if rollup_only_queued and active_runs == 0 and unknown_runs == 0:
            legacy_reason = "timeout_queued_runner_capacity"
            queue_log_count = rollup_pending_n
            queue_log_unit = "check(s)"
            if has_valid_head and is_open:
                check_state = "runner_queue"
                cls = CLASSIFICATION_QUEUED_TIMEOUT
            else:
                check_state = "unknown"
                cls = CLASSIFICATION_UNKNOWN_METADATA
        elif not has_valid_head or not is_open:
            pass
        elif unknown_checks > 0 or unknown_runs > 0:
            pass
        elif active_total > 0 and queued_total > 0:
            check_state = "checks_in_progress"
            cls = CLASSIFICATION_MIXED_ACTIVE_QUEUED_TIMEOUT
        elif active_total > 0:
            check_state = "checks_in_progress"
            cls = CLASSIFICATION_ACTIVE_TIMEOUT
        elif queued_runs > 0 and queued_checks == 0 and marker_pending == 0 and other_status_pending == 0:
            legacy_reason = "timeout_queued_runner_capacity"
            check_state = "runner_queue"
            cls = CLASSIFICATION_QUEUED_TIMEOUT
            queue_log_count = queued_runs
            queue_log_unit = "workflow run(s)"
        elif marker_pending > 0 and queued_total == 0 and other_status_pending == 0:
            check_state = "adversary_marker_pending"
            cls = CLASSIFICATION_MARKER_PENDING

    return {
        "classification": cls,
        "legacy_reason": legacy_reason,
        "last_observed_check_state": check_state,
        "resumable": cls in RESUMABLE_CLASSIFICATIONS,
        "check_breakdown": breakdown,
        "queue_log_count": queue_log_count,
        "queue_log_unit": queue_log_unit,
    }

