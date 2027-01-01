"""Read-only broker canary logic. The caller supplies the isolated GitHub transport."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import datetime
import re
from typing import Any


class ProbeError(RuntimeError):
    """Fixed, credential-free reason for a failed probe."""


class IssuanceUncertain(ProbeError):
    """The caller must quarantine the installation before further mints."""


OWNER_ID = 317366463
REPO_ID = 1432178170
REPO = "frdminc/paseo"
PR_NUMBER = 50
_PERMISSIONS = ("administration", "actions", "pull_requests", "metadata")
_SHA = re.compile(r"[0-9a-f]{40}")
_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+={0,2}")
_UTC_EXPIRY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|\+00:00)")
_APP_ID = re.compile(r"[1-9][0-9]{0,15}")

# The trusted transport fixes the origin and API version, rejects redirects,
# and returns only bounded, strictly parsed JSON objects (or None for 204).
GitHub = Callable[[str, str, str, dict[str, Any] | None], tuple[int, dict[str, Any] | None]]


def _object_at(document: Mapping[str, Any], key: str) -> dict[str, Any]:
    value = document.get(key)
    if not isinstance(value, dict):
        raise ProbeError("github_invalid_response")
    return value


def _id_matches(value: Any, expected: int) -> bool:
    return type(value) is int and value == expected


def _repo_matches(value: Any) -> bool:
    if not isinstance(value, dict) or not _id_matches(value.get("id"), REPO_ID):
        return False
    name = value.get("full_name")
    owner = value.get("owner")
    return (isinstance(name, str) and name.isascii() and name.lower() == REPO
            and isinstance(owner, dict) and _id_matches(owner.get("id"), OWNER_ID)
            and isinstance(owner.get("login"), str) and owner["login"].isascii()
            and owner["login"].lower() == "frdminc")


def _single_repo(repositories: Any) -> bool:
    return isinstance(repositories, list) and len(repositories) == 1 and _repo_matches(repositories[0])


def _object_response(status: int, expected: int, body: dict[str, Any] | None) -> dict[str, Any]:
    if status != expected or not isinstance(body, dict):
        raise ProbeError("github_unexpected_response")
    return body


def _verify_grant(grant: Mapping[str, Any], permissions: Mapping[str, str], started: float, now: float) -> None:
    if grant.get("repository_selection") != "selected" or not _single_repo(grant.get("repositories")):
        raise ProbeError("github_unexpected_repository_scope")
    if grant.get("permissions") != permissions:
        raise ProbeError("github_unexpected_permissions")
    expiry = grant.get("expires_at")
    if not isinstance(expiry, str) or not _UTC_EXPIRY.fullmatch(expiry):
        raise ProbeError("github_invalid_expiry")
    try:
        until = datetime.fromisoformat(expiry.replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError, OSError):
        raise ProbeError("github_invalid_expiry") from None
    if not now + 30 < until <= started + 3660:
        raise ProbeError("github_invalid_expiry")


def _verify_pr(pr: Mapping[str, Any], expected_head: str) -> None:
    if not _id_matches(pr.get("number"), PR_NUMBER):
        raise ProbeError("github_unexpected_pr")
    head = _object_at(pr, "head")
    if (head.get("sha") != expected_head or not _repo_matches(head.get("repo"))
            or not _repo_matches(_object_at(pr, "base").get("repo"))):
        raise ProbeError("github_pr_head_or_repo_changed")


def _observe(api: GitHub, token: str, expected_head: str) -> dict[str, Any]:
    def get(path: str) -> dict[str, Any]:
        try:
            status, body = api("GET", path, token, None)
        except Exception:  # noqa: BLE001 - never include transport details in a receipt
            raise ProbeError("github_read_failed") from None
        return _object_response(status, 200, body)

    visible = get("/installation/repositories?per_page=2")
    if not _id_matches(visible.get("total_count"), 1) or not _single_repo(visible.get("repositories")):
        raise ProbeError("github_effective_scope_unconfirmed")

    root = f"/repos/{REPO}"
    settings = get(f"{root}/actions/permissions")
    enabled = settings.get("enabled")
    allowed = settings.get("allowed_actions")
    sha_pinning = settings.get("sha_pinning_required")
    if (type(enabled) is not bool or allowed not in (None, "all", "local_only", "selected")
            or (sha_pinning is not None and type(sha_pinning) is not bool)):
        raise ProbeError("github_invalid_actions_policy")

    pr_path = f"{root}/pulls/{PR_NUMBER}"
    _verify_pr(get(pr_path), expected_head)
    result = get(f"{root}/actions/runs?head_sha={expected_head}&per_page=100")
    total = result.get("total_count")
    runs = result.get("workflow_runs")
    if type(total) is not int or not isinstance(runs, list) or not 0 <= total == len(runs) <= 100:
        raise ProbeError("github_workflow_result_incomplete")
    run_ids = []
    action_required = []
    for run in runs:
        if (not isinstance(run, dict) or run.get("head_sha") != expected_head
                or not _repo_matches(run.get("repository"))):
            raise ProbeError("github_unexpected_workflow_run")
        run_id = run.get("id")
        if type(run_id) is not int or run_id <= 0 or run_id in run_ids:
            raise ProbeError("github_unexpected_workflow_run")
        run_ids.append(run_id)
        if run.get("conclusion") == "action_required":
            action_required.append(run_id)
    _verify_pr(get(pr_path), expected_head)
    return {
        "enabled": enabled,
        "allowed_actions": allowed,
        "sha_pinning_required": sha_pinning,
        "head_sha": expected_head,
        "workflow_run_ids": run_ids,
        "action_required_ids": action_required,
        # A run needing attention does not prove a pending approval.
        "run_approval": "none_for_head" if not run_ids else "unverified",
    }


def probe_paseo_pr50(
    api: GitHub, *, app_jwt: str, installation_id: str, expected_head: str, clock: Callable[[], float]
) -> dict[str, Any]:
    """Use one scoped installation token and revoke it before returning a receipt.

    The broker must verify the App, installation and caller's assignment before
    calling this function. Do not retry an uncertain mint or cleanup.
    """
    if (not isinstance(installation_id, str) or not _APP_ID.fullmatch(installation_id)
            or not isinstance(expected_head, str) or not _SHA.fullmatch(expected_head)):
        raise ProbeError("invalid_probe_target")
    permissions = dict.fromkeys(_PERMISSIONS, "read")
    started = clock()
    try:
        status, response = api(
            "POST",
            f"/app/installations/{installation_id}/access_tokens",
            app_jwt,
            {"repository_ids": [REPO_ID], "permissions": dict(permissions)},
        )
    except Exception:  # noqa: BLE001 - every transport failure leaves mint status unknown
        raise IssuanceUncertain("github_mint_outcome_unknown") from None
    token = response.get("token") if isinstance(response, dict) else None
    if not isinstance(token, str) or len(token) > 8192 or not _TOKEN.fullmatch(token):
        raise IssuanceUncertain("github_mint_outcome_unknown")

    try:
        grant = _object_response(status, 201, response)
        _verify_grant(grant, permissions, started, clock())
        return _observe(api, token, expected_head)
    finally:
        try:
            revoked, _ = api("DELETE", "/installation/token", token, None)
        except Exception:  # noqa: BLE001 - every failed cleanup requires containment
            raise IssuanceUncertain("github_revoke_outcome_unknown") from None
        if revoked != 204:
            raise IssuanceUncertain("github_revoke_outcome_unknown") from None
