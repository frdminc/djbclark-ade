"""Disposable GitHub responses for the broker's exact-head Actions canary."""

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import socket
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import ade_gh_pr_probe as probe  # noqa: E402
import ade_gh_probe_seat as seat  # noqa: E402


HEAD = "411a1bd4bcafe43e20097a17a7a63e101c450252"
NOW = datetime(2026, 12, 29, tzinfo=timezone.utc).timestamp()
PASEO = {"id": 1432178170, "full_name": "frdminc/paseo", "owner": {"id": 317366463, "login": "frdminc"}}
READ = dict.fromkeys(("administration", "actions", "pull_requests", "metadata"), "read")
MINT = "/app/installations/123/access_tokens"
VISIBLE = "/installation/repositories?per_page=2"
PERMISSIONS = "/repos/frdminc/paseo/actions/permissions"
PULL = "/repos/frdminc/paseo/pulls/50"
RUNS = f"/repos/frdminc/paseo/actions/runs?head_sha={HEAD}&per_page=100"
REVOKE = "/installation/token"


class GitHubFixture:
    def __init__(self):
        self.calls = []
        pr = {"number": 50, "base": {"repo": PASEO}, "head": {"repo": PASEO, "sha": HEAD}}
        self.responses = {
            MINT: [(201, {
                "token": "synthetic-installation-token",
                "repository_selection": "selected",
                "repositories": [deepcopy(PASEO)],
                "permissions": dict(READ),
                "expires_at": "2026-12-29T01:00:00Z",
            })],
            VISIBLE: [(200, {"total_count": 1, "repositories": [deepcopy(PASEO)]})],
            PERMISSIONS: [(200, {"enabled": True, "allowed_actions": "selected"})],
            PULL: [(200, deepcopy(pr)), (200, deepcopy(pr))],
            RUNS: [(200, {"total_count": 0, "workflow_runs": []})],
            REVOKE: [(204, None)],
        }

    def __call__(self, method, path, credential, payload):
        self.calls.append((method, path))
        if path == MINT:
            assert credential == "synthetic-app-jwt"
            assert payload == {"repository_ids": [1432178170], "permissions": READ}
        else:
            assert credential == "synthetic-installation-token"
            assert payload is None
        return self.responses[path].pop(0)

    def run(self, **kwargs):
        return probe.probe_paseo_pr50(
            self, app_jwt="synthetic-app-jwt", installation_id="123",
            expected_head=kwargs.get("head", HEAD), clock=lambda: NOW,
        )


def test_read_only_probe_checks_scope_and_pins_exact_head():
    api = GitHubFixture()
    assert api.run() == {
        "enabled": True, "allowed_actions": "selected", "sha_pinning_required": None,
        "head_sha": HEAD, "workflow_run_ids": [],
        "action_required_ids": [], "run_approval": "none_for_head",
    }
    assert api.calls == [("POST", MINT), ("GET", VISIBLE), ("GET", PERMISSIONS), ("GET", PULL),
                         ("GET", RUNS), ("GET", PULL), ("DELETE", REVOKE)]


@pytest.mark.parametrize("field,value", [
    ("permissions", {**READ, "actions": "write"}),
    ("permissions", {**READ, "organization_administration": "read"}),
    ("repository_selection", "all"),
    ("repositories", [PASEO, PASEO]),
    ("repositories", [{**PASEO, "id": float(PASEO["id"])}]),
    ("repositories", [{**PASEO, "owner": {"id": 10, "login": "frdminc"}}]),
    ("repositories", [{**PASEO, "owner": {"id": 317366463, "login": "pika"}}]),
    ("repositories", [{**PASEO, "full_name": "frdminc/other"}]),
    ("expires_at", "2026-12-29T01:00:00"),
    ("expires_at", "2026-12-29T00:00:30Z"),
    ("expires_at", "2026-12-29T02:00:00Z"),
    ("expires_at", "synthetic-installation-token"),
])
def test_rejected_grant_only_reaches_revocation(field, value):
    api = GitHubFixture()
    api.responses[MINT][0][1][field] = value
    with pytest.raises(probe.ProbeError, match=r"^github_[a-z_]+$") as failure:
        api.run()
    assert "synthetic" not in str(failure.value)
    assert api.calls == [("POST", MINT), ("DELETE", REVOKE)]


def test_broader_effective_list_never_queries_repo():
    api = GitHubFixture()
    api.responses[VISIBLE][0][1]["total_count"] = 2
    with pytest.raises(probe.ProbeError, match="github_effective_scope_unconfirmed"):
        api.run()
    assert api.calls == [("POST", MINT), ("GET", VISIBLE), ("DELETE", REVOKE)]


def test_moved_head_discards_result_and_revokes():
    api = GitHubFixture()
    api.responses[PULL][1][1]["head"]["sha"] = "0" * 40
    with pytest.raises(probe.ProbeError, match="github_pr_head_or_repo_changed"):
        api.run()
    assert api.calls[-1] == ("DELETE", REVOKE)


def test_lost_mint_and_revoke_fail_closed():
    api = GitHubFixture()
    api.responses[MINT] = []
    with pytest.raises(probe.IssuanceUncertain, match="github_mint_outcome_unknown"):
        api.run()
    assert api.calls == [("POST", MINT)]
    api = GitHubFixture()
    api.responses[REVOKE] = [(503, None)]
    with pytest.raises(probe.IssuanceUncertain, match="github_revoke_outcome_unknown"):
        api.run()


def test_rejects_malformed_head_before_mint():
    api = GitHubFixture()
    with pytest.raises(probe.ProbeError, match="invalid_probe_target"):
        api.run(head="abc&per_page=10")
    assert api.calls == []


def test_required_action_does_not_imply_permission_to_approve():
    api = GitHubFixture()
    run = {"head_sha": HEAD, "repository": PASEO, "id": 19, "conclusion": "action_required"}
    api.responses[RUNS] = [(200, {"total_count": 1, "workflow_runs": [run]})]
    result = api.run()
    assert result["run_approval"] == "unverified"
    assert result["action_required_ids"] == [19]
    assert api.calls[-1] == ("DELETE", REVOKE)


@pytest.mark.parametrize("change", [{"id": True}, {"head_sha": "0"*40}, {"repository": None}])
def test_wrong_run_identity_discards_receipt(change):
    api = GitHubFixture()
    run = {"head_sha": HEAD, "repository": PASEO, "id": 19, **change}
    api.responses[RUNS] = [(200, {"total_count": 1, "workflow_runs": [run]})]
    with pytest.raises(probe.ProbeError, match="github_unexpected_workflow_run"):
        api.run()
    assert api.calls[-1] == ("DELETE", REVOKE)


GRANT = seat.Assignment(24001, "b" * 32, 7, 317366463, 1432178170, "frdminc/paseo",
                        "inspect-ci", 50, HEAD, int(NOW) - 60, int(NOW) + 60)


def _inspect(api, registry, reserve=lambda grant: True, authorize=lambda: ("synthetic-app-jwt", "123")):
    return seat.inspect(None, generation=GRANT.generation, lookup=registry, reserve=reserve,
                        authorize_app=authorize, api=api, clock=lambda: NOW)


@pytest.mark.parametrize("changes", [
    None, {"uid": 24002}, {"generation": "d" * 32}, {"repo": "frdminc/pika"},
    {"repo": "Bcfg2/paseo"}, {"repo_id": 1}, {"owner_id": True}, {"operation": "dispatch"},
    {"operation": "update-settings"}, {"pull": 51}, {"ends": int(NOW)}, {"starts": int(NOW)+1},
])
def test_ineligible_assignment_never_signs(monkeypatch, changes):
    api = GitHubFixture()
    monkeypatch.setattr(seat, "_peer", lambda connection: (10, GRANT.uid))
    grant = None if changes is None else replace(GRANT, **changes)
    with pytest.raises(probe.ProbeError):
        _inspect(api, lambda pid, uid: grant, authorize=lambda: pytest.fail("unexpected signer"))
    assert not api.calls


def test_consumed_grant_cannot_be_reused(monkeypatch):
    monkeypatch.setattr(seat, "_peer", lambda connection: (10, GRANT.uid))
    unused = {GRANT}

    def consume(grant):
        if grant not in unused:
            return False
        unused.remove(grant)
        return True

    first, second = GitHubFixture(), GitHubFixture()
    assert _inspect(first, lambda pid, uid: GRANT, consume)["head_sha"] == HEAD
    with pytest.raises(probe.ProbeError, match="reservation_denied"):
        _inspect(second, lambda pid, uid: GRANT, consume)
    assert not second.calls


def test_withdrawn_assignment_still_revokes(monkeypatch):
    monkeypatch.setattr(seat, "_peer", lambda connection: (10, GRANT.uid))
    api = GitHubFixture()
    with pytest.raises(probe.ProbeError):
        _inspect(api, lambda pid, uid: GRANT if not api.calls else None)
    assert api.calls == [("POST", MINT), ("DELETE", REVOKE)]


@pytest.mark.skipif(sys.platform != "linux", reason="Linux credential passing")
def test_socket_rejects_brokers_own_identity():
    client, server = socket.socketpair()
    with client, server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        client.sendall(seat.REQUEST)
        client.shutdown(socket.SHUT_WR)
        with pytest.raises(probe.ProbeError, match="ineligible_principal"):
            seat._peer(server)
