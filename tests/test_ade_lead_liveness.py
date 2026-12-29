"""Verify lead liveness observations without fetching provider history."""
from __future__ import annotations

import runpy
import sys
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

BIN = Path(__file__).resolve().parents[1] / "bin"
sys.path.insert(0, str(BIN))
scanner = SimpleNamespace(**runpy.run_path(str(BIN / "ade-lead-liveness")))
AID = "7c5e1d68-ec1a-4bdb-98ac-ca67cb989ffd"
START = "2026-12-29T11:00:00Z"
NOW = scanner.parse_ts(START) + scanner.LONG_TURN_AFTER + 10


def snapshot(**changes):
    return {
        "id": AID, "archivedAt": None, "status": "running", "pendingPermissions": [],
        "activeTurn": {"turnId": "acp:current", "startedAt": START},
        "labels": {"ade.box": "LEAD", "ade.repo": "example"}, **changes,
    }


class Daemon:
    def __init__(self):
        self.server_info = {"features": {"queueReadinessApi": True}}
        self.agent = snapshot()
        self.queue = {"isRunning": True, "isCompacting": False, "pendingPermissionsCount": 0, "turnStartedAt": START}

    def fetch_agents(self, *, include_background):
        assert include_background
        return [self.agent]

    def queue_readiness(self, agent_id):
        assert agent_id == AID
        return self.queue

    def scan(self, prior=None, now=NOW, *, records=None, clock=None):
        return scanner.scan(self, records or {}, prior or {}, clock or (lambda: now))


def test_confirmed_running_turn_ignores_metadata_and_notifies_once():
    daemon = Daemon()
    state, due, errors = daemon.scan()
    assert not due and not errors
    daemon.agent["updatedAt"] = "2026-12-29T11:23:00Z"
    next_scan = NOW + scanner.CONFIRM_AFTER
    state, due, errors = daemon.scan(state, next_scan)
    assert not errors
    assert due == [{"repo": "example", "agent_id": AID, "running_seconds": int(next_scan - scanner.parse_ts(START))}]
    state[AID]["accepted"] = state[AID]["fingerprint"]
    assert daemon.scan(state, next_scan + scanner.CONFIRM_AFTER)[1] == []


@pytest.mark.parametrize("changes", [
    {"status": "idle"}, {"archivedAt": START}, {"pendingPermissions": [{"id": "approval"}]},
    {"activeTurn": None}, {"pendingPermissions": None}, {"waitingOn": 1},
])
def test_idle_archived_or_intentionally_waiting_lead_does_not_confirm(changes):
    daemon = Daemon()
    daemon.agent.update(changes)
    assert daemon.scan() == ({}, [], 0)


@pytest.mark.parametrize("changes", [
    {"isCompacting": True}, {"isRunning": False}, {"pendingPermissionsCount": 1},
    {"turnStartedAt": "2026-12-29T11:03:00Z"},
])
def test_queue_readiness_confirms_same_running_turn_without_waits(changes):
    daemon = Daemon()
    daemon.queue.update(changes)
    assert daemon.scan() == ({}, [], 0)


def test_legacy_daemon_does_not_attempt_queue_read(monkeypatch):
    daemon = Daemon()
    daemon.server_info = {"features": {}}

    def unsafe(*args, **kwargs):
        pytest.fail("the legacy daemon must not be queried")

    monkeypatch.setattr(daemon, "fetch_agents", unsafe)
    monkeypatch.setattr(daemon, "queue_readiness", unsafe)
    assert daemon.scan() == ({}, [], 0)


def test_clock_regression_and_sample_time():
    daemon = Daemon()
    first_times = iter([NOW, NOW + 100])
    state, _, _ = daemon.scan(clock=lambda: next(first_times))
    assert state[AID]["measured_at"] == NOW + 100
    assert not daemon.scan(state, NOW + scanner.CONFIRM_AFTER)[1]
    assert not daemon.scan(state, NOW + 100 + scanner.CONFIRM_WITHIN + 1)[1]
    state, due, _ = daemon.scan(state, NOW - 1)
    assert not due
    assert state[AID]["measured_at"] == NOW - 1
    assert daemon.scan(state, NOW - 1 + scanner.CONFIRM_AFTER)[1]


def test_permission_wait_preserves_accepted_episode_receipt():
    daemon = Daemon()
    state, _, _ = daemon.scan()
    state[AID]["accepted"] = state[AID]["fingerprint"]
    daemon.agent["pendingPermissions"] = [{"id": "approval"}]
    state, _, _ = daemon.scan(state, NOW + scanner.CONFIRM_AFTER)
    assert list(state[AID]) == ["accepted"]
    daemon.agent["pendingPermissions"] = []
    state, due, _ = daemon.scan(state, NOW + 2 * scanner.CONFIRM_AFTER)
    assert not due
    assert state[AID]["accepted"] == state[AID]["fingerprint"]


def test_recorded_lead_without_a_label_is_covered():
    daemon = Daemon()
    daemon.agent["labels"] = {}
    assert not daemon.scan()[0]
    assert AID in daemon.scan(records={AID: "example"})[0]


@pytest.mark.parametrize("role_labels", [
    {"ade.role": "lead-secretspec-all"},
    {"ade.coord.role": "lead_secretspec-all"},
])
def test_role_label_covers_legacy_and_enrolled_leads(role_labels):
    daemon = Daemon()
    daemon.agent["labels"] = role_labels
    assert AID in daemon.scan()[0]
    daemon.agent["labels"] = {**role_labels, "ade.box": "WORKER"}
    assert not daemon.scan()[0]


@pytest.mark.parametrize("status", ["closed", "error", "unknown"])
def test_terminal_watcher_status_uses_hermes(monkeypatch, status):
    scope = scanner.notify.__globals__
    watch_session = SimpleNamespace(
        server_info={"serverId": "srv_test", "features": {"nonAgentMessageQueueArchiveGuard": True, "systemMessageOrigin": True}},
        fetch_agent=lambda _: snapshot(status=status),
    )
    calls = []

    def run(argv, timeout):
        calls.append(argv)
        return 0, "", ""

    monkeypatch.setitem(scope, "real_run", run)
    monkeypatch.setitem(scope["watcher"].__globals__, "read_config",
                        lambda _: {"channel": "paseo", "target": AID, "server_id": "srv_test"})
    monkeypatch.setitem(scope["watcher"].__globals__, "local_system_queue_admitted", lambda *_: True)
    monkeypatch.setitem(scope, "PaseoClient", lambda **_: SimpleNamespace(websocket=lambda: nullcontext(watch_session)))
    assert scanner.notify([{"repo": "example", "agent_id": AID, "running_seconds": 1800}]) == "hermes-ping"
    assert [argv[0] for argv in calls] == ["hermes-ping"]


def test_readiness_uses_the_same_websocket_and_requests_no_subscription(monkeypatch):
    from ade_paseo_client import WsClient

    client = WsClient("ws://127.0.0.1:7263/ws")

    def rpc(message, *, expected_type):
        assert message == {"type": "agent.queue.sync.request", "args": {"agentId": AID}}
        assert expected_type == "agent.queue.sync.response"
        return {
            "sync": {"mode": "snapshot"},
            "snapshot": {"meta": {"held": False, "readiness": {"isRunning": True}}},
        }, []

    monkeypatch.setattr(client, "rpc", rpc)
    assert client.queue_readiness(AID) == {"isRunning": True}
