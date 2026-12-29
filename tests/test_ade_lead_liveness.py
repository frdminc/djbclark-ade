"""The watcher must have positive turn evidence before escalating a project lead."""
from __future__ import annotations

import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

BIN = Path(__file__).resolve().parents[1] / "bin"
sys.path.insert(0, str(BIN))
scanner = SimpleNamespace(**runpy.run_path(str(BIN / "ade-lead-liveness")))
AID = "7c5e1d68-ec1a-4bdb-98ac-ca67cb989ffd"
START = "2026-12-29T11:00:00Z"
NOW = scanner.parse_ts(START) + scanner.QUIET_FOR + 10


def snapshot(**changes):
    return {
        "id": AID, "archivedAt": None, "status": "running", "pendingPermissions": [],
        "activeTurn": {"turnId": "acp:current", "startedAt": START},
        "labels": {"ade.box": "LEAD", "ade.repo": "example"}, **changes,
    }


def page(agent, item=None, seq=4, **changes):
    return {
        "agent": agent, "agentId": AID, "epoch": "epoch-1", "hasOlder": False,
        "entries": [{"turnId": "acp:current", "timestamp": START, "seqEnd": seq,
                     "item": item or {"type": "reasoning", "text": "never include this"}}],
        **changes,
    }


class Daemon:
    def __init__(self):
        self.server_info = {"features": {"providerSwitching": True}}
        self.agent = snapshot()
        self.timeline = page(self.agent)

    def fetch_agents(self, *, include_background):
        assert include_background
        return [self.agent]

    def fetch_agent_timeline(self, agent_id, *, limit, max_bytes):
        assert agent_id == AID
        assert limit == 32 and max_bytes == 512 * 1024
        return self.timeline


def test_repeated_timeline_samples_ignore_metadata_bumps():
    daemon = Daemon()
    state, due, errors = scanner.scan(daemon, {}, {}, lambda: NOW)
    assert not due and not errors
    daemon.agent["updatedAt"] = "2026-12-29T11:23:00Z"
    next_scan = NOW + scanner.CONFIRM_AFTER
    state, due, errors = scanner.scan(daemon, {}, state, lambda: next_scan)
    assert not errors
    assert due == [{"repo": "example", "agent_id": AID, "quiet_seconds": int(next_scan - scanner.parse_ts(START))}]
    assert "never include this" not in repr(state)
    state[AID]["accepted"] = state[AID]["fingerprint"]
    assert scanner.scan(daemon, {}, state, lambda: next_scan + scanner.CONFIRM_AFTER)[1] == []


def test_new_timeline_output_and_missed_scans_restart_confirmation():
    daemon = Daemon()
    state, _, _ = scanner.scan(daemon, {}, {}, lambda: NOW)
    assert not scanner.scan(daemon, {}, state, lambda: NOW + scanner.CONFIRM_WITHIN + 1)[1]
    daemon.timeline = page(daemon.agent, seq=5)
    assert not scanner.scan(daemon, {}, state, lambda: NOW + scanner.CONFIRM_AFTER)[1]


@pytest.mark.parametrize("changes", [
    {"status": "idle"}, {"archivedAt": START}, {"pendingPermissions": [{"id": "approval"}]},
    {"activeTurn": None}, {"pendingPermissions": None},
])
def test_idle_archived_or_card_waiting_lead_does_not_confirm(changes):
    agent = snapshot(**changes)
    assert scanner.observation(agent, page(agent), NOW) is None


def test_running_tools_compaction_and_unverified_tails_do_not_confirm():
    agent = snapshot()
    assert scanner.observation(agent, page(agent, {"type": "tool_call", "status": "running"}), NOW) is None
    assert scanner.observation(agent, page(agent, {"type": "compaction", "status": "loading"}), NOW) is None
    assert scanner.observation(agent, page(agent, gap=True), NOW) is None
    assert scanner.observation(agent, page(agent, entries=[], hasOlder=True), NOW) is None
    untagged = page(agent)
    del untagged["entries"][0]["turnId"]
    assert scanner.observation(agent, untagged, NOW) is None
    assert scanner.observation(agent, page(snapshot(status="idle")), NOW) is None


def test_recorded_lead_without_a_label_is_covered():
    daemon = Daemon()
    daemon.agent["labels"] = {}
    assert scanner.scan(daemon, {}, {}, lambda: NOW)[0] == {}
    assert AID in scanner.scan(daemon, {AID: "example"}, {}, lambda: NOW)[0]


def test_legacy_daemon_does_not_read_agents_or_timelines(monkeypatch):
    daemon = Daemon()
    daemon.server_info = {"features": {}}

    def unsafe(*args, **kwargs):
        pytest.fail("the legacy daemon must not be queried")

    monkeypatch.setattr(daemon, "fetch_agents", unsafe)
    monkeypatch.setattr(daemon, "fetch_agent_timeline", unsafe)
    assert scanner.scan(daemon, {}, {}, lambda: NOW) == ({}, [], 0)


def test_partial_tail_with_current_turn_progress_cannot_confirm():
    agent = snapshot()
    assert scanner.observation(agent, page(agent, hasOlder=True), NOW) is None


def test_clock_regression_and_sample_time():
    daemon = Daemon()
    first_times = iter([NOW, NOW + 100])
    state, _, _ = scanner.scan(daemon, {}, {}, lambda: next(first_times))
    assert state[AID]["measured_at"] == NOW + 100
    _, due, _ = scanner.scan(daemon, {}, state, lambda: NOW + scanner.CONFIRM_AFTER)
    assert due == []
    state, due, _ = scanner.scan(daemon, {}, state, lambda: NOW - 1)
    assert due == []
    assert state[AID]["measured_at"] == NOW - 1
    assert scanner.scan(daemon, {}, state, lambda: NOW - 1 + scanner.CONFIRM_AFTER)[1]


def test_permission_wait_preserves_accepted_episode_receipt():
    daemon = Daemon()
    state, _, _ = scanner.scan(daemon, {}, {}, lambda: NOW)
    state[AID]["accepted"] = state[AID]["fingerprint"]
    daemon.agent["pendingPermissions"] = [{"id": "approval"}]
    state, _, _ = scanner.scan(daemon, {}, state, lambda: NOW + scanner.CONFIRM_AFTER)
    assert list(state[AID]) == ["accepted"]
    daemon.agent["pendingPermissions"] = []
    state, due, _ = scanner.scan(daemon, {}, state, lambda: NOW + 2 * scanner.CONFIRM_AFTER)
    assert not due
    assert state[AID]["accepted"] == state[AID]["fingerprint"]


@pytest.mark.parametrize("status", ["closed", "error", "unknown"])
def test_terminal_watcher_status_uses_hermes(monkeypatch, status):
    scope = scanner.notify.__globals__
    calls = []

    def run(argv, timeout, env=None):
        calls.append(argv)
        if argv[0] == "hermes-ping":
            return 0, "", ""
        import json
        return 0, json.dumps({"Id": AID, "Archived": False, "Status": status}), ""

    monkeypatch.setitem(scope, "real_run", run)
    monkeypatch.setitem(scope, "watcher_target", lambda *_: (AID, []))
    monkeypatch.setitem(scope, "guard_usable", lambda *_: True)
    assert scanner.notify([{"repo": "example", "agent_id": AID, "quiet_seconds": 1800}]) == "hermes-ping"
    assert [argv[0] for argv in calls] == ["paseo", "hermes-ping"]
