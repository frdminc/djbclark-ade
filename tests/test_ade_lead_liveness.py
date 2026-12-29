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
    state, due, errors = scanner.scan(daemon, {}, {}, NOW)
    assert not due and not errors
    daemon.agent["updatedAt"] = "2026-12-29T11:23:00Z"
    next_scan = NOW + scanner.CONFIRM_AFTER
    state, due, errors = scanner.scan(daemon, {}, state, next_scan)
    assert not errors
    assert due == [{"repo": "example", "agent_id": AID, "quiet_seconds": int(next_scan - scanner.parse_ts(START))}]
    assert "never include this" not in repr(state)
    state[AID]["notified"] = True
    assert scanner.scan(daemon, {}, state, next_scan + scanner.CONFIRM_AFTER)[1] == []


def test_new_timeline_output_and_missed_scans_restart_confirmation():
    daemon = Daemon()
    state, _, _ = scanner.scan(daemon, {}, {}, NOW)
    assert not scanner.scan(daemon, {}, state, NOW + scanner.CONFIRM_WITHIN + 1)[1]
    daemon.timeline = page(daemon.agent, seq=5)
    assert not scanner.scan(daemon, {}, state, NOW + scanner.CONFIRM_AFTER)[1]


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
    assert scanner.observation(agent, page(snapshot(status="idle")), NOW) is None


def test_recorded_lead_without_a_label_is_covered():
    daemon = Daemon()
    daemon.agent["labels"] = {}
    assert scanner.scan(daemon, {}, {}, NOW)[0] == {}
    assert AID in scanner.scan(daemon, {AID: "example"}, {}, NOW)[0]
