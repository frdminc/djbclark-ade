"""A busy daemon's status readback without daemonVersion is unknown, not a version mismatch."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))

import ade_coord as coord  # noqa: E402
import ade_coord_handoff as handoff_mod  # noqa: E402

FULL = {"daemonVersion": "0.21.1", "serverId": "srv_test", "hostname": "h"}
# Shape a loaded 0.21.1 daemon returned on 2026-12-19: local fields plus a note, no daemonVersion.
TIMED_OUT = {"serverId": "srv_test", "hostname": "h",
             "note": "Status details unavailable (DAEMON_REQUEST_TIMEOUT): No response to daemon.get_status.request after 1500ms"}
NO_CONNECT = {"hostname": "h", "daemonVersion": None,
              "note": "Cannot connect to daemon at home /x: Connection timed out"}


def _runner(outputs):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        out = outputs[min(len(calls), len(outputs)) - 1]
        if isinstance(out, Exception):
            raise out
        return subprocess.CompletedProcess(argv, 0, stdout=out if isinstance(out, str) else json.dumps(out), stderr="")

    return run, calls


def test_retries_until_status_has_version():
    run, calls = _runner([TIMED_OUT, NO_CONNECT, FULL])
    sleeps = []
    status = handoff_mod._native_daemon_status(run=run, sleep=sleeps.append, backoff=1.0)
    assert status["daemonVersion"] == "0.21.1"
    assert len(calls) == 3
    assert calls[0] == ["paseo", "daemon", "status", "--json"]
    assert sleeps == [1.0, 2.0]


def test_incomplete_after_all_attempts_is_unavailable_not_mismatch():
    run, calls = _runner([TIMED_OUT])
    with pytest.raises(coord.CoordinationError, match="^DAEMON_STATUS_UNAVAILABLE$"):
        handoff_mod._native_daemon_status(run=run, sleep=lambda s: None, attempts=3)
    assert len(calls) == 3


def test_failed_and_unparsable_readbacks_are_retried():
    run, calls = _runner([subprocess.CalledProcessError(1, "paseo"), "not json", FULL])
    assert handoff_mod._native_daemon_status(run=run, sleep=lambda s: None)["serverId"] == "srv_test"
    assert len(calls) == 3


@pytest.mark.parametrize("live", [TIMED_OUT, NO_CONNECT, {"daemonVersion": "0.21.1"}, {"daemonVersion": "", "serverId": "s"}, None, []])
def test_live_status_helper_rejects_incomplete(live):
    with pytest.raises(coord.CoordinationError, match="^DAEMON_STATUS_UNAVAILABLE$"):
        handoff_mod._live_daemon_status(lambda *a: live)


def test_verify_close_contract_incomplete_status_is_not_mismatch(tmp_path):
    manifest = tmp_path / "manifest.json"
    contract = {"provider": "codex", "server": "srv_test", "daemon_version": "0.21.1", "verified": True}
    manifest.write_text(json.dumps({"retirement_contracts": [contract]}))
    cfg = {"generation_manifest": str(manifest)}
    prior = {"owner": {"server": "srv_test"}}
    with pytest.raises(coord.CoordinationError, match="^DAEMON_STATUS_UNAVAILABLE$"):
        handoff_mod._verify_close_contract(contract, cfg=cfg, prior=prior, native_call=lambda *a: TIMED_OUT)
    # A complete readback with another version is still a real mismatch.
    with pytest.raises(coord.CoordinationError, match="^RUNNING_DAEMON_CONTRACT_MISMATCH$"):
        handoff_mod._verify_close_contract(contract, cfg=cfg, prior=prior,
                                           native_call=lambda *a: {"daemonVersion": "0.22.0", "serverId": "srv_test"})
    # And the matching complete readback passes.
    handoff_mod._verify_close_contract(contract, cfg=cfg, prior=prior, native_call=lambda *a: FULL)


def test_native_routes_daemon_status_through_retrying_reader(monkeypatch):
    seen = []
    monkeypatch.setattr(handoff_mod, "_native_daemon_status", lambda: seen.append(1) or FULL)
    assert handoff_mod.native("daemon-status") == FULL
    assert seen == [1]
