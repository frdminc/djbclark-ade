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


def _sequence(outputs):
    """A native_call double answering daemon-status with each output in turn (last one repeats)."""
    calls = []

    def native_call(*args):
        calls.append(args)
        out = outputs[min(len(calls), len(outputs)) - 1]
        if isinstance(out, Exception):
            raise out
        return out

    return native_call, calls


def test_retries_until_status_has_version():
    native_call, calls = _sequence([TIMED_OUT, NO_CONNECT, FULL])
    sleeps = []
    status = handoff_mod._live_daemon_status(native_call, sleep=sleeps.append, backoff=1.0)
    assert status["daemonVersion"] == "0.21.1"
    assert calls == [("daemon-status",)] * 3
    assert sleeps == [1.0, 2.0]


def test_incomplete_after_all_attempts_is_unavailable_not_mismatch():
    native_call, calls = _sequence([TIMED_OUT])
    sleeps = []
    with pytest.raises(coord.CoordinationError, match="^DAEMON_STATUS_UNAVAILABLE$"):
        handoff_mod._live_daemon_status(native_call, sleep=sleeps.append)
    assert len(calls) == handoff_mod.DAEMON_STATUS_ATTEMPTS
    # No sleep after the last attempt: the bounded wait is backoff * (1 + 2).
    assert sleeps == [handoff_mod.DAEMON_STATUS_BACKOFF_S, 2 * handoff_mod.DAEMON_STATUS_BACKOFF_S]


def test_raising_native_call_counts_as_one_incomplete_read():
    # The self-session bridge turns a failed `paseo daemon status` into CoordinationError.
    native_call, calls = _sequence([coord.CoordinationError("daemon status failed"), FULL])
    assert handoff_mod._live_daemon_status(native_call, sleep=lambda s: None)["serverId"] == "srv_test"
    assert len(calls) == 2


@pytest.mark.parametrize("live", [TIMED_OUT, NO_CONNECT, {"daemonVersion": "0.21.1"}, {"daemonVersion": "", "serverId": "s"}, None, []])
def test_live_status_helper_rejects_incomplete(live):
    with pytest.raises(coord.CoordinationError, match="^DAEMON_STATUS_UNAVAILABLE$"):
        handoff_mod._live_daemon_status(lambda *a: live, sleep=lambda s: None)


def test_single_read_failed_or_unparsable_is_none():
    def run_fail(argv, **kwargs):
        raise subprocess.CalledProcessError(1, "paseo")

    def run_garbage(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout="not json", stderr="")

    seen = []

    def run_ok(argv, **kwargs):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(FULL), stderr="")

    assert handoff_mod._native_daemon_status_once(run=run_fail) is None
    assert handoff_mod._native_daemon_status_once(run=run_garbage) is None
    assert handoff_mod._native_daemon_status_once(run=run_ok) == FULL
    assert seen == [["paseo", "daemon", "status", "--json"]]


def test_native_daemon_status_is_one_read(monkeypatch):
    seen = []
    monkeypatch.setattr(handoff_mod, "_native_daemon_status_once", lambda: seen.append(1) or FULL)
    assert handoff_mod.native("daemon-status") == FULL
    assert seen == [1]


def test_verify_close_contract_incomplete_status_is_not_mismatch(tmp_path, monkeypatch):
    monkeypatch.setattr(handoff_mod.time, "sleep", lambda s: None)
    manifest = tmp_path / "manifest.json"
    contract = {"provider": "codex", "server": "srv_test", "daemon_version": "0.21.1", "verified": True}
    manifest.write_text(json.dumps({"retirement_contracts": [contract]}))
    cfg = {"generation_manifest": str(manifest)}
    prior = {"owner": {"server": "srv_test"}}
    with pytest.raises(coord.CoordinationError, match="^DAEMON_STATUS_UNAVAILABLE$"):
        handoff_mod._verify_close_contract(contract, cfg=cfg, prior=prior, native_call=lambda *a: TIMED_OUT)
    # A busy first read followed by a complete one passes through the injected native_call
    # (the self-session finish path injects its own bridge, so the retry must live here).
    native_call, calls = _sequence([TIMED_OUT, FULL])
    handoff_mod._verify_close_contract(contract, cfg=cfg, prior=prior, native_call=native_call)
    assert len(calls) == 2
    # A complete readback with another version is still a real mismatch.
    with pytest.raises(coord.CoordinationError, match="^RUNNING_DAEMON_CONTRACT_MISMATCH$"):
        handoff_mod._verify_close_contract(contract, cfg=cfg, prior=prior,
                                           native_call=lambda *a: {"daemonVersion": "0.22.0", "serverId": "srv_test"})
    # And the matching complete readback passes.
    handoff_mod._verify_close_contract(contract, cfg=cfg, prior=prior, native_call=lambda *a: FULL)
