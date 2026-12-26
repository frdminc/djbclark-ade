"""A busy daemon's status readback without daemonVersion is unknown, not a version mismatch.

unittest only (no pytest import): the NATS conformance workflows run `unittest discover`.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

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
CONTRACT = {"provider": "codex", "server": "srv_test", "daemon_version": "0.21.1", "verified": True}
PRIOR = {"owner": {"server": "srv_test"}}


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


class LiveDaemonStatusTest(unittest.TestCase):
    def assertCode(self, code, fn, *args, **kwargs):
        with self.assertRaises(coord.CoordinationError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(str(ctx.exception), code)

    def test_retries_until_status_has_version(self):
        native_call, calls = _sequence([TIMED_OUT, NO_CONNECT, FULL])
        sleeps = []
        status = handoff_mod._live_daemon_status(native_call, sleep=sleeps.append, backoff=1.0)
        self.assertEqual(status["daemonVersion"], "0.21.1")
        self.assertEqual(calls, [("daemon-status",)] * 3)
        self.assertEqual(sleeps, [1.0, 2.0])

    def test_incomplete_after_all_attempts_is_unavailable_not_mismatch(self):
        native_call, calls = _sequence([TIMED_OUT])
        sleeps = []
        self.assertCode("DAEMON_STATUS_UNAVAILABLE", handoff_mod._live_daemon_status, native_call, sleep=sleeps.append)
        self.assertEqual(len(calls), handoff_mod.DAEMON_STATUS_ATTEMPTS)
        # No sleep after the last attempt: the bounded wait is backoff * (1 + 2).
        self.assertEqual(sleeps, [handoff_mod.DAEMON_STATUS_BACKOFF_S, 2 * handoff_mod.DAEMON_STATUS_BACKOFF_S])

    def test_default_sleep_is_looked_up_at_call_time(self):
        native_call, _calls = _sequence([TIMED_OUT, FULL])
        slept = []
        with patch.object(handoff_mod.time, "sleep", slept.append):
            handoff_mod._live_daemon_status(native_call)
        self.assertEqual(slept, [handoff_mod.DAEMON_STATUS_BACKOFF_S])

    def test_raising_native_call_counts_as_one_incomplete_read(self):
        # The self-session bridge turns a failed `paseo daemon status` into CoordinationError.
        native_call, calls = _sequence([coord.CoordinationError("daemon status failed"), FULL])
        self.assertEqual(handoff_mod._live_daemon_status(native_call, sleep=lambda s: None)["serverId"], "srv_test")
        self.assertEqual(len(calls), 2)

    def test_live_status_helper_rejects_incomplete(self):
        for live in (TIMED_OUT, NO_CONNECT, {"daemonVersion": "0.21.1"}, {"daemonVersion": "", "serverId": "s"}, None, []):
            with self.subTest(live=live):
                self.assertCode("DAEMON_STATUS_UNAVAILABLE", handoff_mod._live_daemon_status,
                                lambda *a, live=live: live, sleep=lambda s: None)


class NativeDaemonStatusTest(unittest.TestCase):
    def test_single_read_failed_or_unparsable_is_none(self):
        def run_fail(argv, **kwargs):
            raise subprocess.CalledProcessError(1, "paseo")

        def run_garbage(argv, **kwargs):
            return subprocess.CompletedProcess(argv, 0, stdout="not json", stderr="")

        seen = []

        def run_ok(argv, **kwargs):
            seen.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(FULL), stderr="")

        self.assertIsNone(handoff_mod._native_daemon_status_once(run=run_fail))
        self.assertIsNone(handoff_mod._native_daemon_status_once(run=run_garbage))
        self.assertEqual(handoff_mod._native_daemon_status_once(run=run_ok), FULL)
        self.assertEqual(seen, [["paseo", "daemon", "status", "--json"]])

    def test_native_daemon_status_is_one_read(self):
        seen = []
        with patch.object(handoff_mod, "_native_daemon_status_once", lambda: seen.append(1) or FULL):
            self.assertEqual(handoff_mod.native("daemon-status"), FULL)
        self.assertEqual(seen, [1])


class VerifyCloseContractTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        manifest = Path(self._tmp.name) / "manifest.json"
        manifest.write_text(json.dumps({"retirement_contracts": [CONTRACT]}))
        self.cfg = {"generation_manifest": str(manifest)}
        sleep_patch = patch.object(handoff_mod.time, "sleep", lambda s: None)
        sleep_patch.start()
        self.addCleanup(sleep_patch.stop)

    def verify(self, native_call, **kwargs):
        return handoff_mod._verify_close_contract(CONTRACT, cfg=self.cfg, prior=PRIOR, native_call=native_call, **kwargs)

    def assertCode(self, code, native_call, **kwargs):
        with self.assertRaises(coord.CoordinationError) as ctx:
            self.verify(native_call, **kwargs)
        self.assertEqual(str(ctx.exception), code)

    def test_incomplete_status_is_unavailable_not_mismatch(self):
        self.assertCode("DAEMON_STATUS_UNAVAILABLE", lambda *a: TIMED_OUT)

    def test_busy_then_complete_passes_through_injected_native_call(self):
        # The self-session finish path injects its own bridge, so the retry must live here.
        native_call, calls = _sequence([TIMED_OUT, FULL])
        self.verify(native_call)
        self.assertEqual(len(calls), 2)

    def assertMismatch(self, native_call, *, provider, daemon_version, server, **kwargs):
        with self.assertRaises(coord.CoordinationError) as ctx:
            self.verify(native_call, **kwargs)
        err = ctx.exception
        self.assertEqual(getattr(err, "code", None), "RUNNING_DAEMON_CONTRACT_MISMATCH")
        message = str(err)
        self.assertIn("RUNNING_DAEMON_CONTRACT_MISMATCH", message)
        for token in (provider, daemon_version, server):
            self.assertIn(token, message)
        self.assertEqual(err.missing, {"provider": provider, "daemon_version": daemon_version, "server": server})

    def test_complete_other_version_is_still_mismatch(self):
        self.assertMismatch(
            lambda *a: {"daemonVersion": "0.22.0", "serverId": "srv_test"},
            provider="codex", daemon_version="0.22.0", server="srv_test",
        )

    def test_matching_complete_readback_passes(self):
        self.verify(lambda *a: FULL)

    def test_passed_live_status_is_not_read_again(self):
        # recover() selects the contract from one read and verifies against that same read.
        native_call, calls = _sequence([TIMED_OUT])
        self.verify(native_call, live=FULL)
        self.assertEqual(calls, [])
        self.assertMismatch(
            native_call,
            provider="codex", daemon_version="0.22.0", server="srv_test",
            live={"daemonVersion": "0.22.0", "serverId": "srv_test"},
        )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
