"""Synthetic native wake transport; real broker fencing is covered in Node CI."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"bin"))
from ade_coord import CoordinationError
from ade_coord_wake import wake,reconcile,status,blockers
import ade_coord_wake as wake_mod
import sqlite3
import stat
import subprocess

class WakeTests(unittest.TestCase):
    def setUp(self):
        # `reconcile` refuses a caller whose PASEO_AGENT_ID is not the role owner. Every Paseo agent session exports one,
        # CI none (issue 1163): drop it, so the result never depends on who runs the suite. The owner check has its own test.
        env=mock.patch.dict(os.environ);env.start();self.addCleanup(env.stop)
        os.environ.pop("PASEO_AGENT_ID",None)

    def fixture(self,root):
        cfg={"generation":"g","state_dir":str(root),"identity":{"host":"h","server":"s"},"roles":{"r":{"wake":True}}}
        state={"role":{"revision":1,"record":{"role_id":"r","generation":"g","state":"active","owner":{"host":"h","server":"s","agent":"a"},"ownership_epoch":1}},"pending":[{"revision":10,"record":{"report":{"message_id":"one"}}}],"ops":{},"mode":"busy","calls":0,"delivered":0,"gets":0}
        def protocol(command,request,**kwargs):
            if command=="role get":
                state["gets"]+=1
                return copy.deepcopy(state["role"])
            if command=="inbox list":return copy.deepcopy(state["pending"])
            if command=="shared-operation inspect":return copy.deepcopy(state["ops"].get(request["id"]))
            if command=="shared-operation intent":
                state["ops"][request["id"]]={"revision":20,"record":{"state":"UNKNOWN","intent":request["intent"]}};return state["ops"][request["id"]]
            if command=="shared-operation reconcile":
                row=state["ops"][request["id"]];row["record"].update(state=request["state"],resolution={"result":request["result"],"evidence":request["evidence"]});return row
            raise AssertionError(command)
        def native(argv):
            if argv[:2]==["daemon","status"]:return {"serverId":"wrong" if state["mode"]=="wrong-server" else "s"}
            if argv[:2]==["agent","inspect"]:return {"Id":state["role"]["record"]["owner"]["agent"],"Archived":state["mode"]=="archived","Status":"running" if state["mode"]=="busy" else "idle","PendingPermissions":[]}
            if argv[0]=="send":
                state["calls"]+=1
                if state["mode"]=="unknown":raise CoordinationError("UNKNOWN")
                state["delivered"]+=1;return {"status":"queued"}
            raise AssertionError(argv)
        return cfg,state,protocol,native

    def test_busy_delays_restart_coalesces_deletions_do_not_wake_and_epoch_resets(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp))
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"deferred-busy")
            state["mode"]="idle";self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"accepted")
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"coalesced");self.assertEqual(state["calls"],1)
            state["pending"]=[{"revision":9,"record":{"report":{"message_id":"older"}}}]
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"coalesced")
            state["role"]["record"]["ownership_epoch"]=2;state["role"]["record"]["owner"]["agent"]="b"
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"accepted");self.assertEqual(state["calls"],2)
            state["pending"]=[{"revision":11,"record":{"report":{"message_id":"new"}}}]
            state["mode"]="archived";self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"refused-target")
            state["mode"]="wrong-server";self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"refused-daemon");self.assertEqual(state["calls"],2)

    def test_unknown_does_not_retry_and_blocks_handoff_until_endpoint_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="unknown"
            result=wake(cfg,"r",protocol=protocol,native_call=native);self.assertEqual(result["status"],"unknown-no-retry")
            self.assertEqual(blockers(cfg,"r",1),[result["wake_id"]]);state["mode"]="idle"
            self.assertEqual(wake(cfg,"r",protocol=protocol,native_call=native)["status"],"coalesced");self.assertEqual(state["calls"],1)
            reconcile(cfg,{"wake_id":result["wake_id"],"state":"SUCCEEDED","result":{"native_status":"queued"},"evidence":{"endpoint":"confirmed enqueue"}},protocol=protocol)
            self.assertEqual(blockers(cfg,"r",1),[])
            with self.assertRaises(CoordinationError):reconcile(cfg,{"wake_id":result["wake_id"],"state":"NOT_APPLIED","evidence":{"endpoint":"contradiction"}},protocol=protocol)
            self.assertEqual(state["calls"],1)

    def test_explicit_not_applied_rearm_preserves_history_and_one_actual_notification(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="unknown"
            first=wake(cfg,"r",protocol=protocol,native_call=native)
            reconcile(cfg,{"wake_id":first["wake_id"],"state":"NOT_APPLIED","result":None,"evidence":{"endpoint":"verified no enqueue"},"rearm":True},protocol=protocol)
            state["mode"]="idle";second=wake(cfg,"r",protocol=protocol,native_call=native)
            self.assertNotEqual(first["wake_id"],second["wake_id"]);self.assertEqual(state["delivered"],1);self.assertEqual(len(status(cfg,"r")),2)

    def test_reconcile_inside_an_agent_session_requires_the_current_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="unknown"
            first=wake(cfg,"r",protocol=protocol,native_call=native)
            request={"wake_id":first["wake_id"],"state":"SUCCEEDED","result":{"native_status":"queued"},"evidence":{"endpoint":"confirmed enqueue"}}
            os.environ["PASEO_AGENT_ID"]="someone-else"
            with self.assertRaisesRegex(CoordinationError,"CURRENT_WAKE_RECONCILIATION_OWNER_REQUIRED"):reconcile(cfg,request,protocol=protocol)
            self.assertEqual(blockers(cfg,"r",1),[first["wake_id"]])
            os.environ["PASEO_AGENT_ID"]=state["role"]["record"]["owner"]["agent"]
            reconcile(cfg,request,protocol=protocol);self.assertEqual(blockers(cfg,"r",1),[])

    def test_replaced_owner_before_send_is_fenced_without_notification(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg,state,protocol,native=self.fixture(Path(tmp));state["mode"]="idle"
            def replaced(command,request,**kwargs):
                if command=="role get" and state["gets"]==1:
                    state["role"]["revision"]=2;state["role"]["record"]["ownership_epoch"]=2;state["role"]["record"]["owner"]["agent"]="b"
                return protocol(command,request,**kwargs)
            self.assertEqual(wake(cfg,"r",protocol=replaced,native_call=native)["status"],"refused-replaced");self.assertEqual(state["calls"],0)

class WakeHardeningTests(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PASEO_AGENT_ID", None)
        os.environ.pop("ADE_PASEO_BIN", None)

    def _fixture(self, root):
        return WakeTests().fixture(root)

    def test_native_validates_bin_argv_stdio_encoding_size_and_strict_json(self):
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["kwargs"] = kwargs
            return subprocess.CompletedProcess(cmd, 0, stdout='{"ok": true}', stderr="")

        with mock.patch.dict(os.environ, {"ADE_PASEO_BIN": "custom-paseo"}), mock.patch.object(
            wake_mod.subprocess, "run", side_effect=fake_run
        ):
            self.assertEqual(wake_mod.native(["daemon", "status", "--json"]), {"ok": True})
        self.assertEqual(seen["cmd"], ["custom-paseo", "daemon", "status", "--json"])
        self.assertIs(seen["kwargs"]["stdin"], subprocess.DEVNULL)
        self.assertEqual(seen["kwargs"]["encoding"], "utf-8")
        self.assertEqual(seen["kwargs"]["errors"], "replace")
        self.assertIs(seen["kwargs"]["check"], False)

        # Exit code 5 with valid dict JSON remains accepted
        with mock.patch.object(
            wake_mod.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["paseo"], 5, stdout='{"status": "queued"}', stderr=""),
        ):
            self.assertEqual(wake_mod.native(["send"]), {"status": "queued"})

        for bad_bin in ("-flag", " -flag", "paseo\n", "paseo\x00", "paseo\x7f", "paseo\x85", "   "):
            with self.subTest(bad_bin=bad_bin), mock.patch.object(
                wake_mod.os, "environ", {"ADE_PASEO_BIN": bad_bin}
            ), mock.patch.object(wake_mod.subprocess, "run") as mock_run:
                with self.assertRaisesRegex(CoordinationError, "WAKE_NATIVE_OUTCOME_UNKNOWN"):
                    wake_mod.native(["daemon", "status"])
                mock_run.assert_not_called()

        with mock.patch.object(wake_mod.subprocess, "run") as mock_run:
            for bad_argv in (["ok", "bad\x00arg"], "daemon status", [123]):
                with self.subTest(bad_argv=bad_argv), self.assertRaisesRegex(
                    CoordinationError, "WAKE_NATIVE_OUTCOME_UNKNOWN"
                ):
                    wake_mod.native(bad_argv)
            mock_run.assert_not_called()

        bad_outputs = [
            "x" * (wake_mod._MAX_NATIVE_STDOUT_BYTES + 1),
            '{"a": 1, "a": 2}',
            '{"a": NaN}',
            '{"a": 1e999}',
            '{"a": -1e999}',
            '["not", "a", "dict"]',
            "123",
            "null",
        ]
        for stdout in bad_outputs:
            with self.subTest(stdout_len=len(stdout), prefix=stdout[:20]), mock.patch.object(
                wake_mod.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["paseo"], 0, stdout=stdout, stderr=""),
            ):
                with self.assertRaisesRegex(CoordinationError, "WAKE_NATIVE_OUTCOME_UNKNOWN"):
                    wake_mod.native(["daemon", "status"])

        for raw in ('{"a": 1e999}', '{"a": -1e999}', '{"a": Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                wake_mod._loads_strict(raw)
        self.assertEqual(wake_mod._loads_strict('{"a": 1.5, "b": 1e-999}'), {"a": 1.5, "b": 0.0})

        for bad_rc in (1, False):
            with self.subTest(bad_rc=bad_rc), mock.patch.object(
                wake_mod.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["paseo"], bad_rc, stdout='{"ok": true}', stderr=""),
            ):
                with self.assertRaisesRegex(CoordinationError, "WAKE_NATIVE_OUTCOME_UNKNOWN"):
                    wake_mod.native(["daemon", "status"])

    def test_database_refuses_symlinks_fifo_bad_state_dir_and_enforces_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Enforces 0o600 even on pre-existing permissive database file
            perm_dir = root / "perm"
            perm_dir.mkdir(mode=0o700)
            db_path = perm_dir / "wakes.sqlite"
            db_path.write_bytes(b"")
            os.chmod(db_path, 0o644)
            db = wake_mod.database({"state_dir": str(perm_dir)})
            db.close()
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)

            # Refuses symlinked wakes.sqlite
            sym_dir = root / "sym_db"
            sym_dir.mkdir(mode=0o700)
            target = root / "real.sqlite"
            target.write_bytes(b"")
            (sym_dir / "wakes.sqlite").symlink_to(target)
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_DB_PATH"):
                wake_mod.database({"state_dir": str(sym_dir)})

            # Refuses symlinked sidecars -wal and -shm
            for sidecar in ("wakes.sqlite-wal", "wakes.sqlite-shm"):
                sdir = root / f"sym_{sidecar}"
                sdir.mkdir(mode=0o700)
                (sdir / sidecar).symlink_to(target)
                with self.subTest(sidecar=sidecar), self.assertRaisesRegex(
                    CoordinationError, "INVALID_WAKE_DB_PATH"
                ):
                    wake_mod.database({"state_dir": str(sdir)})

            # Refuses FIFO at wakes.sqlite (both pre-check lstat and fstat guard)
            if hasattr(os, "mkfifo"):
                fifo_dir = root / "fifo_db"
                fifo_dir.mkdir(mode=0o700)
                fifo_path = fifo_dir / "wakes.sqlite"
                os.mkfifo(fifo_path)
                with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_DB_PATH"):
                    wake_mod.database({"state_dir": str(fifo_dir)})
                with mock.patch.object(wake_mod.os, "lstat", side_effect=FileNotFoundError):
                    with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_DB_PATH"):
                        wake_mod.database({"state_dir": str(fifo_dir)})

            # Rejects unsafe state_dir values
            class _BadPath:
                def __fspath__(self):
                    raise ValueError("bad path")

            class _BytesPath:
                def __fspath__(self):
                    return b"/bytes"

            bad_dirs = [
                b"/bytes/path",
                bytearray(b"/bytearray/path"),
                True,
                None,
                "",
                "   ",
                str(root / "bad\x00dir"),
                str(root / "bad\ndir"),
                " ~/state",
                "~nosuchuser_ade_wake_test/state",
                _BadPath(),
                _BytesPath(),
            ]
            for bad_dir in bad_dirs:
                with self.subTest(bad_dir=bad_dir), self.assertRaisesRegex(
                    CoordinationError, "INVALID_WAKE_STATE_DIR"
                ):
                    wake_mod.database({"state_dir": bad_dir})

            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_STATE_DIR"):
                wake_mod.database("not-a-dict")

            for bad_home in (None, "", "   "):
                with self.subTest(bad_home=bad_home):
                    if bad_home is None:
                        os.environ.pop("HOME", None)
                    else:
                        os.environ["HOME"] = bad_home
                    for tilde_dir in ("~", "~/ade-wake-state"):
                        with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_STATE_DIR"):
                            wake_mod.database({"state_dir": tilde_dir})

            os.environ["HOME"] = str(root)
            with mock.patch.object(wake_mod.os.path, "expanduser", side_effect=RuntimeError("boom")):
                with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_STATE_DIR"):
                    wake_mod.database({"state_dir": "~/ade-wake-state"})

            with mock.patch.object(wake_mod.Path, "mkdir", side_effect=OSError("permission denied")):
                with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_STATE_DIR"):
                    wake_mod.database({"state_dir": str(root / "unwritable")})

    def test_wake_rejects_bad_target_non_dict_native_malformed_existing_and_nan_intent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Invalid target agent IDs never invoke agent inspect
            for idx, bad_target in enumerate(("-agent", "a\nb", "a\x00b", "   ", " lead-space", 123)):
                with self.subTest(bad_target=bad_target):
                    sub = root / f"t_{idx}"
                    sub.mkdir()
                    cfg, state, protocol, _ = self._fixture(sub)
                    state["mode"] = "idle"
                    state["role"]["record"]["owner"]["agent"] = bad_target
                    seen_argv = []

                    def spy_native(argv, seen_argv=seen_argv):
                        seen_argv.append(argv)
                        if argv[:2] == ["daemon", "status"]:
                            return {"serverId": "s"}
                        raise AssertionError(f"unexpected native call: {argv}")

                    res = wake(cfg, "r", protocol=protocol, native_call=spy_native)
                    self.assertEqual(res["status"], "refused-target")
                    self.assertEqual(len(seen_argv), 1)

            # Non-dict native_call replies fail cleanly without AttributeError
            for phase, expected in (
                ("daemon", "refused-daemon"),
                ("agent", "refused-target"),
                ("send", "unknown-no-retry"),
            ):
                with self.subTest(phase=phase):
                    sub = root / f"nd_{phase}"
                    sub.mkdir()
                    cfg, state, protocol, _ = self._fixture(sub)
                    state["mode"] = "idle"

                    def bad_native(argv, phase=phase):
                        if argv[:2] == ["daemon", "status"]:
                            return "not-a-dict" if phase == "daemon" else {"serverId": "s"}
                        if argv[:2] == ["agent", "inspect"]:
                            return ["not-a-dict"] if phase == "agent" else {"Id": "a", "Archived": False, "Status": "idle", "PendingPermissions": []}
                        if argv[0] == "send":
                            return None if phase == "send" else {"status": "queued"}
                        raise AssertionError(argv)

                    res = wake(cfg, "r", protocol=protocol, native_call=bad_native)
                    self.assertEqual(res["status"], expected)

            # Malformed existing shared-operation record raises CoordinationError
            for idx, bad_existing in enumerate(("corrupt", {"record": "not-a-dict"}, {"record": {"state": "UNKNOWN"}})):
                with self.subTest(bad_existing=bad_existing):
                    sub = root / f"ex_{idx}"
                    sub.mkdir()
                    cfg, state, protocol, native = self._fixture(sub)
                    state["mode"] = "idle"

                    def bad_proto(command, request, protocol=protocol, bad_existing=bad_existing, **kwargs):
                        if command == "shared-operation inspect":
                            return bad_existing
                        return protocol(command, request, **kwargs)

                    with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_OPERATION_RECORD"):
                        wake(cfg, "r", protocol=bad_proto, native_call=native)

            # Non-string message_id (including NaN) is rejected before sorting/persisting; _dumps_strict rejects NaN directly
            nan_dir = root / "nan_intent"
            nan_dir.mkdir()
            cfg, state, protocol, native = self._fixture(nan_dir)
            state["mode"] = "idle"
            state["pending"] = [{"revision": 10, "record": {"report": {"message_id": float("nan")}}}]
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_INBOX"):
                wake(cfg, "r", protocol=protocol, native_call=native)
            self.assertEqual(status(cfg, "r"), [])
            with self.assertRaises(ValueError):
                wake_mod._dumps_strict({"value": float("nan")})

            # Non-dict cfg/roles/invalid role
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_CONFIG"):
                wake("not-a-dict", "r", protocol=protocol, native_call=native)
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_CONFIG"):
                wake({**cfg, "roles": []}, "r", protocol=protocol, native_call=native)
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_ROLE"):
                wake(cfg, "r\n", protocol=protocol, native_call=native)

    def test_reconcile_rejects_bad_request_missing_wake_id_and_malformed_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, state, protocol, native = self._fixture(root)
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_RECONCILE_REQUEST"):
                reconcile(cfg, "not-a-dict", protocol=protocol)
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_ID"):
                reconcile(cfg, {"state": "SUCCEEDED", "evidence": {"ok": True}}, protocol=protocol)
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_ID"):
                reconcile(cfg, {"wake_id": "bad\nid", "state": "SUCCEEDED", "evidence": {"ok": True}}, protocol=protocol)

            state["mode"] = "unknown"
            first = wake(cfg, "r", protocol=protocol, native_call=native)
            for bad_op in (
                "not-a-dict",
                {"record": []},
                {"record": {"state": None}},
                {"record": {"state": "SUCCEEDED", "resolution": "not-a-dict"}},
                {"record": {"state": "SUCCEEDED", "resolution": {"result": None}}},
            ):
                with self.subTest(bad_op=bad_op):
                    def bad_proto(command, request, protocol=protocol, bad_op=bad_op, **kwargs):
                        if command == "shared-operation inspect":
                            return bad_op
                        return protocol(command, request, **kwargs)

                    with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_OPERATION_RECORD"):
                        reconcile(
                            cfg,
                            {"wake_id": first["wake_id"], "state": "SUCCEEDED", "evidence": {"endpoint": "ok"}},
                            protocol=bad_proto,
                        )

    def test_reconcile_epoch_for_recovery_rejects_bool_epoch_and_survives_corrupt_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, state, protocol, _ = self._fixture(root)
            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_EPOCH"):
                wake_mod.reconcile_epoch_for_recovery(cfg, "r", True, {"reason": "test"}, protocol=protocol)

            owner_json = wake_mod._dumps_strict(state["role"]["record"]["owner"], sort_keys=True, separators=(",", ":"))
            con = wake_mod.database(cfg)
            try:
                with con:
                    con.execute(
                        "INSERT INTO wakes VALUES (?,?,?,?,?,?,?,?,?,?)",
                        ("wake-corrupt-1", "r", "g", 1, owner_json, 1, 0, "ACCEPTED_UNCONFIRMED", "{}", "{not-json"),
                    )
                    con.execute(
                        "INSERT INTO wakes VALUES (?,?,?,?,?,?,?,?,?,?)",
                        ("wake-corrupt-2", "r", "g", 1, owner_json, 2, 0, "ACCEPTED_UNCONFIRMED", "{}", '{"x": NaN}'),
                    )
            finally:
                con.close()

            state["ops"] = {
                "wake-corrupt-1": {"record": {"id": "wake-corrupt-1", "state": "UNKNOWN"}},
                "wake-corrupt-2": {"record": {"id": "wake-corrupt-2", "state": "UNKNOWN"}},
            }
            seen_results = {}

            def spy_proto(command, request, **kwargs):
                if command == "shared-operation reconcile":
                    seen_results[request["id"]] = request["result"]
                return protocol(command, request, **kwargs)

            res = wake_mod.reconcile_epoch_for_recovery(cfg, "r", 1, {"reason": "recover"}, protocol=spy_proto)
            self.assertEqual(res["reconciled"], ["wake-corrupt-1", "wake-corrupt-2"])
            self.assertEqual(seen_results, {"wake-corrupt-1": None, "wake-corrupt-2": None})

            with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_OPERATION_RECORD"):
                con = sqlite3.connect(root / "wakes.sqlite")
                try:
                    with con:
                        con.execute(
                            "INSERT INTO wakes VALUES (?,?,?,?,?,?,?,?,?,?)",
                            ("wake-bad-op", "r", "g", 1, owner_json, 3, 0, "UNKNOWN", "{}", None),
                        )
                finally:
                    con.close()

                def bad_op_proto(command, request, **kwargs):
                    if command == "shared-operation inspect" and request["id"] == "wake-bad-op":
                        return {"record": "not-a-dict"}
                    return protocol(command, request, **kwargs)

                wake_mod.reconcile_epoch_for_recovery(cfg, "r", 1, {"reason": "recover"}, protocol=bad_op_proto)

    def test_wake_validates_authority_fields_inbox_message_ids_and_cfg_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing or malformed ownership_epoch / generation / revision fail before authority() or inbox list
            cases = [
                ("missing_epoch", lambda r: r["record"].pop("ownership_epoch")),
                ("bool_epoch", lambda r: r["record"].__setitem__("ownership_epoch", True)),
                ("missing_gen", lambda r: r["record"].pop("generation")),
                ("nan_gen", lambda r: r["record"].__setitem__("generation", float("nan"))),
                ("bool_gen", lambda r: r["record"].__setitem__("generation", False)),
                ("missing_rev", lambda r: r.pop("revision")),
                ("bool_rev", lambda r: r.__setitem__("revision", True)),
            ]
            for name, mutate in cases:
                with self.subTest(case=name):
                    sub = root / name
                    sub.mkdir()
                    cfg, state, protocol, native = self._fixture(sub)
                    mutate(state["role"])
                    seen_cmds = []

                    def spy_proto(command, request, protocol=protocol, seen_cmds=seen_cmds, **kwargs):
                        seen_cmds.append(command)
                        return protocol(command, request, **kwargs)

                    with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_ROLE_RECORD"):
                        wake(cfg, "r", protocol=spy_proto, native_call=native)
                    self.assertEqual(seen_cmds, ["role get"])

            # Mixed int/str and non-str message_id values fail cleanly before sorted(reports)
            for name, pending in (
                (
                    "mixed_int_str",
                    [
                        {"revision": 10, "record": {"report": {"message_id": 1}}},
                        {"revision": 11, "record": {"report": {"message_id": "two"}}},
                    ],
                ),
                ("none_id", [{"revision": 10, "record": {"report": {"message_id": None}}}]),
            ):
                with self.subTest(case=name):
                    sub = root / name
                    sub.mkdir()
                    cfg, state, protocol, native = self._fixture(sub)
                    state["mode"] = "idle"
                    state["pending"] = pending
                    with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_INBOX"):
                        wake(cfg, "r", protocol=protocol, native_call=native)
                    self.assertEqual(status(cfg, "r"), [])

            # Invalid cfg generation (bool / non-finite float) fails cleanly
            for idx, bad_gen in enumerate((True, False, float("nan"), float("inf"))):
                with self.subTest(bad_gen=bad_gen):
                    sub = root / f"cfg_gen_{idx}"
                    sub.mkdir()
                    cfg, state, protocol, native = self._fixture(sub)
                    cfg["generation"] = bad_gen
                    with self.assertRaisesRegex(CoordinationError, "INVALID_WAKE_CONFIG"):
                        wake(cfg, "r", protocol=protocol, native_call=native)
                    self.assertEqual(status(cfg, "r"), [])

    def test_reconcile_and_recovery_validate_json_before_mutating_remote_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg, state, protocol, native = self._fixture(root)
            state["mode"] = "unknown"
            first = wake(cfg, "r", protocol=protocol, native_call=native)
            wake_id = first["wake_id"]
            reconcile_calls = []

            def spy_proto(command, request, **kwargs):
                if command == "shared-operation reconcile":
                    reconcile_calls.append(request)
                return protocol(command, request, **kwargs)

            bad_requests = [
                ({"wake_id": wake_id, "state": "SUCCEEDED", "evidence": {"x": float("nan")}}, ValueError),
                ({"wake_id": wake_id, "state": "SUCCEEDED", "result": {"x": float("inf")}, "evidence": {"ok": True}}, ValueError),
                ({"wake_id": wake_id, "state": "SUCCEEDED", "result": object(), "evidence": {"ok": True}}, TypeError),
            ]
            for req, exc_type in bad_requests:
                with self.subTest(exc_type=exc_type.__name__, req_keys=sorted(req)), self.assertRaises(exc_type):
                    reconcile(cfg, req, protocol=spy_proto)
            self.assertEqual(reconcile_calls, [])
            self.assertEqual(blockers(cfg, "r", 1), [wake_id])

            # Remote already-resolved resolution containing NaN is rejected before local DB update
            def bad_resolution_proto(command, request, **kwargs):
                if command == "shared-operation inspect":
                    return {"record": {"state": "SUCCEEDED", "resolution": {"result": float("nan"), "evidence": {"ok": True}}}}
                return spy_proto(command, request, **kwargs)

            with self.assertRaises(ValueError):
                reconcile(
                    cfg,
                    {"wake_id": wake_id, "state": "SUCCEEDED", "evidence": {"ok": True}},
                    protocol=bad_resolution_proto,
                )
            self.assertEqual(reconcile_calls, [])
            self.assertEqual(blockers(cfg, "r", 1), [wake_id])

            # reconcile_epoch_for_recovery() rejects NaN/inf/unserializable evidence before shared-operation reconcile
            for bad_evidence, exc_type in (
                ({"reason": float("nan")}, ValueError),
                ({"reason": float("inf")}, ValueError),
                ({"reason": object()}, TypeError),
            ):
                with self.subTest(exc_type=exc_type.__name__), self.assertRaises(exc_type):
                    wake_mod.reconcile_epoch_for_recovery(cfg, "r", 1, bad_evidence, protocol=spy_proto)
            self.assertEqual(reconcile_calls, [])
            self.assertEqual(blockers(cfg, "r", 1), [wake_id])

            # Corrupt 1e999 stored result degrades to None via _loads_strict() instead of propagating inf
            owner_json = wake_mod._dumps_strict(state["role"]["record"]["owner"], sort_keys=True, separators=(",", ":"))
            con = wake_mod.database(cfg)
            try:
                with con:
                    con.execute(
                        "INSERT INTO wakes VALUES (?,?,?,?,?,?,?,?,?,?)",
                        ("wake-inf-res", "r", "g", 1, owner_json, 99, 0, "ACCEPTED_UNCONFIRMED", "{}", '{"x": 1e999}'),
                    )
            finally:
                con.close()
            state["ops"]["wake-inf-res"] = {"record": {"id": "wake-inf-res", "state": "UNKNOWN"}}
            wake_mod.reconcile_epoch_for_recovery(cfg, "r", 1, {"reason": "recover"}, protocol=spy_proto)
            by_id = {req["id"]: req["result"] for req in reconcile_calls}
            self.assertIsNone(by_id["wake-inf-res"])


if __name__=="__main__":unittest.main()
