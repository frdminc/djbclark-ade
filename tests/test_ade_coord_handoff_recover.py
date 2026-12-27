"""Slice 3 (#1125/#1126) handoff & crash/errored owner recovery regressions."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "bin"))

import ade_claims
import ade_coord as coord
import ade_coord_handoff as handoff_mod
import ade_coord_wake as wake_mod


class _FakeProtocol:
    def __init__(self, *, role_record, ops=None, pending_inbox=0):
        self.rev = 10
        self.role_record = copy.deepcopy(role_record)
        self.ops = copy.deepcopy(ops or [])
        self.pending_inbox = pending_inbox
        self.unresolved_assignments = []
        self.receipts = {}
        self.reports = {}
        self.calls = []
        self.artifacts = {}
        self.reconciled_ops = []

    def current_snap(self):
        return {"record": copy.deepcopy(self.role_record), "revision": self.rev}

    def __call__(self, command, args=None, *, cfg=None, _retirement_proof=False):
        args = copy.deepcopy(args or {})
        self.calls.append((command, args, _retirement_proof))
        if command == "role get":
            return self.current_snap()
        if command == "role transition":
            if args.get("voluntary_retirement") and args.get("caller_owner") != self.role_record["owner"]:
                raise coord.CoordinationError("CURRENT_OWNER_REQUIRED")
            self.rev += 1
            self.role_record["state"] = args["state"]
            if args.get("voluntary_retirement"):
                self.role_record["voluntary_retirement"] = True
            if args["state"] == "quiescent":
                self.role_record["quiescence"] = args["quiescence"]
                self.role_record["quiescent_revision"] = self.rev
            elif args["state"] == "checkpointed":
                self.role_record["checkpoint_digest"] = args["checkpoint_digest"]
            return self.current_snap()
        if command == "role transfer":
            if not _retirement_proof:
                raise coord.CoordinationError("RETIREMENT_PROOF_REQUIRED")
            self.rev += 1
            self.role_record["owner"] = args["nextOwner"]
            self.role_record["ownership_epoch"] = args["priorEpoch"] + 1
            self.role_record["state"] = "active"
            self.role_record["handoff"] = {"checkpoint_digest": args["checkpoint_digest"]}
            self.role_record.pop("voluntary_retirement", None)
            self.role_record.pop("quiescence", None)
            self.role_record.pop("checkpoint_digest", None)
            self.role_record.pop("quiescent_revision", None)
            return self.current_snap()
        if command == "role recover-transfer":
            if not _retirement_proof:
                raise coord.CoordinationError("RETIREMENT_PROOF_REQUIRED")
            self.rev += 1
            self.role_record["owner"] = args["nextOwner"]
            self.role_record["ownership_epoch"] = args["priorEpoch"] + 1
            self.role_record["state"] = "active"
            self.role_record["recovery"] = args["recovery_evidence"]
            self.role_record.pop("voluntary_retirement", None)
            return self.current_snap()
        if command == "role retire":
            if not _retirement_proof:
                raise coord.CoordinationError("RETIREMENT_PROOF_REQUIRED")
            voluntary = (args.get("retirement_evidence") or {}).get("kind") == "voluntary"
            if voluntary and args.get("caller_owner") != self.role_record["owner"]:
                raise coord.CoordinationError("CURRENT_OWNER_REQUIRED")
            if self.pending_inbox > 0 and not args.get("abandon_unprocessed"):
                raise coord.CoordinationError("UNPROCESSED_INBOX_BLOCKS_RETIRE")
            self.rev += 1
            self.role_record["state"] = "retired"
            self.role_record["controller"] = False
            self.role_record["wake"] = False
            if not voluntary:
                self.role_record.pop("voluntary_retirement", None)
            self.role_record["retirement"] = {
                **args["retirement_evidence"],
                "abandoned_inbox_count": self.pending_inbox,
            }
            return self.current_snap()
        if command == "artifact upload":
            raw = args["base64"]
            sha = hashlib.sha256(__import__("base64").b64decode(raw)).hexdigest()
            self.artifacts[sha] = raw
            return {"sha256": sha, "size": len(raw), "media_type": args.get("media_type")}
        if command == "artifact read":
            sha = args["artifact"]["sha256"]
            return {"base64": self.artifacts[sha]}
        if command == "shared-operation list":
            return copy.deepcopy(self.ops)
        if command == "assignment unresolved":
            return copy.deepcopy(self.unresolved_assignments)
        if command == "receipt status":
            return copy.deepcopy(self.receipts.get((args["role_id"], args["message_id"], args["stage"])))
        if command == "report status":
            return copy.deepcopy(self.reports.get((args["role_id"], args["message_id"])))
        if command == "shared-operation inspect":
            for op in self.ops:
                if op["record"]["id"] == args["id"]:
                    return copy.deepcopy(op)
            return None
        if command == "shared-operation reconcile":
            for op in self.ops:
                if op["record"]["id"] == args["id"]:
                    op["record"]["state"] = args["state"]
                    op["record"]["resolution"] = {"result": args.get("result"), "evidence": args.get("evidence")}
                    self.reconciled_ops.append(args["id"])
                    return copy.deepcopy(op)
            raise coord.CoordinationError("UNKNOWN_OPERATION")
        raise AssertionError(f"unexpected protocol call: {command}")


class HandoffRecoverTests(unittest.TestCase):
    def _env_setup(self, tmp, *, provider="claude", runtime_in_role=True, resource_free=True, claim_path=None):
        root = Path(tmp).resolve()
        state_dir = root / "state"
        state_dir.mkdir(mode=0o700, parents=True)
        manifest = root / "generation.json"
        manifest.write_text(
            json.dumps(
                {
                    "generation": "g1",
                    "reconciled": True,
                    "retirement_contracts": {
                        "antigravity": {"daemon_version": "0.14.0", "server": "s1", "verified": True},
                        "claude": {"daemon_version": "0.14.0", "server": "s1", "verified": True},
                        "codex": {"daemon_version": "0.14.0", "server": "s1", "verified": True},
                        "pi": {"daemon_version": "0.14.0", "server": "s1", "verified": True},
                    },
                }
            )
        )
        prior_owner = {"host": "h1", "server": "s1", "agent": "a_pred"}
        next_owner = {"host": "h1", "server": "s1", "agent": "a_succ"}
        claims = {}
        bindings = []
        if not resource_free and claim_path is not None:
            claims["c1"] = {"role_id": "pilot", "resources": [str(claim_path)]}
            bindings = [str(claim_path)]
        role_cfg = {
            "controller": True,
            "controlled_pilot": True,
            "resource_free": resource_free,
            "successors": [next_owner],
        }
        if runtime_in_role:
            role_cfg["runtime"] = {
                "owner": prior_owner,
                "ownership_epoch": 1,
                "processes": [{"pid": 1111, "pgid": 1111, "birth": "b_pred", "boot": "boot1"}],
                "close_contract": {"provider": provider, "daemon_version": "0.14.0", "server": "s1", "verified": True},
            }
        cfg = {
            "generation": "g1",
            "generation_manifest": str(manifest),
            "state_dir": str(state_dir),
            "identity": {"host": "h1", "server": "s1"},
            "roles": {"pilot": role_cfg},
            "claims": claims,
            "aliases": {"a_pred": "pilot"},
            "assignments": {},
        }
        role_record = {
            "role_id": "pilot",
            "generation": "g1",
            "owner": prior_owner,
            "ownership_epoch": 1,
            "state": "active",
            "bindings": bindings,
            "successors": [next_owner],
        }
        return root, state_dir, cfg, role_record, prior_owner, next_owner

    def test_checkpoint_8mib_limit_and_invalid_allowed_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _sd, cfg, rec, _prior, next_owner = self._env_setup(tmp)
            proto = _FakeProtocol(role_record=rec)
            big = root / "big.md"
            big.write_bytes(b"x" * (handoff_mod.MAX_CHECKPOINT_BYTES + 1))
            with self.assertRaisesRegex(coord.CoordinationError, "ALLOWED_IDENTITY_INVALID"):
                handoff_mod.transfer(
                    {
                        "role_id": "pilot",
                        "next_owner": next_owner,
                        "attempt_id": "att-bad-id",
                        "checkpoint_path": str(big),
                        "allowed_identities": [{"pid": 0}],
                    },
                    cfg=cfg,
                    protocol=proto,
                )
            with self.assertRaisesRegex(coord.CoordinationError, "CHECKPOINT_TOO_LARGE"):
                handoff_mod.transfer(
                    {
                        "role_id": "pilot",
                        "next_owner": next_owner,
                        "attempt_id": "att-too-big",
                        "checkpoint_path": str(big),
                    },
                    cfg=cfg,
                    protocol=proto,
                )

    def test_pre_archive_upload_census_allowed_identities_and_provider_contracts(self):
        for prov in ("antigravity", "claude", "codex", "pi"):
            with self.subTest(provider=prov), tempfile.TemporaryDirectory() as tmp:
                wt = Path(tmp).resolve() / "wt"
                wt.mkdir()
                root, _sd, cfg, rec, prior_owner, next_owner = self._env_setup(tmp, provider=prov, resource_free=False, claim_path=wt)
                proto = _FakeProtocol(role_record=rec)
                with patch.dict(os.environ, {"ADE_STATE_DIR": str(root / "claims")}), patch.object(
                    coord, "config", return_value=cfg
                ), patch.object(coord, "snapshot", side_effect=lambda *a, proto=proto, **kw: proto.current_snap()):
                    claim = ade_claims.make_claim(
                        id="c1",
                        path=wt,
                        branch="feat/x",
                        base_sha="a" * 40,
                        owner_record="a_pred",
                        owner_agent="a_pred",
                    )
                    ade_claims.create_claim(claim)
                    chk = root / "chk.md"
                    chk.write_bytes(b"# Checkpoint\n" + (b"y" * (2 * 1024 * 1024)))
                    events = []
                    archived = {"done": False}

                    def fake_native(*args, events=events, archived=archived, prior_owner=prior_owner, prov=prov, proto=proto):
                        events.append(("native",) + args)
                        if args == ("daemon-status",):
                            return {"daemonVersion": "0.14.0", "serverId": "s1"}
                        if args[0] == "inspect":
                            return {
                                "Id": prior_owner["agent"],
                                "Provider": prov,
                                "Status": "closed" if archived["done"] else "idle",
                                "Archived": archived["done"],
                                "PendingPermissions": [],
                            }
                        if args[0] == "archive":
                            # Upload & pre-archive census must already have happened BEFORE archive!
                            self.assertTrue(any(c[0] == "artifact upload" for c in proto.calls))
                            self.assertTrue(any(e[0] == "users" for e in events))
                            archived["done"] = True
                            return {"status": "archived"}
                        raise AssertionError(args)

                    def fake_users(path, events=events, archived=archived):
                        events.append(("users", archived["done"]))
                        # Before archive: predecessor pid (1111) + allowed helper pid (2222) present.
                        # After archive: only allowed helper pid (2222) remains -> filtered!
                        return [2222] if archived["done"] else [1111, 2222]

                    def fake_inspect(pid, archived=archived):
                        if pid == 1111:
                            return {
                                "pid": 1111,
                                "pgid": 1111,
                                "birth": "b_gone" if archived["done"] else "b_pred",
                                "boot": "boot1",
                            }
                        if pid == 2222:
                            return {"pid": 2222, "pgid": 2222, "birth": "b_helper", "boot": "boot1"}
                        raise RuntimeError("unknown pid")

                    res = handoff_mod.transfer(
                        {
                            "role_id": "pilot",
                            "next_owner": next_owner,
                            "attempt_id": f"att-{prov}",
                            "checkpoint_path": str(chk),
                            "allowed_identities": [{"pid": 2222, "pgid": 2222, "birth": "b_helper", "boot": "boot1"}],
                            "bind_successor_alias": True,
                        },
                        cfg=cfg,
                        native_call=fake_native,
                        inspect=fake_inspect,
                        users=fake_users,
                        protocol=proto,
                        _authorized_self_handoff=True,
                    )
                    self.assertEqual(res["status"], "transferred")
                    transfer_calls = [args for cmd, args, _p in proto.calls if cmd == "role transfer"]
                    self.assertEqual(len(transfer_calls), 1)
                    self.assertTrue(transfer_calls[0]["bind_alias"])
                    updated_claim = ade_claims.read_claim("c1")
                    self.assertEqual(updated_claim["owner"]["agent"], "a_succ")

    def _stale_contract_attempt(self, tmp, *, replacement_verified=True):
        root, state_dir, cfg, record, prior_owner, next_owner = self._env_setup(tmp, provider="codex")
        checkpoint = root / "checkpoint.md"
        checkpoint.write_bytes(b"# Checkpoint\n")
        request = {
            "role_id": "pilot", "next_owner": next_owner,
            "attempt_id": "same-attempt", "checkpoint_path": str(checkpoint),
        }
        protocol = _FakeProtocol(role_record=record)
        live = {"daemonVersion": "0.15.0", "serverId": "s1"}
        archives = []

        def native(command, *_):
            if command == "daemon-status":
                return live.copy()
            if command == "inspect":
                return {
                    "Provider": "codex", "Archived": bool(archives),
                    "Status": "closed" if archives else "idle", "PendingPermissions": [],
                }
            if command == "archive":
                archives.append(True)
                return {"status": "archived"}
            raise AssertionError(command)

        def retry(*, authorized=True):
            with patch.dict(os.environ, {"ADE_STATE_DIR": str(root / "claims")}):
                return handoff_mod.transfer(
                    request, cfg=cfg, protocol=protocol, native_call=native,
                    _authorized_self_handoff=authorized,
                )

        with self.assertRaisesRegex(coord.CoordinationError, "RUNNING_DAEMON_CONTRACT_MISMATCH"):
            retry()
        manifest_path = Path(cfg["generation_manifest"])
        manifest = json.loads(manifest_path.read_text())
        manifest["retirement_contracts"] = [
            {"server": "s1", "provider": "codex", "daemon_version": "0.14.0", "verified": True},
        ]
        if replacement_verified is not None:
            manifest["retirement_contracts"].append(
                {"server": "s1", "provider": "codex", "daemon_version": "0.15.0", "verified": replacement_verified}
            )
        manifest_path.write_text(json.dumps(manifest))
        return state_dir, retry, protocol, record, prior_owner, archives, live

    def _handoff_intent(self, state_dir):
        with sqlite3.connect(state_dir / "handoff.sqlite") as db:
            row = db.execute("SELECT intent, checkpoint FROM handoff_attempts").fetchone()
        return json.loads(row[0]), row[1]

    def test_same_attempt_refreshes_verified_contract_and_resumes_after_interruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir, retry, protocol, _, _, archives, _ = self._stale_contract_attempt(tmp)
            initial, checkpoint = self._handoff_intent(state_dir)
            with patch.object(handoff_mod, "mark_admission", side_effect=InterruptedError):
                with self.assertRaises(InterruptedError):
                    retry()
            refreshed, after = self._handoff_intent(state_dir)
            self.assertEqual(after, checkpoint)
            self.assertEqual(refreshed.pop("prior_close_contracts"), [initial["runtime"]["close_contract"]])
            self.assertEqual(refreshed["runtime"]["close_contract"]["daemon_version"], "0.15.0")
            refreshed["runtime"]["close_contract"] = initial["runtime"]["close_contract"]
            self.assertEqual(refreshed, initial)
            self.assertEqual(archives, [])
            self.assertTrue(all(call[0] == "role get" for call in protocol.calls))

            self.assertEqual(retry()["status"], "transferred")
            self.assertEqual(retry()["status"], "already-complete")
            self.assertEqual(archives, [True])

    def test_stale_contract_refresh_requires_independently_verified_replacement(self):
        for verified in (None, False):
            with self.subTest(verified=verified), tempfile.TemporaryDirectory() as tmp:
                state_dir, retry, protocol, _, _, archives, _ = self._stale_contract_attempt(
                    tmp, replacement_verified=verified,
                )
                before = self._handoff_intent(state_dir)
                with patch.object(handoff_mod, "mark_admission") as mark_admission:
                    with self.assertRaisesRegex(coord.CoordinationError, "RUNNING_DAEMON_CONTRACT_MISMATCH"):
                        retry()
                mark_admission.assert_not_called()
                self.assertEqual(self._handoff_intent(state_dir), before)
                self.assertEqual(archives, [])
                self.assertTrue(all(call[0] == "role get" for call in protocol.calls))

    def test_stale_contract_retry_refuses_changed_checkpoint_before_drain(self):
        for refreshed in (False, True):
            with self.subTest(refreshed=refreshed), tempfile.TemporaryDirectory() as tmp:
                state_dir, retry, protocol, _, _, archives, _ = self._stale_contract_attempt(tmp)
                if refreshed:
                    with patch.object(handoff_mod, "mark_admission", side_effect=InterruptedError):
                        with self.assertRaises(InterruptedError):
                            retry()
                before = self._handoff_intent(state_dir)
                (state_dir.parent / "checkpoint.md").write_bytes(b"# Different checkpoint\n")
                with patch.object(handoff_mod, "mark_admission") as mark_admission:
                    with self.assertRaisesRegex(coord.CoordinationError, "HANDOFF_CHECKPOINT_CHANGED"):
                        retry()
                mark_admission.assert_not_called()
                self.assertEqual(self._handoff_intent(state_dir), before)
                self.assertEqual(archives, [])
                self.assertTrue(all(call[0] == "role get" for call in protocol.calls))

    def test_stale_contract_refresh_refuses_after_drain_or_when_authority_is_uncertain(self):
        cases = ("draining", "revision", "owner", "epoch", "fence", "evidence", "result", "external", "server")
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                state_dir, retry, protocol, record, prior_owner, archives, live = self._stale_contract_attempt(tmp)
                before = self._handoff_intent(state_dir)
                if case == "draining":
                    protocol.role_record["state"] = "draining"
                elif case == "revision":
                    protocol.rev += 1
                elif case == "owner":
                    protocol.role_record["owner"] = {**prior_owner, "agent": "another"}
                elif case == "epoch":
                    protocol.role_record["ownership_epoch"] += 1
                elif case == "fence":
                    handoff_mod.mark_admission(state_dir, "pilot", record, "draining", "same-attempt")
                elif case == "evidence":
                    with sqlite3.connect(state_dir / "handoff.sqlite") as db:
                        db.execute("UPDATE handoff_attempts SET evidence=?", (json.dumps({"archive_attempted": True}),))
                elif case == "result":
                    with sqlite3.connect(state_dir / "handoff.sqlite") as db:
                        db.execute("UPDATE handoff_attempts SET result='{}'")
                elif case == "server":
                    live["serverId"] = "another"
                with self.assertRaisesRegex(coord.CoordinationError, "RUNNING_DAEMON_CONTRACT_MISMATCH"):
                    retry(authorized=case != "external")
                self.assertEqual(self._handoff_intent(state_dir), before)
                self.assertEqual(archives, [])
                self.assertTrue(all(call[0] == "role get" for call in protocol.calls))

    def test_recover_rejects_live_and_resumed_owner_and_recovers_errored_with_wake_reconcile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, state_dir, cfg, rec, prior_owner, next_owner = self._env_setup(tmp, resource_free=True)
            # 1. Live owner rejected
            proto = _FakeProtocol(role_record=rec)
            with self.assertRaisesRegex(coord.CoordinationError, "OWNER_ALIVE_USE_HANDOFF"):
                handoff_mod.recover(
                    {"role_id": "pilot", "next_owner": next_owner, "attempt_id": "rec-live"},
                    cfg=cfg,
                    native_call=lambda *a: {"Provider": "claude", "Status": "idle", "Archived": False, "PendingPermissions": []},
                    protocol=proto,
                )

            # 2. Errored owner that wakes/resumes during drain aborts
            inspect_seq = [
                {"Provider": "claude", "Status": "error", "Archived": False, "PendingPermissions": []},
                {"Provider": "claude", "Status": "running", "Archived": False, "PendingPermissions": []},
            ]
            with self.assertRaisesRegex(coord.CoordinationError, "OWNER_RESUMED_DURING_DRAIN"):
                handoff_mod.recover(
                    {"role_id": "pilot", "next_owner": next_owner, "attempt_id": "rec-resumed"},
                    cfg=cfg,
                    native_call=lambda *a: inspect_seq.pop(0),
                    protocol=_FakeProtocol(role_record=rec),
                )

            # Standalone reconcile_epoch_for_recovery (_under_admission=False) works outside recover()
            owner_json = json.dumps(prior_owner, sort_keys=True, separators=(",", ":"))
            con = wake_mod.database(cfg)
            with con:
                con.execute(
                    "INSERT INTO wakes VALUES (?,?,?,?,?,?,?,?,?,?)",
                    ("wake-standalone", "pilot", "g1", 1, owner_json, 2, 0, "RESERVED", "{}", None),
                )
            con.close()
            standalone_proto = _FakeProtocol(
                role_record=rec,
                ops=[{"record": {"id": "wake-standalone", "state": "UNKNOWN"}}],
            )
            standalone_res = wake_mod.reconcile_epoch_for_recovery(
                cfg,
                "pilot",
                1,
                {"reason": "standalone-test"},
                protocol=standalone_proto,
            )
            self.assertEqual(standalone_res["reconciled"], ["wake-standalone"])

            # 3. Full errored-owner recovery reconciles UNKNOWN wake row, archives owner, transfers role
            con = wake_mod.database(cfg)
            with con:
                con.execute(
                    "INSERT INTO wakes VALUES (?,?,?,?,?,?,?,?,?,?)",
                    ("wake-1", "pilot", "g1", 1, owner_json, 1, 0, "UNKNOWN", "{}", '{"replied": true}'),
                )
            con.close()

            proto2 = _FakeProtocol(
                role_record=rec,
                ops=[{"record": {"id": "wake-1", "state": "UNKNOWN"}}],
            )
            state = {"archived": False}

            def recover_native(*args):
                if args == ("daemon-status",):
                    return {"daemonVersion": "0.14.0", "serverId": "s1"}
                if args[0] == "inspect":
                    return {
                        "Provider": "claude",
                        "Status": "closed" if state["archived"] else "error",
                        "Archived": state["archived"],
                        "PendingPermissions": [],
                    }
                if args[0] == "archive":
                    state["archived"] = True
                    return {"status": "archived"}
                raise AssertionError(args)

            out = handoff_mod.recover(
                {"role_id": "pilot", "next_owner": next_owner, "attempt_id": "rec-ok"},
                cfg=cfg,
                native_call=recover_native,
                users=lambda _p: [],
                protocol=proto2,
            )
            self.assertEqual(out["status"], "recovered")
            self.assertEqual(out["role"]["record"]["owner"], next_owner)
            self.assertEqual(out["wake_reconciled"], ["wake-1"])
            self.assertEqual(proto2.reconciled_ops, ["wake-1"])
            # Replay returns historical result idempotently
            replay = handoff_mod.recover(
                {"role_id": "pilot", "next_owner": next_owner, "attempt_id": "rec-ok"},
                cfg=cfg,
                native_call=lambda *a: (_ for _ in ()).throw(AssertionError("should not re-inspect")),
                protocol=proto2,
            )
            self.assertEqual(replay["status"], "already-complete")

    def test_recover_retire_respects_inbox_and_message_owner_fails_retired(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _sd, cfg, rec, _prior, _next = self._env_setup(tmp, resource_free=True)
            proto = _FakeProtocol(role_record=rec, pending_inbox=1)
            dead_native = lambda *a: (
                {"daemonVersion": "0.14.0", "serverId": "s1"}
                if a == ("daemon-status",)
                else {"Provider": "claude", "Status": "closed", "Archived": True, "PendingPermissions": []}
            )
            with self.assertRaisesRegex(coord.CoordinationError, "UNPROCESSED_INBOX_BLOCKS_RETIRE"):
                handoff_mod.recover(
                    {"role_id": "pilot", "retire": True, "attempt_id": "ret-1"},
                    cfg=cfg,
                    native_call=dead_native,
                    protocol=proto,
                )
            proto_abandon = _FakeProtocol(role_record={**rec, "state": "draining"}, pending_inbox=1)
            out = handoff_mod.recover(
                {"role_id": "pilot", "retire": True, "abandon_unprocessed": True, "attempt_id": "ret-2"},
                cfg=cfg,
                native_call=dead_native,
                protocol=proto_abandon,
            )
            self.assertEqual(out["status"], "retired")
            self.assertEqual(out["role"]["record"]["state"], "retired")

            with patch.object(coord, "config", return_value=cfg), patch.object(
                coord, "call", return_value={"record": {**rec, "state": "retired"}, "revision": 99}
            ):
                with self.assertRaisesRegex(coord.CoordinationError, "ROLE_RETIRED"):
                    coord.message_owner("pilot")

    def test_secg3_adversary_regressions(self):
        # II.5: CLI JSON "authorized_self_handoff": true cannot bypass enrolled_successors
        with tempfile.TemporaryDirectory() as tmp:
            root, _sd, cfg, rec, prior_owner, next_owner = self._env_setup(tmp, resource_free=True)
            unlisted_succ = {"host": "h1", "server": "s1", "agent": "a_unlisted"}
            chk = root / "chk.md"
            chk.write_bytes(b"# chk\n")
            with self.assertRaisesRegex(coord.CoordinationError, "SUCCESSOR_NOT_EXPLICITLY_ENROLLED"):
                handoff_mod.transfer(
                    {
                        "role_id": "pilot",
                        "next_owner": unlisted_succ,
                        "attempt_id": "att-cli-spoof",
                        "checkpoint_path": str(chk),
                        "authorized_self_handoff": True,
                    },
                    cfg=cfg,
                    protocol=_FakeProtocol(role_record=rec),
                )

        # I.3.2 & II.3: close-contract-only bound workspace (processes=[]) tolerates live pred PID before archive,
        # enforces 0 PIDs after archive, and epoch 2->3 overrides stale epoch-1 static role.runtime
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp).resolve() / "wt"
            wt.mkdir()
            root, _sd, cfg, rec, prior_owner, next_owner = self._env_setup(
                tmp, provider="claude", runtime_in_role=True, resource_free=False, claim_path=wt
            )
            # Advance role to epoch 2 while cfg["roles"]["pilot"]["runtime"] stays stale at epoch 1
            rec["ownership_epoch"] = 2
            chk = root / "chk2.md"
            chk.write_bytes(b"# Epoch 2\n")
            proto = _FakeProtocol(role_record=rec)
            archived = {"done": False}
            with patch.dict(os.environ, {"ADE_STATE_DIR": str(root / "claims")}), patch.object(
                coord, "config", return_value=cfg
            ), patch.object(coord, "snapshot", side_effect=lambda *a, **kw: proto.current_snap()):
                ade_claims.create_claim(
                    ade_claims.make_claim(id="c1", path=wt, branch="feat/y", base_sha="a" * 40, owner_record="a_pred", owner_agent="a_pred")
                )

                def nat(*args):
                    if args == ("daemon-status",):
                        return {"daemonVersion": "0.14.0", "serverId": "s1"}
                    if args[0] == "inspect":
                        return {"Id": "a_pred", "Provider": "claude", "Status": "closed" if archived["done"] else "idle", "Archived": archived["done"], "PendingPermissions": []}
                    if args[0] == "archive":
                        archived["done"] = True
                        return {"status": "archived"}
                    raise AssertionError(args)

                res = handoff_mod.transfer(
                    {
                        "role_id": "pilot",
                        "next_owner": next_owner,
                        "attempt_id": "att-e2",
                        "checkpoint_path": str(chk),
                        "runtime": {
                            "owner": prior_owner,
                            "ownership_epoch": 2,
                            "processes": [],
                            "close_contract": {"provider": "claude", "daemon_version": "0.14.0", "server": "s1", "verified": True},
                        },
                    },
                    cfg=cfg,
                    native_call=nat,
                    inspect=lambda pid: {"pid": pid, "pgid": pid, "birth": "live_pred", "boot": "b1"},
                    users=lambda _p: [] if archived["done"] else [7777],
                    protocol=proto,
                    _authorized_self_handoff=True,
                )
                self.assertEqual(res["role"]["record"]["ownership_epoch"], 3)

        # I.2 & II.2 & II.4: recover() pre-mutation guards, pending intent + crash retry reconciliation, strict bools, multi-version contracts
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp).resolve() / "wt"
            wt.mkdir()
            root, _sd, cfg, rec, prior_owner, next_owner = self._env_setup(tmp, resource_free=False, claim_path=wt)
            # Multi-version list contracts + unclosed static runtime check
            Path(cfg["generation_manifest"]).write_text(json.dumps({
                "generation": "g1",
                "reconciled": True,
                "retirement_contracts": [
                    {"provider": "claude", "daemon_version": "0.14.0", "server": "s1", "verified": True},
                    {"provider": "claude", "daemon_version": "0.18.1", "server": "s1", "verified": True},
                ],
            }))
            proto_fail = _FakeProtocol(role_record=rec)
            # Invalid next_owner fails BEFORE any role transition or archive
            with self.assertRaisesRegex(coord.CoordinationError, "INVALID_NEXT_OWNER"):
                handoff_mod.recover({"role_id": "pilot", "next_owner": {"host": "h1"}, "attempt_id": "r-bad"}, cfg=cfg, protocol=proto_fail)
            # Non-bool string "false" for retire is rejected as INVALID_NEXT_OWNER (not coerced to True)
            with self.assertRaisesRegex(coord.CoordinationError, "INVALID_NEXT_OWNER"):
                handoff_mod.recover({"role_id": "pilot", "retire": "false", "attempt_id": "r-str"}, cfg=cfg, protocol=proto_fail)
            # Remote next_owner on bound role rejected BEFORE mutating NATS
            with self.assertRaisesRegex(coord.CoordinationError, "REMOTE_RESOURCE_ADAPTER_REQUIRED"):
                handoff_mod.recover(
                    {"role_id": "pilot", "next_owner": {"host": "remote", "server": "s2", "agent": "a_rem"}, "attempt_id": "r-rem"},
                    cfg=cfg,
                    protocol=proto_fail,
                )
            # Bound role cannot --retire
            with self.assertRaisesRegex(coord.CoordinationError, "BOUND_RESOURCES_BLOCK_RETIRE"):
                handoff_mod.recover({"role_id": "pilot", "retire": True, "attempt_id": "r-ret-bound"}, cfg=cfg, protocol=proto_fail)
            self.assertTrue(all(cmd == "role get" for cmd, _a, _p in proto_fail.calls))

            # Pending crash-after-NATS-commit reconciliation & multi-version 0.18.1 close contract
            proto_ok = _FakeProtocol(role_record=rec)
            with patch.dict(os.environ, {"ADE_STATE_DIR": str(root / "claims")}), patch.object(
                coord, "config", return_value=cfg
            ), patch.object(coord, "snapshot", side_effect=lambda *a, **kw: proto_ok.current_snap()):
                orig_claim = ade_claims.make_claim(
                    id="c1", path=wt, branch="feat/z", base_sha="a" * 40, owner_record="a_pred", owner_agent="a_pred"
                )
                ade_claims.create_claim(orig_claim)
                bad_claim = {**ade_claims.read_claim("c1"), "owner": {"agent": "someone_else", "record": "someone_else", "session": None}}
                proto_bad_claim = _FakeProtocol(role_record=rec)
                with patch.object(ade_claims, "read_claim", return_value=bad_claim):
                    with self.assertRaisesRegex(coord.CoordinationError, "CLAIM_PROJECTION_MISMATCH"):
                        handoff_mod.recover(
                            {"role_id": "pilot", "next_owner": next_owner, "attempt_id": "rec-bad-claim"},
                            cfg=cfg,
                            protocol=proto_bad_claim,
                        )
                self.assertEqual(len(proto_bad_claim.calls), 1)
                # Verify 0.18.1 close contract selected + inject crash during project() -> retry reconciles!
                native_dead = lambda *a: (
                    {"daemonVersion": "0.18.1", "serverId": "s1"}
                    if a == ("daemon-status",)
                    else {"Provider": "claude", "Status": "closed", "Archived": True, "PendingPermissions": []}
                )
                with patch.object(handoff_mod, "project", side_effect=RuntimeError("crash after recover-transfer")):
                    with self.assertRaises(RuntimeError):
                        handoff_mod.recover(
                            {"role_id": "pilot", "next_owner": next_owner, "attempt_id": "rec-crash"},
                            cfg=cfg,
                            native_call=native_dead,
                            inspect=lambda pid: None,
                            users=lambda _p: [],
                            protocol=proto_ok,
                        )
                # Broker now has epoch=2 owned by next_owner; retry with same attempt finishes idempotently!
                self.assertEqual(proto_ok.role_record["ownership_epoch"], 2)
                self.assertEqual(proto_ok.role_record["owner"], next_owner)
                healed = handoff_mod.recover(
                    {"role_id": "pilot", "next_owner": next_owner, "attempt_id": "rec-crash"},
                    cfg=cfg,
                    native_call=lambda *a: (_ for _ in ()).throw(AssertionError("should reconcile committed transfer")),
                    protocol=proto_ok,
                )
                self.assertEqual(healed["status"], "recovered")
                self.assertEqual(ade_claims.read_claim("c1")["owner"]["agent"], "a_succ")

            # Strict bool "false" on abandon_unprocessed in recover(retire=True)
            root_rf, _sdrf, cfg_rf, rec_rf, _p, _n = self._env_setup(tmp + "-rf", resource_free=True)
            proto_rf = _FakeProtocol(role_record=rec_rf, pending_inbox=1)
            dead_nat = lambda *a: (
                {"daemonVersion": "0.14.0", "serverId": "s1"}
                if a == ("daemon-status",)
                else {"Provider": "claude", "Status": "closed", "Archived": True, "PendingPermissions": []}
            )
            with self.assertRaisesRegex(coord.CoordinationError, "UNPROCESSED_INBOX_BLOCKS_RETIRE"):
                handoff_mod.recover(
                    {"role_id": "pilot", "retire": True, "abandon_unprocessed": "false", "attempt_id": "ret-str-false"},
                    cfg=cfg_rf,
                    native_call=dead_nat,
                    protocol=proto_rf,
                )

            # Codex P1 (4751182906): require positive runtime-retirement evidence during recovery
            Path(cfg_rf["generation_manifest"]).write_text(json.dumps({"generation": "g1", "reconciled": True}))
            cfg_no_rt = copy.deepcopy(cfg_rf)
            cfg_no_rt["roles"]["pilot"].pop("runtime", None)
            proto_no_ev = _FakeProtocol(role_record=rec_rf)
            dead_no_contract = lambda *a: (
                {"daemonVersion": "0.14.0", "serverId": "s1"}
                if a == ("daemon-status",)
                else {"Provider": "claude", "Status": "idle", "Archived": True, "PendingPermissions": []}
            )
            with self.assertRaisesRegex(coord.CoordinationError, "BOUND_PROVIDER_RETIREMENT_CONTRACT_REQUIRED"):
                handoff_mod.recover(
                    {"role_id": "pilot", "next_owner": _n, "attempt_id": "rec-no-proof"},
                    cfg=cfg_no_rt,
                    native_call=dead_no_contract,
                    protocol=proto_no_ev,
                )
            # With explicit stopped process birth identity on request.runtime -> succeeds cleanly!
            out_proc = handoff_mod.recover(
                {
                    "role_id": "pilot",
                    "next_owner": _n,
                    "attempt_id": "rec-proc-proof",
                    "runtime": {
                        "owner": _p,
                        "ownership_epoch": 1,
                        "processes": [{"pid": 99991, "pgid": 99991, "birth": "b_dead", "boot": "boot1"}],
                    },
                },
                cfg=cfg_no_rt,
                native_call=dead_no_contract,
                inspect=lambda _pid: None,
                protocol=_FakeProtocol(role_record=rec_rf),
            )
            self.assertEqual(out_proc["status"], "recovered")

            # Codex P2 (4751182915): omitting attempt_id scopes defaults per ownership_epoch across multiple recoveries
            _r2, _sd2, cfg_ep, rec_ep, _p2, next1 = self._env_setup(tmp + "-ep", resource_free=True)
            next2 = {"host": "h1", "server": "s1", "agent": "a_succ2"}
            proto_ep = _FakeProtocol(role_record=rec_ep)
            ep1 = handoff_mod.recover(
                {"role_id": "pilot", "next_owner": next1},
                cfg=cfg_ep,
                native_call=dead_nat,
                protocol=proto_ep,
            )
            self.assertEqual(ep1["role"]["record"]["ownership_epoch"], 2)
            ep2 = handoff_mod.recover(
                {"role_id": "pilot", "next_owner": next2},
                cfg=cfg_ep,
                native_call=dead_nat,
                protocol=proto_ep,
            )
            self.assertEqual(ep2["status"], "recovered")
            self.assertEqual(ep2["role"]["record"]["ownership_epoch"], 3)
            self.assertEqual(ep2["role"]["record"]["owner"], next2)


if __name__ == "__main__":
    unittest.main()


def test_voluntary_retirement_is_owner_bound_and_retryable(tmp_path, monkeypatch):
    import pytest
    import ade_request_archive as archive

    owner = {"agent": "owner", "host": "host", "server": "server"}
    record = {"role_id": "site", "generation": "g", "owner": owner,
              "ownership_epoch": 1, "state": "active", "bindings": [],
              "controlled_pilot": False}
    cfg = {"generation": "g", "state_dir": str(tmp_path),
           "identity": {"host": "host", "server": "server"},
           "roles": {"site": {}}, "claims": {}}
    broker = _FakeProtocol(role_record=record)
    outbox = []
    late_operation = {"record": {"state": "UNKNOWN"}}

    def protocol(command, args, **kwargs):
        if command == "outbox status":
            return outbox
        result = broker(command, args, **kwargs)
        if command == "role transition":
            broker.ops = [late_operation]
        return result

    def native(command, *_):
        return {"daemonVersion": "1", "serverId": "server"} if command == "daemon-status" else {
            "Id": "owner", "Archived": False, "Status": "running",
        }

    monkeypatch.setattr(handoff_mod, "local_role_claims", lambda *_, **__: [])
    request = {"role_id": "site"}
    monkeypatch.setenv("PASEO_AGENT_ID", "another")
    with pytest.raises(coord.CoordinationError, match="CURRENT_OWNER_REQUIRED"):
        handoff_mod.voluntary_retire(request, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    monkeypatch.setenv("PASEO_AGENT_ID", "owner")
    outbox.append({"role": "site", "stage": "local-buffered", "intent": '{"payload":{}}'})
    with pytest.raises(coord.CoordinationError, match="OUTBOX_NOT_FLUSHED"):
        handoff_mod.voluntary_retire(request, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"
    outbox.clear()

    with pytest.raises(coord.CoordinationError, match="SHARED_OPERATION_UNKNOWN"):
        handoff_mod.voluntary_retire(request, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "draining"
    assert not any(command == "role retire" for command, *_ in broker.calls)
    broker.ops.clear()
    result = handoff_mod.voluntary_retire(request, cfg=cfg, protocol=protocol, native_call=native)
    assert result == handoff_mod.voluntary_retire(request, cfg=cfg, protocol=protocol, native_call=native)
    assert archive._role_transition_proven(result["record"], "owner")
    assert result["record"]["retirement"]["kind"] == "voluntary"
    assert "processes_stopped" not in result["record"]["retirement"]
    assert "jobs_stopped" not in result["record"]["retirement"]
    assert sum(command == "role retire" for command, *_ in broker.calls) == 1


def test_voluntary_retire_passes_caller_owner_and_blocks_unresolved_assignments(tmp_path, monkeypatch):
    import pytest

    owner = {"agent": "owner", "host": "host", "server": "server"}
    record = {"role_id": "site", "generation": "g", "owner": owner,
              "ownership_epoch": 1, "state": "active", "bindings": [],
              "controlled_pilot": False}
    cfg = {"generation": "g", "state_dir": str(tmp_path),
           "identity": {"host": "host", "server": "server"},
           "roles": {"site": {}}, "claims": {}, "assignments": {}}
    broker = _FakeProtocol(role_record=record)
    pending_path = tmp_path / "pending_assignments.json"

    def protocol(command, args, **kwargs):
        if command == "outbox status":
            return []
        return broker(command, args, **kwargs)

    def native(command, *_):
        return {"daemonVersion": "1", "serverId": "server"} if command == "daemon-status" else {
            "Id": "owner", "Archived": False, "Status": "running",
        }

    monkeypatch.setattr(handoff_mod, "local_role_claims", lambda *_, **__: [])
    monkeypatch.setenv("PASEO_AGENT_ID", "owner")

    # (a) Corrupt pending_assignments.json fails closed before draining.
    pending_path.write_text("{", encoding="utf-8")
    os.chmod(pending_path, 0o600)
    with pytest.raises(coord.CoordinationError, match="ASSIGNMENT_STATE_UNKNOWN"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    # (a) Pending assignment targeting role blocks before draining.
    pending_path.write_text(json.dumps([{"role_id": "site", "worker_id": "w1", "message_id": "m1"}]), encoding="utf-8")
    os.chmod(pending_path, 0o600)
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"
    pending_path.unlink()

    # (b) Broker unresolved assignment blocks before draining.
    broker.unresolved_assignments = [{"worker_id": "w1", "message_id": "m1", "kind": "initial", "revision": 5}]
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"
    broker.unresolved_assignments = []

    # (c) Static assignment without message_id blocks before draining.
    cfg["assignments"] = {"w_static": {"recipient_role": "site"}}
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    # (c) Static assignment without processed receipt blocks before draining.
    cfg["assignments"] = {"w_static": {"recipient_role": "site", "message_id": "m_static"}}
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    # (c) Mismatched report sender, missing sender, non-dict payload, rejected disposition, and wrong generation all block.
    valid_receipt = {
        "revision": 11,
        "record": {
            "generation": "g", "role_id": "site", "message_id": "m_static",
            "stage": "processed", "disposition": "done",
        },
    }
    valid_report = {
        "revision": 10,
        "record": {
            "report": {
                "role_id": "site", "message_id": "m_static",
                "payload": {"sender": "w_static"},
            },
        },
    }
    broker.receipts[("site", "m_static", "processed")] = copy.deepcopy(valid_receipt)
    broker.reports[("site", "m_static")] = {"record": {"report": {"role_id": "site", "message_id": "m_static", "payload": {"sender": "other_worker"}}}}
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    broker.reports[("site", "m_static")] = {"record": {"report": {"role_id": "site", "message_id": "m_static", "payload": {}}}}
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    broker.reports[("site", "m_static")] = {"record": {"report": {"role_id": "site", "message_id": "m_static", "payload": "ok"}}}
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    broker.reports[("site", "m_static")] = copy.deepcopy(valid_report)
    broker.receipts[("site", "m_static", "processed")] = {
        "revision": 11,
        "record": {**valid_receipt["record"], "disposition": "rejected"},
    }
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    broker.receipts[("site", "m_static", "processed")] = {
        "revision": 11,
        "record": {**valid_receipt["record"], "generation": "old_gen"},
    }
    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert broker.role_record["state"] == "active"

    # Matching processed receipt + generation + sender lets drain start, then post-drain pending assignment blocks retire.
    broker.receipts[("site", "m_static", "processed")] = copy.deepcopy(valid_receipt)
    broker.reports[("site", "m_static")] = copy.deepcopy(valid_report)

    def protocol_post_drain(command, args, **kwargs):
        if command == "outbox status":
            return []
        res = broker(command, args, **kwargs)
        if command == "role transition":
            broker.unresolved_assignments = [{"worker_id": "w2", "message_id": "m2", "kind": "round", "revision": 12}]
        return res

    with pytest.raises(coord.CoordinationError, match="UNRESOLVED_ASSIGNMENTS_BLOCK_RETIRE"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol_post_drain, native_call=native)
    assert broker.role_record["state"] == "draining"
    assert not any(cmd == "role retire" for cmd, *_ in broker.calls)

    # Clear post-drain blocker and verify retry commits retirement with caller_owner on both calls.
    broker.unresolved_assignments = []
    retired = handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert retired["record"]["state"] == "retired"
    transition_calls = [args for cmd, args, _ in broker.calls if cmd == "role transition"]
    retire_calls = [args for cmd, args, _ in broker.calls if cmd == "role retire"]
    assert len(transition_calls) == 1 and transition_calls[0]["caller_owner"] == owner
    assert len(retire_calls) == 1 and retire_calls[0]["caller_owner"] == owner


def test_voluntary_retire_writes_admission_marker_before_post_drain_outbox_and_blocks_outgoing(tmp_path, monkeypatch):
    import pytest

    owner = {"agent": "owner", "host": "host", "server": "server"}
    record = {"role_id": "site", "generation": "g", "owner": owner,
              "ownership_epoch": 1, "state": "active", "bindings": [],
              "controlled_pilot": False}
    cfg = {"generation": "g", "state_dir": str(tmp_path),
           "identity": {"host": "host", "server": "server"},
           "roles": {"site": {}}, "claims": {}, "assignments": {}}
    broker = _FakeProtocol(role_record=record)
    marker_path = handoff_mod.admission_marker_path(tmp_path, "site")
    observed_after_drain = []
    drained = {"seen": False}

    def protocol(command, args, **kwargs):
        if command == "outbox status":
            if drained["seen"]:
                marker = json.loads(marker_path.read_text(encoding="utf-8")) if marker_path.exists() else None
                observed_after_drain.append(marker)
                return [{"role": "other_role", "stage": "local-buffered", "intent": json.dumps({"payload": {"sender": "owner"}})}]
            return []
        res = broker(command, args, **kwargs)
        if command == "role transition":
            drained["seen"] = True
        return res

    def native(command, *_):
        return {"daemonVersion": "1", "serverId": "server"} if command == "daemon-status" else {
            "Id": "owner", "Archived": False, "Status": "running",
        }

    monkeypatch.setattr(handoff_mod, "local_role_claims", lambda *_, **__: [])
    monkeypatch.setenv("PASEO_AGENT_ID", "owner")

    with pytest.raises(coord.CoordinationError, match="OUTBOX_NOT_FLUSHED"):
        handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol, native_call=native)
    assert len(observed_after_drain) == 1
    assert observed_after_drain[0] is not None
    assert observed_after_drain[0]["state"] == "draining"
    assert observed_after_drain[0]["attempt_id"] == "voluntary-retire"
    assert observed_after_drain[0]["voluntary_retirement"] is True
    assert not any(cmd == "role retire" for cmd, *_ in broker.calls)

    def protocol_clean(command, args, **kwargs):
        if command == "outbox status":
            return []
        return broker(command, args, **kwargs)

    retired = handoff_mod.voluntary_retire({"role_id": "site"}, cfg=cfg, protocol=protocol_clean, native_call=native)
    assert retired["record"]["state"] == "retired"
    final_marker = json.loads(marker_path.read_text(encoding="utf-8"))
    assert final_marker["state"] == "retired"
    assert final_marker["role_retired"] is True
    assert final_marker["voluntary_retirement"] is True


def test_recover_transfer_and_retire_clear_voluntary_retirement_on_dead_owner(tmp_path, monkeypatch):
    helper = HandoffRecoverTests()
    for retire in (False, True):
        subdir = tmp_path / ("retire" if retire else "transfer")
        root, state_dir, cfg, rec, _prior, next_owner = helper._env_setup(subdir, resource_free=True)
        rec["state"] = "draining"
        rec["voluntary_retirement"] = True
        broker = _FakeProtocol(role_record=rec)
        native_dead = lambda *a: (
            {"daemonVersion": "0.14.0", "serverId": "s1"}
            if a == ("daemon-status",)
            else {"Provider": "claude", "Status": "closed", "Archived": True, "PendingPermissions": []}
        )
        req = {"role_id": "pilot", "attempt_id": "voluntary-retire" if retire else f"rec-vol-{retire}"}
        if retire:
            req["retire"] = True
        else:
            req["next_owner"] = next_owner
        with patch.dict(os.environ, {"ADE_STATE_DIR": str(root / "claims")}), patch.object(
            coord, "config", return_value=cfg
        ), patch.object(coord, "snapshot", side_effect=lambda *a, _broker=broker, **kw: _broker.current_snap()):
            out = handoff_mod.recover(
                req, cfg=cfg, native_call=native_dead, inspect=lambda _pid: None, users=lambda _p: [], protocol=broker,
            )
        assert "voluntary_retirement" not in broker.role_record
        if retire:
            assert out["status"] == "retired"
            assert broker.role_record["state"] == "retired"
            marker = json.loads(handoff_mod.admission_marker_path(state_dir, "pilot").read_text(encoding="utf-8"))
            assert marker["role_retired"] is True
            assert "voluntary_retirement" not in marker
        else:
            assert out["status"] == "recovered"
            assert broker.role_record["state"] == "active"
            assert broker.role_record["owner"] == next_owner
