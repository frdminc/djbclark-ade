"""Chain repair at role enrollment, with the real completion-notice entry point."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_coord as coord  # noqa: E402


def _id(n):
    return str(UUID(int=n))


LEAD, PRED, FOREIGN, WORKER, OTHER, ARCHIVED, RETIRED, EXISTING, STATIC, PENDING, CLOSED, CHILD_LEAD = (
    _id(n) for n in range(1, 13)
)
ROLE = "chain_role"


def _row(agent, lead=None, **labels):
    return {"id": agent, "status": "running", "labels": {"ade.lead": lead, **labels}}


class TestAdeCoordChainRebind(unittest.TestCase):
    def setUp(self):
        self._stack = contextlib.ExitStack()
        self.addCleanup(self._stack.close)
        tmp_path = Path(self._stack.enter_context(tempfile.TemporaryDirectory()))
        home = tmp_path / "paseo"
        state = tmp_path / "self-session"
        state.mkdir()
        (state / f"handoff-{PRED}.json").write_text(json.dumps({
            "home": str(home), "kind": "handoff", "status": "archived",
            "predecessor": PRED, "successor": LEAD, "ack": {"agent_id": LEAD},
        }))
        self._stack.enter_context(mock.patch.dict(os.environ, {
            "PASEO_HOME": str(home),
            "ADE_SELF_SESSION_STATE": str(state),
            "PASEO_AGENT_ID": LEAD,
        }))
        self.cfg = {
            "generation": "g1", "identity": {"host": "h1", "server": "s1"},
            "state_dir": str(tmp_path / "coord"), "roles": {ROLE: {}}, "aliases": {},
            "assignments": {STATIC: {"recipient_role": "static_role", "message_id": "kept"}},
        }
        self.snap = {"record": {
            "role_id": ROLE, "generation": "g1", "owner": {**self.cfg["identity"], "agent": LEAD},
            "state": "active", "ownership_epoch": 2,
        }, "revision": 1}
        self.rows = [
            _row(LEAD, PRED), _row(PRED, LEAD) | {"archived": True}, _row(WORKER, PRED),
            _row(OTHER, FOREIGN), _row(ARCHIVED, LEAD) | {"archived": True},
            _row(RETIRED, LEAD, **{"ade.retired": "1"}), _row(CLOSED, PRED) | {"status": "closed"},
            _row(EXISTING, PRED), _row(STATIC, LEAD), _row(PENDING, PRED),
            _row(CHILD_LEAD, PRED, **{"ade.box": "LEAD"}),
        ]
        self.assignments = {EXISTING: {"revision": 1, "record": {
            "recipient_role": ROLE, "message_id": "original-footer", "ownership_epoch": 1,
        }}}
        self.created = []

        def call(command, request, *, cfg):
            if command == "role enroll":
                cfg["aliases"][LEAD] = ROLE
                return {"role": self.snap}
            if command == "role get":
                return self.snap
            if command == "assignment get":
                assignment = self.assignments.get(request["worker_id"])
                if assignment and request.get("message_id", assignment["record"]["message_id"]) == assignment["record"]["message_id"]:
                    return assignment
                return None
            if command == "role assign-worker":
                worker = request["worker_id"]
                if worker in self.assignments:
                    assert self.assignments[worker]["record"]["message_id"] == request["message_id"]
                    return self.assignments[worker]
                self.created.append(worker)
                self.assignments[worker] = {"revision": 2, "record": {
                    "recipient_role": ROLE, "message_id": request["message_id"],
                    "ownership_epoch": self.snap["record"]["ownership_epoch"],
                }}
                return self.assignments[worker]
            assert command == "report publish"
            report = request["report"]
            assert report["message_id"] == self.assignments[report["payload"]["sender"]]["record"]["message_id"]
            return {"revision": 5}

        self._stack.enter_context(mock.patch.object(coord, "config", side_effect=lambda **kw: self.cfg))
        self._stack.enter_context(mock.patch.object(coord, "call", side_effect=call))
        self._stack.enter_context(mock.patch.object(coord, "_list_chain_agents", side_effect=lambda _home: self.rows))
        coord.queue_pending_assignment(self.cfg, ROLE, PENDING, "queued-footer")

    def test_enroll_repairs_completed_chain_and_completion_cli_uses_original_requester(self):
        enrolled = coord.enroll_role({"owner": LEAD, "role_id": ROLE})
        self.assertEqual(enrolled["worker_rebind"], {
            "bound": [WORKER, PENDING], "skipped": {EXISTING: "already-assigned", STATIC: "static-other-role"},
            "warnings": [],
        })
        self.assertEqual(set(self.assignments), {WORKER, PENDING, EXISTING})
        self.assertNotIn(PRED, self.cfg["aliases"])

        loader = importlib.machinery.SourceFileLoader("chain_completion_notice", str(ROOT / "bin" / "completion-notice"))
        mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(mod)
        fallback_sends = []
        with (
            mock.patch.object(mod, "_coord", return_value=coord),
            mock.patch.object(mod, "guard_target", side_effect=lambda req, paseo: (LEAD if req == PRED else req, None)),
            mock.patch.object(mod, "run_send", side_effect=lambda argv: (fallback_sends.append(list(argv)), (5, json.dumps({"status": "queued"}), ""))[1]),
        ):
            def send(worker, *extra):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mod.main(["--send", "--requester", PRED, "--title", "work", "--status", "done",
                                   "--sender", worker, *extra])
                return rc, json.loads(buf.getvalue())

            for w, extra in [(WORKER, []), (PENDING, ["--msg-id", "queued-footer"]),
                             (EXISTING, ["--msg-id", "original-footer"])]:
                rc, obj = send(w, *extra)
                self.assertEqual(rc, 0)
                self.assertEqual(obj["status"], "broker-accepted")
                self.assertEqual(obj["route"], "broker")
                self.assertEqual(obj["msg_id"], self.assignments[w]["record"]["message_id"])
            self.assertEqual(fallback_sends, [])
            with self.assertRaisesRegex(coord.CoordinationError, "PRODUCER_ASSIGNMENT_REQUIRED"):
                coord.notice(PRED, OTHER, title="work", detail="done", report=None, msg_id=None)
            with self.assertRaisesRegex(coord.CoordinationError, "PRODUCER_ASSIGNMENT_REQUIRED"):
                coord.notice(PRED, WORKER, title="work", detail="done", report=None, msg_id="unassigned-round")
            rc_other, obj_other = send(OTHER)
            self.assertEqual(rc_other, 5)
            self.assertEqual(obj_other["route"], "paseo-fallback")
            self.assertEqual(obj_other["broker_error"], "PRODUCER_ASSIGNMENT_REQUIRED")
            rc_round, obj_round = send(WORKER, "--msg-id", "unassigned-round")
            self.assertEqual(rc_round, 5)
            self.assertEqual(obj_round["route"], "paseo-fallback")
            self.assertEqual(obj_round["msg_id"], "unassigned-round")
            self.assertEqual(len(fallback_sends), 2)

        retried = coord.enroll_role({"owner": LEAD, "role_id": ROLE})["worker_rebind"]
        self.assertEqual(retried["bound"], [])
        self.assertEqual(set(retried["skipped"]), {WORKER, PENDING, EXISTING, STATIC})
        self.assertEqual(self.created, [WORKER, PENDING])

    def test_rebind_rejects_non_owner_and_owner_fenced_after_discovery(self):
        self.assertTrue(coord.rebind_chain_workers(ROLE, FOREIGN)["warnings"])
        self.assertTrue(coord.rebind_chain_workers(ROLE, None)["warnings"])

        list_agents = coord._list_chain_agents

        def advance_epoch(home):
            self.snap["record"]["ownership_epoch"] += 1
            return list_agents(home)

        with mock.patch.object(coord, "_list_chain_agents", side_effect=advance_epoch):
            result = coord.rebind_chain_workers(ROLE, LEAD)
        self.assertEqual(result["bound"], [])
        self.assertEqual(self.created, [])
        self.assertEqual(result["warnings"], [f"Could not verify or bind producer for {WORKER}"])

    def test_rebind_does_not_use_chain_labels_without_a_completed_edge(self):
        rows = [
            _row(LEAD, **{"ade.chain": FOREIGN}),
            _row(OTHER, FOREIGN, **{"ade.chain": FOREIGN}),
        ]
        with mock.patch.object(coord, "_list_chain_agents", return_value=rows):
            self.assertEqual(
                coord.rebind_chain_workers(ROLE, LEAD, cfg=self.cfg),
                {"bound": [], "skipped": {}, "warnings": []},
            )
        self.assertEqual(self.created, [])

    def test_enrollment_reports_broker_binding_failure_without_losing_enrollment(self):
        broker_call = coord.call

        def unavailable(command, request, *, cfg):
            if command == "role assign-worker":
                raise coord.CoordinationError("private broker diagnostics")
            return broker_call(command, request, cfg=cfg)

        with mock.patch.object(coord, "call", side_effect=unavailable):
            enrolled = coord.enroll_role({"owner": LEAD, "role_id": ROLE})
        self.assertEqual(enrolled["role"]["record"]["owner"]["agent"], LEAD)
        self.assertEqual(enrolled["worker_rebind"]["warnings"], [f"Could not verify or bind producer for {WORKER}"])
        self.assertEqual(set(self.assignments), {EXISTING})
        self.assertEqual(self.created, [])

    def test_rebind_excludes_external_review_reads_disk_labels_and_defers_recent_launch(self):
        from datetime import datetime, timezone

        ext_reviewer, disk_worker, recent_worker = _id(20), _id(21), _id(22)
        home = Path(os.environ["PASEO_HOME"])
        ws_dir = home / "agents" / "wks_1"
        ws_dir.mkdir(parents=True)
        (ws_dir / f"{disk_worker}.json").write_text(json.dumps({"labels": {"ade.lead": PRED}}))
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = [
            {"id": LEAD, "status": "running", "labels": {}},
            _row(ext_reviewer, PRED, **{"ade.kind": "external-review"}),
            {"id": disk_worker, "status": "running"},  # omits labels; loaded from disk fallback
            {**_row(recent_worker, LEAD), "created": now_iso},  # brand-new launch by active lead
        ]
        with mock.patch.object(coord, "_list_chain_agents", return_value=rows):
            res = coord.rebind_chain_workers(ROLE, LEAD, cfg=self.cfg)
        self.assertEqual(res["bound"], [disk_worker])
        self.assertEqual(res["skipped"], {
            ext_reviewer: "external-review",
            recent_worker: "launch-in-flight",
        })
        self.assertNotIn(ext_reviewer, self.assignments)
        self.assertNotIn(recent_worker, self.assignments)
        self.assertIn(disk_worker, self.assignments)


if __name__ == "__main__":
    unittest.main()
