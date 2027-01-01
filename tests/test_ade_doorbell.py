"""Exercise disk-first admission and acknowledgment without a live daemon."""
import json
import os
import stat
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "claude" / "hooks"))
import ade_doorbell as bell
import doorbell_inbox_hook as hook

SENDER = "1c232db7-1200-44ba-8227-f95ce32bc026"
TARGET = "cf5e24ba-1610-45d5-ad94-4dc2b2263722"
SUCCESSOR = "4403cc64-4417-4d78-89e2-d741236b3145"
REQUEST = "591881dc-a3ce-45df-b538-e3a21d715232"
REQUEST_2 = "691881dc-a3ce-45df-b538-e3a21d715232"
REQUEST_3 = "791881dc-a3ce-45df-b538-e3a21d715232"
T0 = datetime(2026, 12, 10, 20, 0, 0, tzinfo=timezone.utc)


class Daemon:
    target = SimpleNamespace(ws_url="ws://127.0.0.1:7263/ws")

    def __init__(self, root):
        self.root = root
        self.calls = []
        self.cards = {}
        self.labels = {}
        self.titles = {}
        self.names = {}
        self.providers = {}
        self.compacting = {}
        self.can_steer = {}
        self.server_info = {"features": {"agentMessageQueue": True}, "forkBuild": bell.PROTECTED_FORK}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def fetch_agent(self, ident):
        info = {
            "id": ident,
            "archivedAt": None,
            "pendingPermissions": self.cards.get(ident, []),
            "labels": self.labels.get(ident, {}),
            "provider": self.providers.get(ident, "antigravity/gemini-4-neon"),
        }
        if ident in self.titles:
            info["title"] = self.titles[ident]
        if ident in self.names:
            info["name"] = self.names[ident]
        if ident in self.compacting:
            info["isCompacting"] = self.compacting[ident]
        if ident in self.can_steer:
            info["canSteer"] = self.can_steer[ident]
        return info

    def rpc(self, message, **kwargs):
        req_id = message["messageId"]
        request = self.root / req_id / "request.json"
        receipt = self.root / req_id / "receipt.json"
        req_data = json.loads(request.read_text())
        assert req_data["prompt"]
        assert json.loads(receipt.read_text())["submission"] == "unknown"
        assert stat.S_IMODE(request.stat().st_mode) == stat.S_IMODE(receipt.stat().st_mode) == 0o600
        assert message["type"] == "send_agent_message_request"
        assert message["activeTurnBehavior"] == "queue"
        assert message["sourceAgentId"] == SENDER
        assert req_data["prompt"] not in message["text"]
        assert kwargs == {"expected_type": "send_agent_message_response", "timeout": 30}
        self.calls.append(message)
        return {"agentId": message["agentId"], "accepted": True, "deliveryStatus": "queued",
                "messageId": req_id}, []


@pytest.fixture
def world(tmp_path, monkeypatch):
    root = (tmp_path / "private state").resolve()
    daemon = Daemon(root)
    monkeypatch.setenv("PASEO_HOME", str(tmp_path / "paseo-home"))
    monkeypatch.delenv("ADE_PEER_TRUST_CONFIG", raising=False)
    monkeypatch.setattr(bell.ade_coord, "role_for", lambda _: None)
    monkeypatch.setattr(bell.ade_send_guard, "guard", lambda target, **_: bell.ade_send_guard.Decision("pass", target))
    return root, daemon


def send(root, daemon):
    return bell.send_request(root, daemon, SENDER, TARGET, "read the code", REQUEST)


def test_persists_before_queuing_and_replays_receipt_without_another_send(world):
    root, daemon = world
    receipt = send(root, daemon)
    assert receipt["submission"] == "accepted" and receipt["paseo_status"] == "queued"
    assert send(root, daemon) == receipt
    assert len(daemon.calls) == 1
    with pytest.raises(bell.DoorbellError, match="different content"):
        bell.send_request(root, daemon, SENDER, TARGET, "other prompt", REQUEST)
    assert len(daemon.calls) == 1


def test_ambiguous_send_is_never_retried(world, monkeypatch):
    root, daemon = world
    execute = daemon.rpc

    def timeout(message, **kwargs):
        execute(message, **kwargs)
        raise bell.paseo_client.DaemonError("outcome unknown")

    monkeypatch.setattr(daemon, "rpc", timeout)
    receipt = send(root, daemon)
    assert receipt["submission"] == "unknown"
    assert send(root, daemon) == receipt
    assert len(daemon.calls) == 1


def test_pending_card_delays_admission_without_using_request_id(world):
    root, daemon = world
    daemon.cards[TARGET] = [{"id": "operator-card"}]
    with pytest.raises(bell.DoorbellError, match="pending card"):
        send(root, daemon)
    assert not daemon.calls and not (root / REQUEST).exists()
    daemon.cards[TARGET] = []
    assert send(root, daemon)["submission"] == "accepted"


def test_only_the_resolved_recipient_can_write_the_ack(world, monkeypatch):
    root, daemon = world
    monkeypatch.setattr(bell.ade_send_guard, "guard",
                        lambda *_, **__: bell.ade_send_guard.Decision("redirect", SUCCESSOR))
    receipt = send(root, daemon)
    assert receipt["requested_target"] == TARGET and receipt["target"] == SUCCESSOR
    with pytest.raises(bell.DoorbellError, match="named recipient"):
        bell.acknowledge(root, daemon, TARGET, REQUEST)
    ack = bell.acknowledge(root, daemon, SUCCESSOR, REQUEST)
    assert ack == json.loads(Path(receipt["ack_path"]).read_text())
    assert ack["status"] == "acknowledged"


def test_refuses_unsupported_daemon_and_self_redirect_before_writing(world, monkeypatch):
    root, daemon = world
    supported = daemon.server_info
    daemon.server_info = {"features": {"agentMessageQueue": True}}
    with pytest.raises(bell.DoorbellError, match="cannot guarantee"):
        send(root, daemon)
    daemon.server_info = supported
    monkeypatch.setattr(bell.ade_send_guard, "guard",
                        lambda *_, **__: bell.ade_send_guard.Decision("redirect", SENDER))
    with pytest.raises(bell.DoorbellError, match="must target another agent"):
        send(root, daemon)
    assert not daemon.calls and not (root / REQUEST).exists()


def test_staging_failure_leaves_the_request_id_reusable(world, monkeypatch):
    root, daemon = world
    write = bell.write_atomic_json

    def fail_receipt(path, payload):
        if path.name == "receipt.json":
            raise bell.ArchiveRequestError("test disk error")
        write(path, payload)

    with monkeypatch.context() as patch:
        patch.setattr(bell, "write_atomic_json", fail_receipt)
        with pytest.raises(bell.ArchiveRequestError, match="test disk error"):
            send(root, daemon)
    assert not daemon.calls and not (root / REQUEST).exists()
    assert send(root, daemon)["submission"] == "accepted"


def test_class0_control_enforces_ade_lead_lineage_and_local_transport(world):
    root, daemon = world
    with pytest.raises(bell.DoorbellError, match="ade.lead lineage"):
        bell.send_request(root, daemon, SENDER, TARGET, "stop now", REQUEST,
                          delivery_class=0, authority="control", now=T0)
    with pytest.raises(bell.DoorbellError, match="origin_transport=local"):
        bell.send_request(root, daemon, SENDER, TARGET, "stop now", REQUEST,
                          delivery_class=0, authority="safety", origin_transport="nats", now=T0)
    daemon.labels[TARGET] = {"ade.lead": SENDER}
    receipt = bell.send_request(root, daemon, SENDER, TARGET, "stop now", REQUEST,
                                delivery_class=0, authority="control", now=T0)
    assert receipt["submission"] == "accepted" and receipt["delivery_class"] == 0
    # Class 0 surfaces immediately (0s wait)
    inbox = bell.check_inbox(root, daemon, TARGET, now=T0)
    assert inbox["eligible"] is True
    assert [i["id"] for i in inbox["items"]] == [REQUEST]
    # If ade.lead lineage is revoked later, check_inbox refuses to surface it
    daemon.labels[TARGET] = {}
    revoked = bell.check_inbox(root, daemon, TARGET, now=T0)
    assert revoked["items"] == []


def test_aging_coalescing_and_class3_default_600s(world):
    root, daemon = world
    bell.send_request(root, daemon, SENDER, TARGET, "blocking question", REQUEST,
                      delivery_class=1, now=T0)
    bell.send_request(root, daemon, SENDER, TARGET, "done report", REQUEST_2,
                      delivery_class=2, now=T0)
    bell.send_request(root, daemon, SENDER, TARGET, "fyi ack", REQUEST_3,
                      delivery_class=3, now=T0)
    # At +60s nothing has aged enough
    assert bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=60))["items"] == []
    # At +120s Class 1 surfaces; Class 2 waits until 240s; Class 3 waits until 600s
    at_120 = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=120))
    assert [i["id"] for i in at_120["items"]] == [REQUEST]
    # At +240s Class 1 and Class 2 coalesce into one ordered batch; Class 3 still not due
    at_240 = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=240))
    assert [i["id"] for i in at_240["items"]] == [REQUEST, REQUEST_2]
    at_599 = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=599))
    assert [i["id"] for i in at_599["items"]] == [REQUEST, REQUEST_2]
    # At +600s the Class 3 item joins the same ordered batch (operator ruling 2026-12-17)
    at_600 = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=600))
    assert [(i["id"], i["delivery_class"], i["max_queue_wait_s"]) for i in at_600["items"]] == [
        (REQUEST, 1, 120), (REQUEST_2, 2, 240), (REQUEST_3, 3, 600),
    ]


def test_class3_override_and_explicit_queue_only(world):
    root, daemon = world
    bell.send_request(root, daemon, SENDER, TARGET, "slow fyi", REQUEST,
                      delivery_class=3, max_queue_wait_s=900, now=T0)
    bell.send_request(root, daemon, SENDER, TARGET, "never mid-turn", REQUEST_2,
                      delivery_class=3, max_queue_wait_s=bell.QUEUE_ONLY, now=T0)
    stored = json.loads((root / REQUEST / "request.json").read_text())
    assert stored["max_queue_wait_s"] == 900
    stored_qo = json.loads((root / REQUEST_2 / "request.json").read_text())
    assert stored_qo["max_queue_wait_s"] is None  # null, never Infinity, on disk
    # Safe retry of the queue-only request replays the receipt
    assert bell.send_request(root, daemon, SENDER, TARGET, "never mid-turn", REQUEST_2,
                             delivery_class=3, max_queue_wait_s=bell.QUEUE_ONLY, now=T0)["max_queue_wait_s"] is None
    with pytest.raises(bell.DoorbellError, match="different content"):
        bell.send_request(root, daemon, SENDER, TARGET, "never mid-turn", REQUEST_2,
                          delivery_class=3, now=T0)
    # Override below the 600 s floor, and queue-only on other classes, are rejected
    with pytest.raises(bell.DoorbellError, match="Class 3 must be >= 600"):
        bell.send_request(root, daemon, SENDER, TARGET, "early", REQUEST_3,
                          delivery_class=3, max_queue_wait_s=599, now=T0)
    for cls in (0, 1, 2):
        with pytest.raises(bell.DoorbellError, match="only Class 3"):
            bell.send_request(root, daemon, SENDER, TARGET, "qo", REQUEST_3, delivery_class=cls,
                              authority="operator" if cls == 0 else None,
                              max_queue_wait_s=bell.QUEUE_ONLY, now=T0)
    with pytest.raises(bell.DoorbellError, match="non-negative finite"):
        bell.send_request(root, daemon, SENDER, TARGET, "nan", REQUEST_3,
                          delivery_class=3, max_queue_wait_s=float("nan"), now=T0)
    # 600 s: the override waits to 900 s; the queue-only item never surfaces
    at_600 = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=600))
    assert at_600["items"] == []
    at_900 = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=900))
    assert [i["id"] for i in at_900["items"]] == [REQUEST]
    far = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(days=3))
    assert [i["id"] for i in far["items"]] == [REQUEST]
    # A tampered Class 3 record below the floor or with Infinity never surfaces
    req_path = root / REQUEST / "request.json"
    tampered = json.loads(req_path.read_text())
    tampered["max_queue_wait_s"] = 0
    bell.write_atomic_json(req_path, tampered)
    assert bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(days=3))["items"] == []
    tampered["max_queue_wait_s"] = float("inf")
    req_path.write_text(json.dumps(tampered))
    assert bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(days=3))["items"] == []


def test_class3_keeps_guards_and_transport_exclusion(world):
    root, daemon = world
    bell.send_request(root, daemon, SENDER, TARGET, "local c3", REQUEST,
                      delivery_class=3, origin_transport="local", now=T0)
    for transport in ("cloud", "nats", "holepunch", "github"):
        bell.send_request(root, daemon, SENDER, TARGET, f"{transport} c3", str(uuid.uuid4()),
                          delivery_class=3, origin_transport=transport, now=T0)
    due = T0 + timedelta(seconds=600)
    assert [i["id"] for i in bell.check_inbox(root, daemon, TARGET, now=due)["items"]] == [REQUEST]
    daemon.labels[TARGET] = {"ade.nosteer_until": bell.utc_now_iso(due + timedelta(seconds=60))}
    assert bell.check_inbox(root, daemon, TARGET, now=due)["reason"] == "nosteer_until"
    daemon.labels[TARGET] = {}
    daemon.cards[TARGET] = [{"id": "ask-1"}]
    assert bell.check_inbox(root, daemon, TARGET, now=due)["reason"] == "pending_permission"


def test_inbox_enforces_pending_cards_nosteer_external_review_and_transports(world):
    root, daemon = world
    bell.send_request(root, daemon, SENDER, TARGET, "local c1", REQUEST,
                      delivery_class=1, origin_transport="local", now=T0)
    bell.send_request(root, daemon, SENDER, TARGET, "cloud c1", REQUEST_2,
                      delivery_class=1, origin_transport="cloud", now=T0)
    due = T0 + timedelta(seconds=180)
    # Cloud transport never surfaces even when aged
    assert [i["id"] for i in bell.check_inbox(root, daemon, TARGET, now=due)["items"]] == [REQUEST]

    # Pending permission blocks recipient fail-closed
    daemon.cards[TARGET] = [{"id": "ask-1"}]
    res = bell.check_inbox(root, daemon, TARGET, now=due)
    assert res["eligible"] is False and res["reason"] == "pending_permission" and res["items"] == []
    daemon.cards[TARGET] = []

    # Future or invalid ade.nosteer_until blocks fail-closed; expired allows
    daemon.labels[TARGET] = {"ade.nosteer_until": "2026-12-10T21:00:00Z"}
    res = bell.check_inbox(root, daemon, TARGET, now=due)
    assert res["eligible"] is False and res["reason"] == "nosteer_until" and res["items"] == []
    daemon.labels[TARGET] = {"ade.nosteer_until": "not-a-timestamp"}
    res = bell.check_inbox(root, daemon, TARGET, now=due)
    assert res["eligible"] is False and res["reason"] == "invalid_nosteer_until" and res["items"] == []
    daemon.labels[TARGET] = {"ade.nosteer_until": "2026-12-10T19:00:00Z"}
    assert [i["id"] for i in bell.check_inbox(root, daemon, TARGET, now=due)["items"]] == [REQUEST]

    # External reviewer recipient or sender never surfaces
    daemon.labels[TARGET] = {"ade.kind": "external-review"}
    res = bell.check_inbox(root, daemon, TARGET, now=due)
    assert res["eligible"] is False and res["reason"] == "external_review" and res["items"] == []
    daemon.labels[TARGET] = {}
    daemon.labels[SENDER] = {"ade.kind": "external-review"}
    assert bell.check_inbox(root, daemon, TARGET, now=due)["items"] == []


def test_only_non_steerable_phase_and_posttooluse_hook_dedupe(world, monkeypatch):
    root, daemon = world
    bell.send_request(root, daemon, SENDER, TARGET, "secret prompt body NEVER INLINE", REQUEST,
                      delivery_class=1, now=T0)
    due = T0 + timedelta(seconds=180)
    # Steerable Claude outside Compact is skipped when only_non_steerable=True
    daemon.providers[TARGET] = "claude/sonnet-5-5"
    res = bell.check_inbox(root, daemon, TARGET, now=due, only_non_steerable=True)
    assert res["eligible"] is False and res["reason"] == "native_steer_supported"
    # Codex during Compact IS eligible
    daemon.providers[TARGET] = "codex/gpt-6.1-sol"
    daemon.compacting[TARGET] = True
    monkeypatch.setenv("PASEO_AGENT_ID", TARGET)
    monkeypatch.setenv("ADE_DOORBELL_STATE_DIR", str(root))
    monkeypatch.delenv("ADE_DOORBELL_HOOK_ALL", raising=False)
    # Pin time inside check_inbox via monkeypatch
    orig_check = bell.check_inbox
    monkeypatch.setattr(bell, "check_inbox", lambda *a, **kw: orig_check(*a, **{"now": due, **kw}))
    out = hook.run_hook(json.dumps({"tool_name": "Bash"}), ws_factory=lambda: daemon)
    assert out is not None
    ctx = out["hookSpecificOutput"]["additionalContext"]
    assert "{inbox}" in ctx and REQUEST in ctx
    assert "secret prompt body NEVER INLINE" not in ctx
    # Second PostToolUse call does NOT re-emit already surfaced item
    assert hook.run_hook(json.dumps({"tool_name": "Bash"}), ws_factory=lambda: daemon) is None


def test_hook_fast_path_subprocess_exits_quietly_without_daemon(tmp_path):
    empty_dir = tmp_path / "empty-doorbell"
    env = dict(os.environ, PASEO_AGENT_ID=TARGET, ADE_DOORBELL_STATE_DIR=str(empty_dir))
    hook_path = Path(__file__).resolve().parents[1] / "claude" / "hooks" / "doorbell_inbox_hook.py"
    proc = subprocess.run([sys.executable, str(hook_path)], input="{}", text=True, capture_output=True, env=env)
    assert proc.returncode == 0 and proc.stdout == "" and proc.stderr == ""


def test_r2_security_hardening_and_edge_cases(world, monkeypatch):
    root, daemon = world
    # H1: non-string label values and empty/whitespace/naive ade.nosteer_until fail closed
    bell.send_request(root, daemon, SENDER, TARGET, "c1", REQUEST, delivery_class=1, now=T0)
    due = T0 + timedelta(seconds=180)
    daemon.labels[TARGET] = {"ade.nosteer_until": 9999999999}
    assert bell.check_inbox(root, daemon, TARGET, now=due)["reason"] == "invalid_labels"
    daemon.labels[TARGET] = {"ade.nosteer_until": ""}
    assert bell.check_inbox(root, daemon, TARGET, now=due)["reason"] == "invalid_nosteer_until"
    daemon.labels[TARGET] = {"ade.nosteer_until": "   "}
    assert bell.check_inbox(root, daemon, TARGET, now=due)["reason"] == "invalid_nosteer_until"
    daemon.labels[TARGET] = {"ade.nosteer_until": "2026-12-10T21:00:00"}  # naive (no tz)
    assert bell.check_inbox(root, daemon, TARGET, now=due)["reason"] == "invalid_nosteer_until"
    daemon.labels[TARGET] = {}

    # H2: Class 1/2 sub-floor wait, float/bool class, and non-Class 0 authority rejected
    with pytest.raises(bell.DoorbellError, match="must be >= 240"):
        bell.send_request(root, daemon, SENDER, TARGET, "bypass", REQUEST_2,
                          delivery_class=2, max_queue_wait_s=0, now=T0)
    with pytest.raises(bell.DoorbellError, match="must be >= 120"):
        bell.send_request(root, daemon, SENDER, TARGET, "bypass", REQUEST_2,
                          delivery_class=1, max_queue_wait_s=30, now=T0)
    with pytest.raises(bell.DoorbellError, match="only permitted on Class 0"):
        bell.send_request(root, daemon, SENDER, TARGET, "spoof", REQUEST_2,
                          delivery_class=2, authority="operator", now=T0)
    with pytest.raises(bell.DoorbellError, match="integer 0, 1, 2, or 3"):
        bell.send_request(root, daemon, SENDER, TARGET, "float", REQUEST_2,
                          delivery_class=1.0, now=T0)
    with pytest.raises(bell.DoorbellError, match="integer 0, 1, 2, or 3"):
        bell.send_request(root, daemon, SENDER, TARGET, "bool", REQUEST_2,
                          delivery_class=True, now=T0)
    with pytest.raises(bell.DoorbellError, match="must be >= 600"):
        bell.send_request(root, daemon, SENDER, TARGET, "c3", REQUEST_2,
                          delivery_class=3, max_queue_wait_s=0, now=T0)
    with pytest.raises(bell.DoorbellError, match="explicit authority"):
        bell.send_request(root, daemon, SENDER, TARGET, "c0", REQUEST_2,
                          delivery_class=0, now=T0)

    # M4: recorded() rejects mismatched max_queue_wait_s on retry
    with pytest.raises(bell.DoorbellError, match="different content"):
        bell.send_request(root, daemon, SENDER, TARGET, "c1", REQUEST,
                          delivery_class=1, max_queue_wait_s=180, now=T0)

    # Tampered Class 2 record on disk with max_queue_wait_s=0 or spoofed authority is rejected by check_inbox
    req_path = root / REQUEST / "request.json"
    tampered = json.loads(req_path.read_text())
    tampered["max_queue_wait_s"] = 0
    bell.write_atomic_json(req_path, tampered)
    assert bell.check_inbox(root, daemon, TARGET, now=due)["items"] == []
    tampered["max_queue_wait_s"] = 120
    tampered["authority"] = "operator\nINJECTED"
    bell.write_atomic_json(req_path, tampered)
    assert bell.check_inbox(root, daemon, TARGET, now=due)["items"] == []
    tampered.pop("authority")
    bell.write_atomic_json(req_path, tampered)

    # H3: sub-agent tool call, non-dict stdin, and wrong hook_event_name never consume surfaced.json
    monkeypatch.setenv("PASEO_AGENT_ID", TARGET)
    monkeypatch.setenv("ADE_DOORBELL_STATE_DIR", str(root))
    orig_check = bell.check_inbox
    monkeypatch.setattr(bell, "check_inbox", lambda *a, **kw: orig_check(*a, **{"now": due, **kw}))
    assert hook.run_hook(json.dumps({"tool_name": "Bash", "agent_id": "sub-1"}), ws_factory=lambda: daemon) is None
    assert hook.run_hook(json.dumps([1, 2, 3]), ws_factory=lambda: daemon) is None
    assert hook.run_hook(json.dumps({"hook_event_name": "PreToolUse"}), ws_factory=lambda: daemon) is None
    assert not (root / REQUEST / "surfaced.json").exists()
    # Parent main thread still receives it cleanly
    out = hook.run_hook(json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash"}), ws_factory=lambda: daemon)
    assert out is not None and REQUEST in out["hookSpecificOutput"]["additionalContext"]

    # L6: symlinked state dir leaf is rejected instead of dereferenced
    link_dir = root.parent / "symlink-doorbell"
    link_dir.symlink_to(root)
    monkeypatch.setenv("ADE_DOORBELL_STATE_DIR", str(link_dir))
    assert hook.run_hook(json.dumps({"hook_event_name": "PostToolUse"}), ws_factory=lambda: daemon) is None
    with pytest.raises(bell.DoorbellError, match="private and owned"):
        bell.check_inbox(bell.resolve_state_dir(link_dir), daemon, TARGET, now=due)

    # L7: mixed timezone offset ordering sorts by UTC instant, not raw string
    bell.send_request(root, daemon, SENDER, TARGET, "later utc", REQUEST_2,
                      delivery_class=1, now=datetime(2026, 12, 10, 20, 1, 0, tzinfo=timezone.utc))
    r2_path = root / REQUEST_2 / "request.json"
    r2 = json.loads(r2_path.read_text())
    r2["created_at"] = "2026-12-10T22:01:00+02:00"  # 20:01Z (lexicographically > 20:00Z)
    bell.write_atomic_json(r2_path, r2)
    bell.send_request(root, daemon, SENDER, TARGET, "earlier utc", REQUEST_3,
                      delivery_class=1, now=datetime(2026, 12, 10, 20, 0, 30, tzinfo=timezone.utc))
    r3_path = root / REQUEST_3 / "request.json"
    r3 = json.loads(r3_path.read_text())
    r3["created_at"] = "2026-12-10T23:00:30+03:00"  # 20:00:30Z (earlier than 20:01Z even though '23:' > '22:')
    bell.write_atomic_json(r3_path, r3)
    ordered = bell.check_inbox(root, daemon, TARGET, now=T0 + timedelta(seconds=300), mark_surfaced=False)
    ids = [i["id"] for i in ordered["items"]]
    assert ids.index(REQUEST_3) < ids.index(REQUEST_2)


def test_peer_trust_sensitive_classifier_blocks_titles_ids_and_offline_records(world, tmp_path, monkeypatch):
    root, daemon = world
    bell.send_request(root, daemon, SENDER, TARGET, "c1", REQUEST, delivery_class=1, now=T0)
    due = T0 + timedelta(seconds=180)

    # Title matching config/peer-trust.toml [sensitive].title_patterns blocks both send_request Class 0 and check_inbox
    daemon.titles[TARGET] = "PR adversary reviewer"
    with pytest.raises(bell.DoorbellError, match="external-review"):
        bell.send_request(root, daemon, SENDER, TARGET, "stop", REQUEST_2,
                          delivery_class=0, authority="safety", now=T0)
    res = bell.check_inbox(root, daemon, TARGET, now=due)
    assert res["eligible"] is False and res["reason"] == "external_review" and res["items"] == []
    daemon.titles.clear()

    # Sender title matching peer-trust pattern blocks surfacing and Class 0 sends
    daemon.names[SENDER] = "GitHub injection triage"
    with pytest.raises(bell.DoorbellError, match="external-review"):
        bell.send_request(root, daemon, SENDER, TARGET, "stop", REQUEST_2,
                          delivery_class=0, authority="safety", now=T0)
    assert bell.check_inbox(root, daemon, TARGET, now=due)["items"] == []
    daemon.names.clear()

    # Explicit [sensitive].ids in ADE_PEER_TRUST_CONFIG blocks even with neutral title/labels
    cfg = tmp_path / "peer-trust.toml"
    cfg.write_text(f'[sensitive]\nids = ["{SENDER}"]\ntitle_patterns = ["adversary"]\n', encoding="utf-8")
    monkeypatch.setenv("ADE_PEER_TRUST_CONFIG", str(cfg))
    with pytest.raises(bell.DoorbellError, match="external-review"):
        bell.send_request(root, daemon, SENDER, TARGET, "stop", REQUEST_2,
                          delivery_class=0, authority="safety", now=T0)
    assert bell.check_inbox(root, daemon, TARGET, now=due)["items"] == []
    monkeypatch.delenv("ADE_PEER_TRUST_CONFIG", raising=False)

    # Offline Paseo agent record under PASEO_HOME/agents/*/ID.json catches label/title omitted from live fetch_agent
    paseo_agents = tmp_path / "paseo-home" / "agents" / "wks_1"
    paseo_agents.mkdir(parents=True)
    (paseo_agents / f"{TARGET}.json").write_text(
        json.dumps({"id": TARGET, "title": "regular", "labels": {"ade.kind": "external-review"}}),
        encoding="utf-8",
    )
    res = bell.check_inbox(root, daemon, TARGET, now=due)
    assert res["eligible"] is False and res["reason"] == "external_review" and res["items"] == []


def test_legacy_v1_request_replays_cleanly_on_retry(world):
    root, daemon = world
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = root / REQUEST
    folder.mkdir(mode=0o700)
    legacy_request = {
        "schema_version": 1,
        "id": REQUEST,
        "sender": SENDER,
        "requested_target": TARGET,
        "target": TARGET,
        "prompt": "legacy prompt",
        "ack_path": str(folder / "ack.json"),
    }
    legacy_receipt = {
        "schema_version": 1,
        "id": REQUEST,
        "sender": SENDER,
        "requested_target": TARGET,
        "target": TARGET,
        "request_path": str(folder / "request.json"),
        "receipt_path": str(folder / "receipt.json"),
        "ack_path": str(folder / "ack.json"),
        "submission": "accepted",
        "paseo_status": "queued",
    }
    bell.write_atomic_json(folder / "request.json", legacy_request)
    bell.write_atomic_json(folder / "receipt.json", legacy_receipt)

    # Safe retry with default parameters replays the legacy receipt without calling Paseo
    assert bell.send_request(root, daemon, SENDER, TARGET, "legacy prompt", REQUEST) == legacy_receipt
    assert daemon.calls == []

    # Retrying with changed prompt or non-default delivery metadata still fails closed
    with pytest.raises(bell.DoorbellError, match="different content"):
        bell.send_request(root, daemon, SENDER, TARGET, "different prompt", REQUEST)
    with pytest.raises(bell.DoorbellError, match="different content"):
        bell.send_request(root, daemon, SENDER, TARGET, "legacy prompt", REQUEST, delivery_class=1)
    with pytest.raises(bell.DoorbellError, match="different content"):
        bell.send_request(root, daemon, SENDER, TARGET, "legacy prompt", REQUEST, max_queue_wait_s=300)
    with pytest.raises(bell.DoorbellError, match="different content"):
        bell.send_request(root, daemon, SENDER, TARGET, "legacy prompt", REQUEST, origin_transport="cloud")


def test_settings_template_registers_doorbell_inbox_hook_in_posttooluse_only():
    tmpl_path = Path(__file__).resolve().parents[1] / "agents" / "claude" / "settings.json.tmpl"
    data = json.loads(tmpl_path.read_text(encoding="utf-8").replace("{{ .home }}", "/home/example"))
    post_cmds = [h["command"] for g in data["hooks"]["PostToolUse"] for h in g["hooks"]]
    assert any("doorbell_inbox_hook.py" in cmd for cmd in post_cmds)
    for event, groups in data["hooks"].items():
        if event == "PostToolUse":
            continue
        cmds = [h["command"] for g in groups for h in g["hooks"]]
        assert not any("doorbell_inbox_hook.py" in cmd for cmd in cmds), f"unexpected registration in {event}"


def _write_fallback_peer_trust_config(tmp_path: Path, mode: str) -> Path:
    cfg = tmp_path / f"peer-trust-{mode}.toml"
    if mode == "missing":
        return cfg
    if mode == "invalid":
        cfg.write_text("[sensitive\ntitle_patterns = [\n", encoding="utf-8")
        return cfg
    if mode == "empty_table":
        cfg.write_text("[sensitive]\n", encoding="utf-8")
        return cfg
    if mode == "empty_lists":
        cfg.write_text("[sensitive]\nids = []\ntitle_patterns = []\n", encoding="utf-8")
        return cfg
    raise ValueError(f"unknown fallback config mode: {mode}")


@pytest.mark.parametrize("mode", ["missing", "invalid", "empty_table", "empty_lists"])
def test_default_sensitive_patterns_fallback_matching(tmp_path, monkeypatch, mode):
    cfg = _write_fallback_peer_trust_config(tmp_path, mode)
    monkeypatch.setenv("ADE_PEER_TRUST_CONFIG", str(cfg))
    monkeypatch.setenv("PASEO_HOME", str(tmp_path / "paseo-home"))

    ids, compiled = bell._peer_trust_sensitive_config()
    assert ids == set()
    assert [p.pattern for p in compiled] == list(bell.DEFAULT_SENSITIVE_PATTERNS)

    internal_titles = (
        "CI failure triage",
        "flake triage",
        "bug triage",
        "triage-notes",
        "mypr-triage",
        "pr-triage2",
        "triage_pr2",
        "expr-triage",
        "triage_prd",
        "CI: triage",
        "bug: triage",
    )
    for title in internal_titles:
        assert not bell.is_external_review({"id": TARGET, "title": title}, ident=TARGET), (
            f"mode={mode} falsely flagged {title!r}"
        )

    sensitive_titles = (
        "PR triage",
        "prs-triage",
        "issue_triage",
        "issues triage",
        "external triage",
        "untrusted-triage",
        "triage pr",
        "triage-issues",
        "external_pr_triage",
        "pr_triage_worker",
        "my_pr_triage",
        "triage_pr_123",
        "untrusted_triage_bot",
        "triage-external",
        "triage: PR #123",
        "pr/triage",
        "injection",
        "review-pr",
        "pr-review",
        "adversary",
    )
    for title in sensitive_titles:
        assert bell.is_external_review({"id": TARGET, "title": title}, ident=TARGET), (
            f"mode={mode} missed sensitive title {title!r}"
        )
