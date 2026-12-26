"""Registered-host identity, succession and send/ack regressions."""

import json
from pathlib import Path
import runpy
import sys
from types import MappingProxyType
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import ade_lead_of as lead_of
import ade_lead_succession as succession
import ade_send_guard as send_guard
from ade_paseo_client import AgentNotFoundError, DaemonError, WsClient
from ade_paseo_fleet import AmbiguousAgentError, Fleet
from ade_send_guard import guard_registered, send_registered

LOCAL, REMOTE = "srv_local", "srv_remote"
SENDER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
OLD = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
NEW = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
FINAL = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
BIN = Path(__file__).resolve().parents[1] / "bin"


def agent(ident, *, archived=False, status="idle", labels=None):
    return {
        "id": ident, "archivedAt": "2026-12-01T00:00:00Z" if archived else None,
        "status": status, "labels": labels or {}, "cwd": "/src/project",
        "workspaceId": "wks_project", "title": "LEAD project",
    }


def host(server, rows):
    def fetch(ident):
        if ident not in rows:
            raise AgentNotFoundError(ident)
        return rows[ident]

    ws = Mock(server_info={"serverId": server}, spec=WsClient)
    ws.fetch_agent.side_effect = fetch
    ws.fetch_agents.side_effect = lambda **_: list(rows.values())
    ws.fetch_workspaces.return_value = [{"id": "wks_project", "name": f"LEAD {server}"}]
    ws.send_agent_message.return_value = {"accepted": True, "deliveryStatus": "queued"}
    return ws


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    local = {SENDER: agent(SENDER)}
    remote = {}
    root = host(LOCAL, local)
    peer = host(REMOTE, remote)
    root.routed.return_value = Mock()
    root.routed.return_value.__enter__ = Mock(return_value=peer)
    root.routed.return_value.__exit__ = Mock(return_value=None)
    root.host_directory.return_value = {
        "self": {"serverId": LOCAL},
        "hosts": [{"serverId": REMOTE, "enabled": True, "status": "online"}],
    }
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(tmp_path))
    with patch.object(succession._coord(), "message_owner_address", return_value=None):
        with Fleet(Mock(websocket=Mock(return_value=root))) as view:
            yield view, local, remote, peer


@pytest.mark.parametrize("old_archived", [True, False])
def test_remote_retirement_and_cross_host_transfer_follow_verified_addresses(fleet, old_archived):
    view, local, remote, peer = fleet
    remote[OLD] = agent(OLD, archived=old_archived, labels={"ade.retired": "1", "ade.retired_to": NEW})
    remote[NEW] = agent(NEW, archived=True, labels={"ade.predecessor": OLD, "ade.chain": OLD})
    local[FINAL] = agent(FINAL, status="closed", labels={"ade.transferred_from": f"{REMOTE}:{NEW}"})
    route = guard_registered(OLD, view)
    assert (route.action, route.target, route.server_id) == ("redirect", FINAL, LOCAL)
    assert view.inspect(FINAL)["Archived"] is False
    peer.send_agent_message.assert_not_called()


def test_send_is_pinned_to_broker_server_even_when_the_uuid_is_present_locally(fleet):
    view, local, remote, peer = fleet
    local[NEW] = agent(NEW)
    remote[NEW] = agent(NEW, status="closed")
    with pytest.raises(AmbiguousAgentError):
        view.inspect(NEW)
    with patch.object(succession._coord(), "message_owner_address",
                      return_value={"agent": NEW, "server": REMOTE}):
        route = guard_registered(OLD, view)
    receipt = send_registered(view, route, "hello", sender=SENDER, message_id="msg")
    assert receipt == {"status": "queued", "agent_id": NEW, "server_id": REMOTE, "message_id": "msg"}
    peer.send_agent_message.assert_called_once_with(NEW, "hello", sender=SENDER, sender_server=LOCAL, message_id="msg")


def test_transfer_label_does_not_redirect_a_live_or_unconfirmed_source(fleet):
    view, local, remote, _ = fleet
    local[OLD] = agent(OLD, status="closed")
    remote[NEW] = agent(NEW, labels={"ade.transferred_from": f"{LOCAL}:{OLD}"})
    assert (guard_registered(OLD, view).target, guard_registered(OLD, view).server_id) == (OLD, LOCAL)
    del local[OLD]
    assert guard_registered(OLD, view).action == "refuse"


def test_legacy_guard_requires_a_registered_route_for_remote_agents(fleet, monkeypatch):
    view, _, remote, peer = fleet
    remote[NEW] = agent(NEW)
    monkeypatch.setattr("ade_paseo_fleet.Fleet", lambda _client: view)
    monkeypatch.setattr(send_guard, "paseo_inspect", lambda *_args, **_kw: view.root.fetch_agent)
    decision = send_guard.guard(NEW, env={})
    assert decision.action == "refuse" and decision.server_id == REMOTE
    assert "use ade-send-registered" in decision.reason
    peer.send_agent_message.assert_not_called()


def test_legacy_guard_does_not_send_to_a_local_duplicate_of_a_remote_broker_owner(fleet, monkeypatch):
    view, local, remote, _ = fleet
    local[NEW] = agent(NEW)
    remote[NEW] = agent(NEW)
    client = Mock()
    transport = Mock()
    transport.__enter__ = Mock(return_value=view.root)
    transport.__exit__ = Mock(return_value=None)
    client.websocket.return_value = transport
    monkeypatch.setattr("ade_paseo_client.PaseoClient", lambda **_kw: client)
    monkeypatch.setattr(send_guard, "_local_server_id", lambda *_a, **_k: LOCAL)
    with patch.object(succession._coord(), "message_owner_address",
                      return_value={"agent": NEW, "server": REMOTE}):
        decision = send_guard.guard(NEW, env={})
    assert decision.action == "refuse" and decision.server_id == REMOTE
    assert "broker owner" in decision.reason


def test_ack_requires_matching_agent_server_and_agent_message_provenance(fleet):
    view, _, _, _ = fleet
    expected = f"ack {SENDER} msg"
    view.root.fetch_agent_timeline.return_value = {"entries": [
        {"item": {"type": "user_message", "text": expected}},
        {"item": {"agentMessage": {"event": "message", "sender": {"id": OLD, "serverId": LOCAL}, "text": expected}}},
    ]}
    kwargs = dict(sender=SENDER, peer=OLD, peer_server=REMOTE, message_id="msg")
    assert view.received_ack(**kwargs) is False
    view.root.fetch_agent_timeline.return_value["entries"].append(
        {"item": {"agentMessage": {"event": "message", "sender": {"id": OLD, "serverId": REMOTE}, "text": expected}}},
    )
    assert view.received_ack(**kwargs) is True


def test_ade_send_cli_reports_acceptance_separately_from_ack(fleet, monkeypatch, capsys):
    view, _, remote, peer = fleet
    remote[NEW] = agent(NEW)
    monkeypatch.setenv("PASEO_AGENT_ID", SENDER)
    main = runpy.run_path(str(BIN / "ade-send-registered"))["main"]
    monkeypatch.setitem(main.__globals__, "Fleet", lambda: view)
    assert main([NEW, "--prompt", "test"]) == 5
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["status"] == "queued" and receipt["server_id"] == REMOTE
    sent = peer.send_agent_message.call_args.args[1]
    assert f"ack {SENDER} {receipt['message_id']}" in sent
    view.root.fetch_agent_timeline.return_value = {"entries": []}
    assert main([NEW, "--check-ack", receipt["message_id"], "--peer-server", REMOTE]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "unconfirmed"
    assert main([OLD, "--prompt", "unreachable"]) == 4
    assert peer.send_agent_message.call_count == 1


def test_completion_notice_registered_host_send_and_lead_ack(fleet, monkeypatch, capsys):
    view, _, remote, peer = fleet
    remote[NEW] = agent(NEW)
    monkeypatch.setenv("PASEO_AGENT_ID", SENDER)
    monkeypatch.setattr("ade_paseo_fleet.Fleet", lambda: view)
    main = runpy.run_path(str(BIN / "completion-notice"))["main"]
    coord = Mock()
    coord.notice.return_value = None
    coord.intake.return_value = None
    monkeypatch.setitem(main.__globals__, "_coord", lambda: coord)
    assert main([
        "--send", "--registered-hosts", "--requester", NEW, "--title", "Test",
        "--status", "DONE", "--msg-id", "msg",
    ]) == 5
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["server_id"] == REMOTE and receipt["msg_id"] == "msg"
    assert main([
        "--lead-ack", "--registered-hosts", "--worker", NEW, "--msg-id", "msg",
        "--no-wait-post-ack",
    ]) == 0
    assert json.loads(capsys.readouterr().out)["routes"] == ["prompt"]
    assert peer.send_agent_message.call_args.args == (NEW, f"ack {NEW} msg")


def test_remote_lead_uses_the_matching_server_workspace(fleet, tmp_path):
    view, _, remote, _ = fleet
    remote[NEW] = agent(NEW, labels={"ade.repo": "project", "ade.box": "LEAD"})
    result = lead_of.resolve_repo_lead(
        "project", fleet=view, inspect=view.inspect,
        list_agents=view.agents, list_workspaces=view.workspaces,
        repo_leads_dir=tmp_path, env={},
    )
    assert result["lead"] == NEW and result["verified"] is False
    assert result["server_id"] == REMOTE and result["window"] == "LEAD srv_remote"


def test_host_tunnel_frames_reuse_the_local_connection_without_forwarding_auth():
    root = WsClient(auth=("localCredential", str(uuid4())))
    transport = Mock()
    root._ws = transport
    root.rpc = Mock(return_value=({"routeId": "route"}, []))

    def routed(kind, **payload):
        return {"type": "session", "message": {"type": kind, "payload": {
            "subscriptionId": "route", **payload,
        }}}

    transport.recv_json.side_effect = [
        routed("hosts.route.frame", data=json.dumps({
            "type": "session", "message": {"type": "status", "payload": {
                "status": "server_info", "serverId": REMOTE,
            }},
        })),
    ]
    with root.routed(REMOTE) as peer:
        assert peer.server_info["serverId"] == REMOTE
    hello, close = [args[0]["message"] for args, _ in transport.send_json.call_args_list]
    assert hello["type"] == "hosts.route.frame.request"
    assert "auth" not in json.loads(hello["data"])
    assert close["type"] == "hosts.route.close.request"


def lead_row(*, state="active", owner=NEW, owner_server=REMOTE, predecessor=OLD):
    return {
        "repo": "project", "state": state,
        "owner": {"agent_id": owner, "server_id": owner_server},
        "predecessor": {"agent_id": predecessor},
    }


def test_registered_guard_refuses_when_the_fleet_lead_authority_is_unreadable(fleet, monkeypatch):
    view, _, remote, peer = fleet
    remote[NEW] = agent(NEW)
    monkeypatch.setattr(send_guard, "_read_fleet_leads", lambda *_a, **_k: (None, "fleet_coord_unavailable"))
    route = guard_registered(NEW, view)
    assert route.action == "refuse" and "authority unavailable" in route.reason
    peer.send_agent_message.assert_not_called()


def test_registered_guard_refuses_a_lead_that_is_mid_transfer(fleet):
    view, _, remote, peer = fleet
    remote[NEW] = agent(NEW)
    remote[OLD] = agent(OLD)
    leads = [lead_row(state="transferring")]
    for target in (NEW, OLD):
        route = guard_registered(target, view, fleet_leads=leads)
        assert route.action == "refuse" and "transferring" in route.reason
    peer.send_agent_message.assert_not_called()


def test_registered_guard_redirects_a_predecessor_only_to_a_verified_live_successor(fleet):
    view, _, remote, peer = fleet
    remote[OLD] = agent(OLD)
    remote[NEW] = agent(NEW)
    leads = [lead_row()]
    route = guard_registered(OLD, view, fleet_leads=leads)
    assert (route.action, route.target, route.server_id) == ("redirect", NEW, REMOTE)
    remote[NEW] = agent(NEW, archived=True)
    assert guard_registered(OLD, view, fleet_leads=leads).action == "refuse"
    del remote[NEW]
    assert guard_registered(OLD, view, fleet_leads=leads).action == "refuse"
    peer.send_agent_message.assert_not_called()


def test_registered_guard_refuses_a_chained_fleet_redirect(fleet):
    view, _, remote, _ = fleet
    remote[OLD] = agent(OLD)
    remote[NEW] = agent(NEW)
    leads = [lead_row(), lead_row(owner=FINAL, owner_server=LOCAL, predecessor=NEW)]
    route = guard_registered(OLD, view, fleet_leads=leads)
    assert route.action == "refuse" and "chained" in route.reason


def test_ade_send_registered_cli_runs_the_fleet_fence_before_queueing(fleet, monkeypatch, capsys):
    view, _, remote, peer = fleet
    remote[OLD] = agent(OLD)
    remote[NEW] = agent(NEW)
    monkeypatch.setenv("PASEO_AGENT_ID", SENDER)
    main = runpy.run_path(str(BIN / "ade-send-registered"))["main"]
    monkeypatch.setitem(main.__globals__, "Fleet", lambda: view)
    monkeypatch.setattr(send_guard, "_read_fleet_leads", lambda *_a, **_k: (None, "fleet_coord_unavailable"))
    assert main([NEW, "--prompt", "x"]) == 4
    monkeypatch.setattr(send_guard, "_read_fleet_leads", lambda *_a, **_k: ([lead_row(state="transferring")], None))
    assert main([OLD, "--prompt", "x"]) == 4
    peer.send_agent_message.assert_not_called()
    monkeypatch.setattr(send_guard, "_read_fleet_leads", lambda *_a, **_k: ([lead_row()], None))
    assert main([OLD, "--prompt", "x"]) == 5
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["agent_id"] == NEW
    assert peer.send_agent_message.call_args.args[0] == NEW


def test_completion_notice_registered_paths_run_the_fleet_fence(fleet, monkeypatch, capsys):
    view, _, remote, peer = fleet
    remote[OLD] = agent(OLD)
    remote[NEW] = agent(NEW)
    monkeypatch.setenv("PASEO_AGENT_ID", SENDER)
    monkeypatch.setattr("ade_paseo_fleet.Fleet", lambda: view)
    monkeypatch.setattr(send_guard, "_read_fleet_leads", lambda *_a, **_k: ([lead_row(state="transferring")], None))
    main = runpy.run_path(str(BIN / "completion-notice"))["main"]
    coord = Mock()
    coord.notice.return_value = None
    coord.intake.return_value = None
    monkeypatch.setitem(main.__globals__, "_coord", lambda: coord)
    send = ["--send", "--registered-hosts", "--requester", OLD, "--title", "Test", "--status", "DONE", "--msg-id", "msg"]
    assert main(send) != 5
    ack = ["--lead-ack", "--registered-hosts", "--worker", OLD, "--msg-id", "msg", "--no-wait-post-ack"]
    assert main(ack) != 0
    peer.send_agent_message.assert_not_called()
    capsys.readouterr()


def test_fleet_host_name_reads_directory_metadata_for_self_and_peers():
    root = host(LOCAL, {SENDER: agent(SENDER)})
    root.host_directory.return_value = {
        "self": {"serverId": LOCAL, "name": "bigmac"},
        "hosts": [
            {"serverId": REMOTE, "name": "vps-hub", "enabled": True, "status": "online"},
            {"serverId": "srv_unnamed", "enabled": True, "status": "online"},
            {"serverId": "srv_dirty", "name": "bad\x1b[31mhost", "hostname": "mac.local", "enabled": True, "status": "online"},
            {"serverId": "srv_only_bad", "name": "evil host\n", "label": "localhost", "enabled": True, "status": "online"},
        ],
    }
    with Fleet(Mock(websocket=Mock(return_value=root))) as view:
        assert view.host_name(LOCAL) == "bigmac"
        assert view.host_name(REMOTE) == "vps-hub"
        assert view.host_name("srv_unnamed") is None
        assert view.host_name("srv_dirty") == "mac"
        assert view.host_name("srv_only_bad") is None
        assert view.host_name("srv_unknown") is None


@pytest.mark.parametrize(
    "server_info",
    [
        None,
        "bad",
        [],
        {},
        {"serverId": ""},
        {"serverId": "   "},
        {"serverId": " srv_local"},
        {"serverId": "srv_local "},
        {"serverId": "srv\nlocal"},
        {"serverId": "srv\x1blocal"},
        {"serverId": "srv\x7flocal"},
        {"serverId": "srv\x85local"},
        {"serverId": "srv\x9flocal"},
        {"serverId": ["srv_local"]},
        {"serverId": 123},
    ],
)
def test_enter_rejects_malformed_server_info(server_info):
    root = host(LOCAL, {SENDER: agent(SENDER)})
    root.server_info = server_info
    root.host_directory.return_value = {"self": {"serverId": LOCAL}, "hosts": []}
    with pytest.raises(DaemonError, match="identity mismatch"):
        Fleet(Mock(websocket=Mock(return_value=root))).__enter__()
    root.close.assert_called_once()


@pytest.mark.parametrize(
    "directory",
    [
        None,
        "bad",
        [],
        {"hosts": []},
        {"self": None, "hosts": []},
        {"self": "bad", "hosts": []},
        {"self": [], "hosts": []},
        {"self": {}, "hosts": []},
        {"self": {"serverId": REMOTE}, "hosts": []},
    ],
)
def test_enter_rejects_malformed_host_directory_identity(directory):
    root = host(LOCAL, {SENDER: agent(SENDER)})
    root.host_directory.return_value = directory
    with pytest.raises(DaemonError, match="identity mismatch"):
        Fleet(Mock(websocket=Mock(return_value=root))).__enter__()
    root.close.assert_called_once()


@pytest.mark.parametrize(
    "directory",
    [
        {"self": {"serverId": LOCAL}},
        {"self": {"serverId": LOCAL}, "hosts": None},
        {"self": {"serverId": LOCAL}, "hosts": "hosts"},
        {"self": {"serverId": LOCAL}, "hosts": b"hosts"},
        {"self": {"serverId": LOCAL}, "hosts": bytearray(b"hosts")},
        {"self": {"serverId": LOCAL}, "hosts": memoryview(b"hosts")},
        {"self": {"serverId": LOCAL}, "hosts": {}},
    ],
)
def test_enter_rejects_invalid_hosts_payload(directory):
    root = host(LOCAL, {SENDER: agent(SENDER)})
    root.host_directory.return_value = directory
    with pytest.raises(DaemonError, match="hosts payload is invalid"):
        Fleet(Mock(websocket=Mock(return_value=root))).__enter__()
    root.close.assert_called_once()


def test_enter_filters_invalid_host_rows_and_copies_mappings():
    root = host(LOCAL, {SENDER: agent(SENDER)})
    mutable_remote = {"serverId": REMOTE, "enabled": True, "status": "online", "name": "peer"}
    root.host_directory.return_value = {
        "self": MappingProxyType({"serverId": LOCAL, "name": "local-box"}),
        "hosts": [
            None,
            "bad",
            123,
            {"serverId": "srv_disabled", "enabled": False},
            {"serverId": "srv_truthy", "enabled": 1},
            {"serverId": "srv\nctrl", "enabled": True},
            {"serverId": " srv_pad ", "enabled": True},
            {"serverId": "srv\x7fdel", "enabled": True},
            {"serverId": "srv\x80c1", "enabled": True},
            {"serverId": ["unhashable"], "enabled": True},
            {"serverId": LOCAL, "enabled": True},
            mutable_remote,
        ],
    }
    with Fleet(Mock(websocket=Mock(return_value=root))) as view:
        mutable_remote["status"] = "offline"
        assert list(view.hosts) == [REMOTE]
        assert type(view.hosts[REMOTE]) is dict
        assert view.hosts[REMOTE]["status"] == "online"
        assert type(view.self_host) is dict


def test_enter_preserves_original_error_when_close_raises_oserror():
    root = host(LOCAL, {SENDER: agent(SENDER)})
    root.host_directory.side_effect = RuntimeError("directory boom")
    root.close.side_effect = OSError("close failed")
    with pytest.raises(RuntimeError, match="directory boom"):
        Fleet(Mock(websocket=Mock(return_value=root))).__enter__()
    root.close.assert_called_once()

    root2 = host(LOCAL, {SENDER: agent(SENDER)})
    root2.server_info = None
    root2.close.side_effect = OSError("close failed")
    with pytest.raises(DaemonError, match="identity mismatch"):
        Fleet(Mock(websocket=Mock(return_value=root2))).__enter__()
    root2.close.assert_called_once()


def test_enter_leaves_fleet_uninitialized_when_raw_hosts_iteration_fails():
    def failing_hosts():
        yield {"serverId": REMOTE, "enabled": True, "status": "online"}
        raise RuntimeError("mid-iter boom")

    root = host(LOCAL, {SENDER: agent(SENDER)})
    root.host_directory.return_value = {
        "self": {"serverId": LOCAL, "name": "local"},
        "hosts": failing_hosts(),
    }
    view = Fleet(Mock(websocket=Mock(return_value=root)))
    with pytest.raises(RuntimeError, match="mid-iter boom"):
        view.__enter__()
    root.close.assert_called_once()
    assert view.local_server is None
    assert view.self_host == {}
    assert view.hosts == {}
    assert view.unavailable == set()
    with pytest.raises(DaemonError, match="not an enabled registered host"):
        with view.connect(LOCAL):
            pass
    with pytest.raises(DaemonError, match="not initialized"):
        view.get(SENDER)


@pytest.mark.parametrize("bad_server", [None, 123, "", "srv\nlocal", "srv\x7f", "srv\x85", ["srv"]])
def test_host_name_rejects_invalid_server_id(fleet, bad_server):
    view, _, _, _ = fleet
    assert view.host_name(bad_server) is None


def test_host_name_handles_non_mapping_and_mapping_proxy_metadata(fleet):
    view, _, _, _ = fleet
    view.self_host = "bad"
    view.root.server_info = ["bad"]
    assert view.host_name(LOCAL) is None
    view.hosts[REMOTE] = "bad"
    assert view.host_name(REMOTE) is None
    view.self_host = MappingProxyType({"name": "alpha"})
    assert view.host_name(LOCAL) == "alpha"


@pytest.mark.parametrize(
    "bad_server",
    [None, 123, "", "   ", " srv_remote", "srv\nremote", "srv\x7f", "srv\x9f", ["unhashable"], {}],
)
def test_connect_rejects_invalid_or_unhashable_server(fleet, bad_server):
    view, _, _, _ = fleet
    with pytest.raises(DaemonError, match="not an enabled registered host"):
        with view.connect(bad_server):
            pass


@pytest.mark.parametrize("bad_info", [None, [], "bad", {}, {"serverId": LOCAL}])
def test_connect_rejects_malformed_or_mismatched_routed_server_info(fleet, bad_info):
    view, _, _, peer = fleet
    peer.server_info = bad_info
    with pytest.raises(DaemonError, match="different server identity"):
        with view.connect(REMOTE):
            pass


def test_uninitialized_fleet_rejects_connect_get_and_collect():
    root = host(LOCAL, {SENDER: agent(SENDER)})
    view = Fleet(Mock(websocket=Mock(return_value=root)))
    with pytest.raises(DaemonError, match="not an enabled registered host"):
        with view.connect(LOCAL):
            pass
    with pytest.raises(DaemonError, match="not initialized"):
        view.get(SENDER)
    with pytest.raises(DaemonError, match="not initialized"):
        view._collect(lambda ws: [])


@pytest.mark.parametrize("bad_id", [None, 123, [SENDER], {}, SENDER.upper(), "not-a-uuid"])
def test_get_rejects_non_str_or_invalid_agent_id(fleet, bad_id):
    view, _, _, _ = fleet
    with pytest.raises(LookupError, match="full lowercase agent UUID"):
        view.get(bad_id)


@pytest.mark.parametrize("bad_server", [[], {}, 123, " srv_remote", "srv\nremote", "srv\x80", False])
def test_get_rejects_invalid_or_unhashable_server(fleet, bad_server):
    view, _, _, _ = fleet
    with pytest.raises(DaemonError, match="not an enabled registered host"):
        view.get(SENDER, server=bad_server)


def test_get_empty_string_server_scans_all_hosts(fleet):
    view, _, remote, _ = fleet
    remote[NEW] = agent(NEW)
    assert view.get(NEW, server="")["serverId"] == REMOTE


@pytest.mark.parametrize("payload", [None, [], "bad", 123])
def test_get_treats_non_mapping_fetch_agent_payload_as_unavailable(fleet, payload):
    view, _, _, peer = fleet
    peer.fetch_agent.side_effect = None
    peer.fetch_agent.return_value = payload
    with pytest.raises(DaemonError, match="unreachable"):
        view.get(NEW, server=REMOTE)
    assert REMOTE in view.unavailable


@pytest.mark.parametrize("bad_labels", [None, "bad", ["a"], 123])
def test_inspect_normalizes_non_mapping_labels(fleet, bad_labels):
    view, local, _, _ = fleet
    row = agent(NEW)
    row["labels"] = bad_labels
    local[NEW] = row
    assert view.inspect(NEW)["Labels"] == {}


def test_inspect_copies_mapping_labels(fleet):
    view, local, _, _ = fleet
    local[NEW] = MappingProxyType({**agent(NEW), "labels": MappingProxyType({"ade.repo": "demo"})})
    info = view.inspect(NEW)
    assert info["Labels"] == {"ade.repo": "demo"}
    assert type(info["Labels"]) is dict


@pytest.mark.parametrize("bad_batch", [None, "abc", b"abc", bytearray(b"abc"), memoryview(b"abc"), {}])
def test_collect_marks_invalid_batch_unavailable(fleet, bad_batch):
    view, _, _, peer = fleet
    peer.fetch_agents.side_effect = None
    peer.fetch_agents.return_value = bad_batch
    rows = view.agents()
    assert REMOTE in view.unavailable
    assert [row["id"] for row in rows] == [SENDER]


def test_collect_skips_non_mapping_rows_for_agents_and_workspaces(fleet):
    view, _, _, peer = fleet
    peer.fetch_agents.side_effect = None
    peer.fetch_agents.return_value = [None, "bad", 42, agent(NEW)]
    peer.fetch_workspaces.return_value = [None, "bad", {"id": "wks_ok"}]
    agents = view.agents()
    workspaces = view.workspaces()
    assert REMOTE not in view.unavailable
    assert [(row["id"], row["serverId"]) for row in agents] == [(SENDER, LOCAL), (NEW, REMOTE)]
    assert [row["workspaceId"] for row in workspaces] == ["wks_project", "wks_ok"]


@pytest.mark.parametrize(
    ("peer_arg", "peer_server_arg", "msg_arg"),
    [
        (None, REMOTE, "msg"),
        (123, REMOTE, "msg"),
        ("", REMOTE, "msg"),
        ("peer\nline", REMOTE, "msg"),
        (OLD, None, "msg"),
        (OLD, "", "msg"),
        (OLD, "srv\x7f", "msg"),
        (OLD, REMOTE, None),
        (OLD, REMOTE, 123),
        (OLD, REMOTE, ""),
        (OLD, REMOTE, "msg\nforged"),
        (OLD, REMOTE, "msg\r\nack"),
        (OLD, REMOTE, "msg\x85"),
    ],
)
def test_received_ack_rejects_invalid_or_control_char_arguments(fleet, peer_arg, peer_server_arg, msg_arg):
    view, _, _, _ = fleet
    assert view.received_ack(sender=SENDER, peer=peer_arg, peer_server=peer_server_arg, message_id=msg_arg) is False
    view.root.fetch_agent_timeline.assert_not_called()


def test_received_ack_still_validates_sender(fleet):
    view, _, _, _ = fleet
    with pytest.raises(LookupError, match="full lowercase agent UUID"):
        view.received_ack(sender=None, peer=OLD, peer_server=REMOTE, message_id="msg")


@pytest.mark.parametrize(
    "page",
    [
        None,
        [],
        "bad",
        {},
        {"entries": None},
        {"entries": "str"},
        {"entries": b"bytes"},
        {"entries": bytearray(b"bytes")},
        {"entries": memoryview(b"bytes")},
        {"entries": {}},
        {
            "entries": [
                None,
                "bad",
                {"item": None},
                {"item": "bad"},
                {"item": {"agentMessage": None}},
                {"item": {"agentMessage": []}},
                {"item": {"agentMessage": {"event": "message", "sender": None, "text": f"ack {SENDER} msg"}}},
                {
                    "item": {
                        "agentMessage": {
                            "event": "message",
                            "sender": {"id": OLD, "serverId": REMOTE},
                            "text": [f"ack {SENDER} msg"],
                        }
                    }
                },
            ]
        },
    ],
)
def test_received_ack_handles_malformed_timeline_payloads(fleet, page):
    view, _, _, _ = fleet
    view.root.fetch_agent_timeline.return_value = page
    assert view.received_ack(sender=SENDER, peer=OLD, peer_server=REMOTE, message_id="msg") is False


def test_received_ack_matches_valid_entry_after_malformed_entries(fleet):
    view, _, _, _ = fleet
    view.root.fetch_agent_timeline.return_value = {
        "entries": [
            None,
            {"item": {"agentMessage": {"event": "message", "sender": {"id": OLD, "serverId": REMOTE}, "text": 123}}},
            {
                "item": {
                    "agentMessage": {
                        "event": "message",
                        "sender": {"id": OLD, "serverId": REMOTE},
                        "text": f"ack {SENDER} msg",
                    }
                }
            },
        ]
    }
    assert view.received_ack(sender=SENDER, peer=OLD, peer_server=REMOTE, message_id="msg") is True
