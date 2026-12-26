"""Issue #1496 Part 2: send-guard and ade-paseo-guard host/serverId reporting tests.

Verifies that `bin/ade_send_guard.py` and `bin/ade-paseo-guard` report the verified
`host` and/or `server_id` (`serverId`) where the target agent was found, so `queued`
delivery receipts are never ambiguous across local, `--host`, `--server`, fleet-redirect,
transfer-redirect, and registered-host send paths.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_lead_succession as succ  # noqa: E402
import ade_send_guard as guard  # noqa: E402
from ade_paseo_client import AgentNotFoundError, WsClient  # noqa: E402
from ade_paseo_fleet import Fleet  # noqa: E402
from test_ade_fleet_guard_redirect import VPS_ENDPOINT, lead_sock, rsw  # noqa: E402,F401
from test_ade_lead_succession import A, B, STRANGER, write_link  # noqa: E402
from test_ade_paseo_guard import SHIM, sw  # noqa: E402,F401
from test_archived_send_guard import world  # noqa: E402,F401

SENDER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
LOCAL_SRV = "srv_BIGMAC"
VPS_SRV = "srv_VPS"


def _write_fleet_overlay(tmp_path: Path) -> Path:
    overlay = tmp_path / "fleet-overlay.toml"
    overlay.write_text(
        """schema_version = 1

[[fleet.host]]
name = "bigmac"
server_id = "srv_BIGMAC"
os = "macos"
arch = "arm64"

[[fleet.host]]
name = "vps-hub"
server_id = "srv_VPS"
os = "linux"
arch = "x86_64"
""",
        encoding="utf-8",
    )
    return overlay


def _make_fleet(local_agents: dict, remote_agents: dict, *, local_name: str | None = "bigmac", remote_name: str | None = "vps-hub"):
    def _ws(server, rows, name):
        def fetch(ident):
            if ident not in rows:
                raise AgentNotFoundError(ident)
            return rows[ident]

        ws = Mock(server_info={"serverId": server, **({"name": name} if name else {})}, spec=WsClient)
        ws.fetch_agent.side_effect = fetch
        ws.fetch_agents.side_effect = lambda **_: list(rows.values())
        ws.send_agent_message.return_value = {"accepted": True, "deliveryStatus": "queued"}
        return ws

    root = _ws(LOCAL_SRV, local_agents, local_name)
    peer = _ws(VPS_SRV, remote_agents, remote_name)
    root.routed.return_value = Mock()
    root.routed.return_value.__enter__ = Mock(return_value=peer)
    root.routed.return_value.__exit__ = Mock(return_value=None)
    self_entry = {"serverId": LOCAL_SRV}
    if local_name is not None:
        self_entry["name"] = local_name
    peer_entry = {"serverId": VPS_SRV, "enabled": True, "status": "online"}
    if remote_name is not None:
        peer_entry["name"] = remote_name
    root.host_directory.return_value = {"self": self_entry, "hosts": [peer_entry]}
    return root, peer


def _agent_row(ident: str, *, archived: bool = False, status: str = "idle", labels: dict | None = None) -> dict:
    return {
        "id": ident,
        "archivedAt": "2026-12-01T00:00:00Z" if archived else None,
        "status": status,
        "labels": labels or {},
        "cwd": "/src/demo",
        "workspaceId": "wks_demo",
        "title": "LEAD demo",
    }


def test_decision_as_dict_emits_host_only_when_set():
    bare = guard.Decision(guard.PASS, A).as_dict()
    assert "host" not in bare and "server_id" not in bare

    enriched = guard.Decision(guard.PASS, A, host="vps-hub", server_id=VPS_SRV).as_dict()
    assert enriched == {
        "action": "pass",
        "target": A,
        "reason": "",
        "server_id": VPS_SRV,
        "host": "vps-hub",
    }


def test_format_target_location_validates_host_and_server_id():
    assert guard.format_target_location("vps-hub", VPS_SRV) == f"vps-hub ({VPS_SRV})"
    assert guard.format_target_location("vps-hub", None) == "vps-hub"
    assert guard.format_target_location(None, VPS_SRV) == VPS_SRV
    assert guard.format_target_location(None, None) == ""
    # Control chars, whitespace, unresolved placeholders, and invalid server IDs are rejected.
    assert guard.format_target_location("bad\x1b[31mhost", VPS_SRV) == VPS_SRV
    assert guard.format_target_location("evil\nhost", "--evil") == ""
    assert guard.format_target_location("localhost", None) == ""
    assert guard.format_target_location("local", VPS_SRV) == VPS_SRV


def test_local_guard_reports_host_and_server_id_from_verified_sources(world, tmp_path, monkeypatch):
    world.live(**{A: False})
    monkeypatch.setenv("FAKE_AGENTS", str(world.agents))
    (world.home).mkdir(parents=True, exist_ok=True)
    (world.home / "server-id").write_text(f"{VPS_SRV}\n", encoding="utf-8")
    overlay = _write_fleet_overlay(tmp_path)
    env = {
        **world.env,
        "HOME": str(tmp_path),
        "ADE_FLEET_OVERLAY": str(overlay),
    }

    d = guard.guard(A, paseo=str(world.bindir / "paseo"), env=env, state_dir=world.state, home=world.home)
    assert d.action == guard.PASS
    assert d.server_id == VPS_SRV
    assert d.host == "vps-hub"
    assert d.as_dict()["server_id"] == VPS_SRV
    assert d.as_dict()["host"] == "vps-hub"

    # CLI JSON output includes host and server_id as additive fields.
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "ade_send_guard.py"), A],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["action"] == "pass"
    assert payload["server_id"] == VPS_SRV
    assert payload["host"] == "vps-hub"


def test_local_guard_omits_host_and_server_id_for_unknown_target(world, tmp_path):
    world.live(**{A: False})
    env = {
        **world.env,
        "HOME": str(tmp_path),
        "ADE_LOCAL_HOST": "vps-hub",
        "ADE_LOCAL_SERVER_ID": VPS_SRV,
    }
    d = guard.guard(STRANGER, paseo=str(world.bindir / "paseo"), env=env, state_dir=world.state, home=world.home)
    assert d.action == guard.PASS
    assert d.host is None
    assert d.server_id is None
    assert "host" not in d.as_dict() and "server_id" not in d.as_dict()


def test_remote_server_and_host_guard_reporting_is_fail_safe(tmp_path):
    fake_paseo = tmp_path / "paseo"
    fake_paseo.write_text(
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if args[:3] == ["agent", "inspect", "--server"]:
    srv, target = args[3], args[4]
    if target == {A!r}:
        print(json.dumps({{"Id": target, "ServerId": srv, "Archived": False, "Status": "idle", "Labels": {{}}}}))
        sys.exit(0)
    print(json.dumps({{"error": {{"code": "AGENT_NOT_FOUND"}}}}))
    sys.exit(1)
if "--host" in args and "inspect" in args:
    host = args[args.index("--host") + 1]
    if host == "wss://verified.example:7263":
        print(json.dumps({{"Id": {A!r}, "ServerId": {VPS_SRV!r}, "Archived": False, "Status": "idle"}}))
        sys.exit(0)
    if host == "wss://unverified.example:7263":
        print(json.dumps({{"Id": {A!r}, "Archived": False, "Status": "idle"}}))
        sys.exit(0)
sys.exit(1)
""",
        encoding="utf-8",
    )
    os.chmod(fake_paseo, 0o755)
    overlay = _write_fleet_overlay(tmp_path)
    base_env = {"PATH": f"{tmp_path}:{os.environ.get('PATH', '')}", "HOME": str(tmp_path), "ADE_PASEO_TRANSPORT": "cli"}

    # 1. Explicit --server with fleet overlay -> reports both server_id and mapped host.
    d_srv = guard.guard(
        A,
        paseo=str(fake_paseo),
        cli_paseo=str(fake_paseo),
        env={**base_env, "ADE_FLEET_OVERLAY": str(overlay)},
        remote_server=VPS_SRV,
        fleet_leads=[],
    )
    assert d_srv.action == guard.PASS
    assert d_srv.server_id == VPS_SRV
    assert d_srv.host == "vps-hub"

    # 2. Explicit --server without host mapping -> reports verified server_id only (never fabricates host).
    d_srv_unmapped = guard.guard(
        A,
        paseo=str(fake_paseo),
        cli_paseo=str(fake_paseo),
        env=base_env,
        remote_server="srv_UNMAPPED",
        fleet_leads=[],
    )
    assert d_srv_unmapped.action == guard.PASS
    assert d_srv_unmapped.server_id == "srv_UNMAPPED"
    assert d_srv_unmapped.host is None

    # 3. Explicit --host where daemon inspect returns ServerId -> resolves verified server_id and mapped host.
    d_host_verified = guard.guard(
        A,
        paseo=str(fake_paseo),
        env={**base_env, "ADE_FLEET_OVERLAY": str(overlay)},
        remote_host="wss://verified.example:7263",
        fleet_leads=[],
    )
    assert d_host_verified.action == guard.PASS
    assert d_host_verified.server_id == VPS_SRV
    assert d_host_verified.host == "vps-hub"

    # 4. Explicit --host where daemon inspect omits ServerId and host is unmapped -> fail-safe None.
    d_host_unverified = guard.guard(
        A,
        paseo=str(fake_paseo),
        env=base_env,
        remote_host="wss://unverified.example:7263",
        fleet_leads=[],
    )
    assert d_host_unverified.action == guard.PASS
    assert d_host_unverified.server_id is None
    assert d_host_unverified.host is None


def test_guard_registered_and_send_registered_report_verified_host(tmp_path, monkeypatch):
    local = {SENDER: _agent_row(SENDER)}
    remote = {B: _agent_row(B)}
    root, _peer = _make_fleet(local, remote, local_name="bigmac", remote_name="vps-hub")
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(tmp_path))

    with patch.object(succ._coord(), "message_owner_address", return_value=None):
        with Fleet(Mock(websocket=Mock(return_value=root))) as view:
            route = guard.guard_registered(B, view, home=tmp_path, env={"HOME": str(tmp_path)}, fleet_leads=[])
            assert route.action == guard.PASS
            assert route.server_id == VPS_SRV
            assert route.host == "vps-hub"
            receipt = guard.send_registered(view, route, "hello", sender=SENDER, message_id="msg-1")
            assert receipt == {
                "status": "queued",
                "agent_id": B,
                "server_id": VPS_SRV,
                "host": "vps-hub",
                "message_id": "msg-1",
            }


def test_registered_legacy_route_refusal_reports_remote_host_and_server_id(tmp_path, monkeypatch):
    local = {SENDER: _agent_row(SENDER)}
    remote = {B: _agent_row(B)}
    root, _peer = _make_fleet(local, remote, local_name="bigmac", remote_name="vps-hub")
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(tmp_path))

    with patch.object(succ._coord(), "message_owner_address", return_value=None):
        with Fleet(Mock(websocket=Mock(return_value=root))) as view:
            monkeypatch.setattr("ade_paseo_fleet.Fleet", lambda _client: view)
            monkeypatch.setattr(guard, "paseo_inspect", lambda *_a, **_k: view.root.fetch_agent)
            decision = guard.guard(B, env={"HOME": str(tmp_path)}, fleet_leads=[])
            assert decision.action == guard.REFUSE
            assert decision.server_id == VPS_SRV
            assert decision.host == "vps-hub"
            assert "vps-hub" in decision.reason
            assert VPS_SRV in decision.reason


def test_paseo_guard_wrapper_reports_host_and_server_id_for_queued_local_and_remote_sends(rsw, lead_sock, tmp_path):
    overlay = _write_fleet_overlay(tmp_path)
    rsw.live(**{A: False})
    env_local = {
        "HOME": str(tmp_path),
        "ADE_FLEET_OVERLAY": str(overlay),
        "ADE_LOCAL_SERVER_ID": VPS_SRV,
        "ADE_LOCAL_HOST": "vps-hub",
    }

    # 1. Local send returning {"status": "queued"} on stdout: stderr names host and serverId unambiguously, stdout stays valid JSON.
    p_local = rsw.run("send", "--json", "--no-wait", A, "hello local", env=env_local)
    assert p_local.returncode == 0, p_local.stderr
    assert json.loads(p_local.stdout) == {"status": "queued"}
    assert f"ade-paseo-guard: target {A} found on vps-hub ({VPS_SRV})" in p_local.stderr

    # 2. Explicit --server send returning {"status": "queued"}: stderr names remote host and serverId.
    env_remote = {
        "HOME": str(tmp_path),
        "ADE_FLEET_OVERLAY": str(overlay),
        "ADE_LOCAL_SERVER_ID": LOCAL_SRV,
        "FAKE_NATIVE": "1",
        "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: False}}),
    }
    p_srv = rsw.run("send", "--server", VPS_SRV, "--json", "--no-wait", B, "hello remote", env=env_remote)
    assert p_srv.returncode == 0, p_srv.stderr
    assert json.loads(p_srv.stdout) == {"status": "queued"}
    assert f"ade-paseo-guard: target {B} found on vps-hub ({VPS_SRV})" in p_srv.stderr

    # 3. Cross-host fleet redirect A -> B on vps-hub (srv_VPS): stderr includes both host and serverId, and sanitizes control chars.
    sock_path = lead_sock(
        [
            {
                "repo": "tendcf",
                "epoch": 2,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": VPS_SRV, "agent_id": B},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": LOCAL_SRV, "agent_id": A},
            }
        ]
    )
    p_redir = rsw.run(
        "send",
        "--json",
        "--no-wait",
        A,
        "hello moved lead",
        env={
            "HOME": str(tmp_path),
            "ADE_FLEET_OVERLAY": str(overlay),
            "ADE_FLEET_COORD_SOCK": str(sock_path),
            "ADE_LOCAL_SERVER_ID": LOCAL_SRV,
            "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: False}}),
        },
    )
    assert p_redir.returncode == 0, p_redir.stderr
    assert json.loads(p_redir.stdout) == {"status": "queued"}
    assert f"replaced by {B} on {VPS_SRV}; sending to {B} on vps-hub ({VPS_SRV})" in p_redir.stderr

    # 4. Control characters in fleet lead host label are rejected (never printed to stderr).
    bad_sock = lead_sock(
        [
            {
                "repo": "tendcf",
                "epoch": 3,
                "state": "active",
                "owner": {"host": "evil\x1b[31mhost", "server_id": VPS_SRV, "agent_id": B},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": LOCAL_SRV, "agent_id": A},
            }
        ]
    )
    p_bad = rsw.run(
        "send",
        "--json",
        "--no-wait",
        A,
        "hello sanitized",
        env={
            "HOME": str(tmp_path),
            "ADE_FLEET_COORD_SOCK": str(bad_sock),
            "ADE_LOCAL_SERVER_ID": LOCAL_SRV,
            "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: False}}),
        },
    )
    assert p_bad.returncode == 0, p_bad.stderr
    assert "\x1b" not in p_bad.stderr
    assert f"sending to {B} on {VPS_SRV}" in p_bad.stderr


def test_paseo_guard_wrapper_reports_local_redirect_host_and_server_id(sw, tmp_path):
    write_link(sw.state, sw.home, A, B)
    sw.live(**{A: True, B: False})
    p = sw.run(
        "send",
        "--json",
        A,
        "hi local redirect",
        env={"HOME": str(tmp_path), "ADE_LOCAL_HOST": "bigmac", "ADE_LOCAL_SERVER_ID": LOCAL_SRV},
    )
    assert p.returncode == 0, p.stderr
    assert f"{A} was replaced by {B}; sending to {B} on bigmac ({LOCAL_SRV})" in p.stderr


def test_send_registered_omits_host_when_unverified_and_broker_mismatch_reports_host(tmp_path, monkeypatch):
    local = {SENDER: _agent_row(SENDER)}
    remote = {B: _agent_row(B)}
    root, _peer = _make_fleet(local, remote, local_name="bigmac", remote_name=None)
    monkeypatch.setenv("ADE_SELF_SESSION_STATE", str(tmp_path))

    with patch.object(succ._coord(), "message_owner_address", return_value=None):
        with Fleet(Mock(websocket=Mock(return_value=root))) as view:
            route = guard.guard_registered(B, view, home=tmp_path, env={"HOME": str(tmp_path)}, fleet_leads=[])
            assert route.server_id == VPS_SRV and route.host is None
            receipt = guard.send_registered(view, route, "hello", sender=SENDER, message_id="msg-2")
            assert receipt == {
                "status": "queued",
                "agent_id": B,
                "server_id": VPS_SRV,
                "message_id": "msg-2",
            }
            assert "host" not in receipt

    # Broker owner on another registered host reports both host and server_id from fleet overlay.
    overlay = _write_fleet_overlay(tmp_path)
    monkeypatch.setattr(guard, "_local_server_id", lambda *_a, **_k: LOCAL_SRV)
    with patch.object(guard._coord(), "message_owner_address", return_value={"agent": B, "server": VPS_SRV}):
        d = guard.guard(
            B,
            env={"HOME": str(tmp_path), "ADE_FLEET_OVERLAY": str(overlay)},
            fleet_leads=[],
        )
    assert d.action == guard.REFUSE
    assert d.server_id == VPS_SRV
    assert d.host == "vps-hub"
    assert f"vps-hub ({VPS_SRV})" in d.reason


def test_enrolled_owner_local_pass_and_redirect_report_host_and_server_id(tmp_path, monkeypatch):
    overlay = _write_fleet_overlay(tmp_path)

    class Coord:
        @staticmethod
        def message_owner(target):
            return B if target in (A, B) else None

    monkeypatch.setattr(guard, "_coord", lambda: Coord)
    monkeypatch.setattr(
        guard,
        "paseo_inspect",
        lambda *_a, **_k: (lambda ident: {"Id": ident, "Archived": False, "ServerId": LOCAL_SRV}),
    )
    env = {"HOME": str(tmp_path), "ADE_FLEET_OVERLAY": str(overlay), "ADE_PASEO_TRANSPORT": "cli"}
    d_pass = guard.guard(B, paseo="/nonexistent/paseo", env=env, fleet_leads=[])
    assert (d_pass.action, d_pass.target, d_pass.host, d_pass.server_id) == (guard.PASS, B, "bigmac", LOCAL_SRV)
    d_redir = guard.guard(A, paseo="/nonexistent/paseo", env=env, fleet_leads=[])
    assert (d_redir.action, d_redir.target, d_redir.host, d_redir.server_id) == (guard.REDIRECT, B, "bigmac", LOCAL_SRV)


def test_redirect_with_check_registered_never_stamps_predecessor_host(tmp_path, monkeypatch):
    """Bugbot 5051067053: local redirect whose successor is missing locally must not stamp predecessor host."""
    overlay = _write_fleet_overlay(tmp_path)
    predecessor_rec = {"Id": A, "Archived": True, "ServerId": LOCAL_SRV}
    monkeypatch.setattr(
        guard,
        "paseo_inspect",
        lambda *_a, **_k: (lambda ident: predecessor_rec if ident == A else None),
    )
    monkeypatch.setattr(
        guard,
        "decide",
        lambda *_a, **_k: guard.Decision(guard.REDIRECT, B, reason="successor", check_registered=True),
    )
    monkeypatch.setattr(guard, "_registered_legacy_route", lambda *_a, **_k: None)
    env = {"HOME": str(tmp_path), "ADE_FLEET_OVERLAY": str(overlay), "ADE_PASEO_TRANSPORT": "cli"}

    d = guard.guard(A, paseo="/nonexistent/paseo", env=env, fleet_leads=[])
    assert d.action == guard.REDIRECT
    assert d.target == B
    assert d.host is None
    assert d.server_id is None


def test_remote_host_does_not_infer_fleet_host_from_url_first_dns_label(tmp_path):
    """Bugbot 5051067061: --host URL whose first DNS label matches fleet config must not verify without ServerId."""
    fake_paseo = tmp_path / "paseo"
    fake_paseo.write_text(
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
if "--host" in args and "inspect" in args:
    print(json.dumps({{"Id": {A!r}, "Archived": False, "Status": "idle"}}))
    sys.exit(0)
sys.exit(1)
""",
        encoding="utf-8",
    )
    os.chmod(fake_paseo, 0o755)
    overlay = _write_fleet_overlay(tmp_path)
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '')}",
        "HOME": str(tmp_path),
        "ADE_FLEET_OVERLAY": str(overlay),
        "ADE_PASEO_TRANSPORT": "cli",
    }

    for endpoint in ("wss://bigmac.other.example:7263", "bigmac.other.example:7263", "bigmac:7263"):
        d = guard.guard(A, paseo=str(fake_paseo), env=env, remote_host=endpoint, fleet_leads=[])
        assert d.action == guard.PASS
        assert d.server_id is None
        assert d.host is None, f"unmapped endpoint {endpoint!r} must not infer fleet host {d.host!r}"


def test_paseo_guard_closed_stderr_does_not_corrupt_json_stdout(sw, tmp_path):
    """Bugbot 5051067070: closed stderr (fd 2 closed -> sys.stderr is None) must not leak location onto stdout."""
    fake_json_paseo = tmp_path / "paseo-json"
    fake_json_paseo.write_text(
        f"""#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
if a[:2] == ["daemon", "status"]:
    print(json.dumps({{"daemonVersion": "0.21.1", "features": {{"systemMessageOrigin": True}}}}))
    sys.exit(0)
if a[:2] == ["agent", "inspect"] and a[2] == {A!r}:
    print(json.dumps({{"Id": {A!r}, "ParentAgentId": None, "Archived": False, "ServerId": {LOCAL_SRV!r}}}))
    sys.exit(0)
if "send" in a:
    print(json.dumps({{"accepted": True, "deliveryStatus": "queued"}}))
    sys.exit(0)
sys.exit(1)
""",
        encoding="utf-8",
    )
    os.chmod(fake_json_paseo, 0o755)
    env = {
        **sw.env,
        "HOME": str(tmp_path),
        "ADE_LOCAL_HOST": "bigmac",
        "ADE_LOCAL_SERVER_ID": LOCAL_SRV,
        "ADE_REAL_PASEO": str(fake_json_paseo),
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import os, sys; os.close(2); os.execve(sys.argv[1], sys.argv[1:], os.environ)",
            str(ROOT / "bin" / "ade-paseo-guard"),
            "send",
            "--json",
            A,
            "hello closed stderr",
        ],
        stdout=subprocess.PIPE,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    assert "ade-paseo-guard:" not in proc.stdout
    receipt = json.loads(proc.stdout)
    assert receipt["deliveryStatus"] == "queued"


def test_paseo_guard_ebadf_stderr_pass_redirect_and_refuse(sw, tmp_path):
    """Deterministic EBADF regression test for every Python version (including Linux 3.12 and macOS 3.13+).

    Closes fd 2 after interpreter startup so sys.stderr is still an open TextIOWrapper backed by a
    closed fd (where write/flush raises OSError(EBADF)), then runs ade-paseo-guard through PASS,
    REDIRECT, and REFUSE paths. None may exit 120 or corrupt stdout.
    """
    sent_log = tmp_path / "sent.jsonl"
    fake_json_paseo = tmp_path / "paseo-ebadf"
    fake_json_paseo.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
if a[:2] == ["daemon", "status"]:
    print(json.dumps({{"daemonVersion": "0.21.1", "features": {{"systemMessageOrigin": True}}}}))
    sys.exit(0)
if a[:2] == ["agent", "inspect"]:
    archived = os.environ.get("FAKE_A_ARCHIVED") == "1"
    if a[2] == {A!r}:
        print(json.dumps({{"Id": {A!r}, "ParentAgentId": None, "Archived": archived, "ServerId": {LOCAL_SRV!r}}}))
        sys.exit(0)
    if a[2] == {B!r}:
        print(json.dumps({{"Id": {B!r}, "ParentAgentId": None, "Archived": False, "ServerId": {LOCAL_SRV!r}}}))
        sys.exit(0)
    sys.exit(1)
if "send" in a:
    with open({str(sent_log)!r}, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(a) + "\\n")
    print(json.dumps({{"accepted": True, "deliveryStatus": "queued"}}))
    sys.exit(0)
sys.exit(1)
""",
        encoding="utf-8",
    )
    os.chmod(fake_json_paseo, 0o755)
    runner = (
        "import importlib.machinery, importlib.util, os, sys; "
        "path = sys.argv[1]; "
        "loader = importlib.machinery.SourceFileLoader('ade_paseo_guard', path); "
        "spec = importlib.util.spec_from_loader(loader.name, loader); "
        "mod = importlib.util.module_from_spec(spec); "
        "loader.exec_module(mod); "
        "assert sys.stderr is not None; "
        "os.close(2); "
        "raise SystemExit(mod.main(sys.argv[2:]))"
    )
    base_env = {
        **sw.env,
        "HOME": str(tmp_path),
        "ADE_LOCAL_HOST": "bigmac",
        "ADE_LOCAL_SERVER_ID": LOCAL_SRV,
        "ADE_REAL_PASEO": str(fake_json_paseo),
    }

    # 1. PASS path with EBADF stderr: exit 0, valid JSON stdout, no guard chatter on stdout.
    p_pass = subprocess.run(
        [sys.executable, "-c", runner, str(ROOT / "bin" / "ade-paseo-guard"), "send", "--json", A, "hello ebadf pass"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=base_env,
        timeout=30,
        check=False,
    )
    assert p_pass.returncode == 0, f"expected exit 0, got {p_pass.returncode}; stdout={p_pass.stdout!r}"
    assert "ade-paseo-guard:" not in p_pass.stdout
    assert json.loads(p_pass.stdout) == {"accepted": True, "deliveryStatus": "queued"}

    # 2. REFUSE path with EBADF stderr (archived agent without successor): exit 4 (EXIT_REFUSED), not 120.
    p_refuse = subprocess.run(
        [sys.executable, "-c", runner, str(ROOT / "bin" / "ade-paseo-guard"), "send", "--json", A, "hello ebadf refuse"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**base_env, "FAKE_A_ARCHIVED": "1"},
        timeout=30,
        check=False,
    )
    assert p_refuse.returncode == 4, f"expected exit 4, got {p_refuse.returncode}; stdout={p_refuse.stdout!r}"
    assert p_refuse.stdout == ""

    # 3. REDIRECT path with EBADF stderr (A -> B): exit 0, valid JSON stdout, target rewritten to B.
    write_link(sw.state, sw.home, A, B)
    p_redir = subprocess.run(
        [sys.executable, "-c", runner, str(ROOT / "bin" / "ade-paseo-guard"), "send", "--json", A, "hello ebadf redirect"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**base_env, "FAKE_A_ARCHIVED": "1"},
        timeout=30,
        check=False,
    )
    assert p_redir.returncode == 0, f"expected exit 0, got {p_redir.returncode}; stdout={p_redir.stdout!r}"
    assert "ade-paseo-guard:" not in p_redir.stdout
    assert json.loads(p_redir.stdout) == {"accepted": True, "deliveryStatus": "queued"}
    sent_calls = [json.loads(line) for line in sent_log.read_text(encoding="utf-8").splitlines()]
    assert any(B in call for call in sent_calls), f"expected redirect to {B}, got {sent_calls!r}"

    # 4. PASS execv path (no run_marked wrapper) with EBADF stderr: exit 0, valid JSON stdout.
    p_exec = subprocess.run(
        [sys.executable, "-c", runner, str(ROOT / "bin" / "ade-paseo-guard"), "send", "--json", B, "hello ebadf exec"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={**base_env, "ADE_SEND_ORIGIN_OFF": "1"},
        timeout=30,
        check=False,
    )
    assert p_exec.returncode == 0, f"expected exit 0, got {p_exec.returncode}; stdout={p_exec.stdout!r}"
    assert "ade-paseo-guard:" not in p_exec.stdout
    assert json.loads(p_exec.stdout) == {"accepted": True, "deliveryStatus": "queued"}

