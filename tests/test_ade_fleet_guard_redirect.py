"""Phase 2D send-guard cross-host redirect & transferring fence tests (`docs/fleet-load-distribution.md` §XII.E.3).

Covers Phase 2D verification gates:
- Gate 3: external `paseo send` to a predecessor mid-handoff (`state == "transferring"`) is refused (`exit 4`)
  over both local and `--host` remote sends, never waking the predecessor.
- Gate 5: cross-host redirect rewrites both the verified `--host <endpoint>` (injects when remote & absent, replaces
  existing `--host`, strips `--host` when redirected back to local) and `<agent_id>`, while still refusing
  `--behavior steer|interrupt`, self-redirect, and invalid `target_server_id`.
- Fail-closed successor verification before redirecting: archived, unknown, or unreachable successors on the
  target daemon are refused (`exit 4`) so redirects can never un-archive a dead successor.
- Fail-closed behavior on unexpected guard errors and chained local -> cross-host succession.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
sys.path.insert(0, str(ROOT / "tests"))

import ade_send_guard as guard  # noqa: E402
from test_ade_lead_succession import A, B, C, write_link  # noqa: E402
from test_ade_paseo_guard import HELPER, sw  # noqa: E402,F401
from test_archived_send_guard import world  # noqa: E402,F401

VPS_ENDPOINT = "wss://vps.example:7263"
MAC_ENDPOINT = "wss://bigmac.example:7263"


REMOTE_AWARE_FAKE = r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps({"argv": a, "host_env": os.environ.get("PASEO_HOST")}) + "\n")
host = None
rest = list(a)
if len(rest) >= 2 and rest[0] == "--host":
    host = rest[1]
    rest = rest[2:]
elif rest and rest[0].startswith("--host="):
    host = rest[0].split("=", 1)[1]
    rest = rest[1:]
defaults = {
    "wss://vps.example:7263": "srv_VPS",
    "wss://bigmac.example:7263": "srv_BIGMAC",
}
registry = json.loads(os.environ.get("FAKE_HOSTS", json.dumps([
    {"targetDescription": endpoint, "serverId": server, "status": "online", "enabled": True}
    for endpoint, server in defaults.items()
])))
unreachable = {h for h in os.environ.get("FAKE_UNREACHABLE_HOSTS", "").split(",") if h}
if host in unreachable:
    sys.stderr.write(f"dial {host}: connection refused\n")
    sys.exit(1)
if rest[:2] == ["host", "ls"]:
    print(json.dumps(registry))
    sys.exit(0)
if rest[:2] == ["daemon", "status"]:
    server = defaults.get(host) if host else os.environ.get("ADE_LOCAL_SERVER_ID", "srv_BIGMAC")
    print(json.dumps({"serverId": server, "connectedDaemon": "reachable"}))
    sys.exit(0)
if rest[:2] == ["agent", "inspect"]:
    routed_server = None
    if rest[2:3] == ["--server"]:
        if not os.environ.get("FAKE_NATIVE"):
            sys.stderr.write("error: unknown option '--server'\n")
            sys.exit(1)
        if os.environ.get("FAKE_NATIVE_FAILURE"):
            print(json.dumps({"error": {"code": os.environ["FAKE_NATIVE_FAILURE"]}}))
            sys.exit(1)
        routed_server = rest[3]
        host = next((endpoint for endpoint, server in defaults.items() if server == routed_server), None)
        rest = rest[:2] + rest[4:]
    agents = json.load(open(os.environ["FAKE_AGENTS"]))
    if host:
        agents = json.loads(os.environ.get("FAKE_REMOTE_AGENTS", "{}")).get(host, agents)
    hit = [k for k in agents if k == rest[2]] or [k for k in agents if k.startswith(rest[2])]
    if len(hit) == 1:
        v = agents[hit[0]]
        row = {"Id": hit[0], "Status": "idle", "Labels": {}, "ParentAgentId": None,
               **(v if isinstance(v, dict) else {"Archived": v})}
        if routed_server:
            row["ServerId"] = os.environ.get("FAKE_NATIVE_OBSERVED", routed_server)
        print(json.dumps(row))
        sys.exit(0)
    if routed_server:
        print(json.dumps({"error": {"code": "AGENT_NOT_FOUND"}}))
    else:
        sys.stderr.write("Agent not found: %s\n" % rest[2:3])
    sys.exit(1)
print("real paseo ran: " + " ".join(a))
sys.exit(0)
"""


def _load_guard_helper():
    loader = importlib.machinery.SourceFileLoader("ade_paseo_guard_phase2d", str(HELPER))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class FakeLeadCoordServer:
    """Minimal AF_UNIX NDJSON server answering `fleet lead list` for end-to-end shim tests."""

    def __init__(self, sock_path: Path, leads: list[dict], *, response_override: dict | None = None):
        self.sock_path = sock_path
        self.leads = leads
        self.response_override = response_override
        self.calls: list[dict] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists():
            sock_path.unlink()
        self._sock.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                data = b""
                while b"\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                if not data:
                    continue
                req = json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
                self.calls.append(req)
                if self.response_override is not None:
                    resp = self.response_override
                elif req.get("command") == "fleet lead list":
                    resp = {"ok": True, "result": {"leads": [{"record": r} for r in self.leads]}}
                else:
                    resp = {"ok": False, "error": {"code": "UNKNOWN_COMMAND"}}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)
        self.sock_path.unlink(missing_ok=True)


@pytest.fixture
def rsw(sw):  # noqa: F811
    """`sw` with a `--host`-aware fake paseo supporting remote `agent inspect` and simulated host outages."""
    p = sw.bindir / "paseo"
    p.write_text(REMOTE_AWARE_FAKE)
    p.chmod(0o755)
    return sw


@pytest.fixture
def lead_sock():
    servers: list[FakeLeadCoordServer] = []
    # Use /tmp so the AF_UNIX path stays well below macOS's 104-byte sun_path limit.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ade-p2d-") as sock_dir:
        base = Path(sock_dir)

        def start(leads: list[dict], *, response_override: dict | None = None) -> Path:
            sock_path = base / f"c{len(servers)}.sock"
            srv = FakeLeadCoordServer(sock_path, leads, response_override=response_override)
            servers.append(srv)
            return sock_path

        try:
            yield start
        finally:
            for srv in servers:
                srv.close()


# --- Unit tests: rewrite_host_flag -----------------------------------------------------------------------------------


def test_rewrite_host_flag_injects_replaces_strips_and_respects_boundaries():
    helper = _load_guard_helper()

    # Remote redirect injects the verified endpoint. A local redirect removes the selector.
    assert helper.rewrite_host_flag(["send", B, "hi"], VPS_ENDPOINT) == [
        "--host", VPS_ENDPOINT, "send", B, "hi",
    ]
    assert helper.rewrite_host_flag(
        ["--host", "srv_OLD", "send", "--host=srv_OLD2", B, "hi"], VPS_ENDPOINT
    ) == ["--host", VPS_ENDPOINT, "send", B, "hi"]
    assert helper.rewrite_host_flag(["--host", VPS_ENDPOINT, "send", "--host=srv_OTHER", B, "hi"], None) == [
        "send", B, "hi",
    ]
    assert helper.rewrite_host_flag(
        ["send", "--prompt", "--host", "--", B, "--host", "literal"], VPS_ENDPOINT
    ) == ["--host", VPS_ENDPOINT, "send", "--prompt", "--host", "--", B, "--host", "literal"]
    for invalid in ("--evil", "srv_VPS", "wss://user:secret@example.test"):
        with pytest.raises(ValueError, match="unsafe endpoint"):
            helper.rewrite_host_flag(["send", B, "hi"], invalid)


# --- Unit tests: ade_send_guard fleet lead fence & chaining ----------------------------------------------------------


def test_decision_as_dict_only_emits_target_server_id_when_set():
    assert "target_server_id" not in guard.Decision(guard.PASS, A).as_dict()
    assert guard.Decision(guard.REDIRECT, B, "moved", target_server_id="srv_VPS").as_dict() == {
        "action": "redirect",
        "target": B,
        "reason": "moved",
        "target_server_id": "srv_VPS",
    }


def test_check_fleet_lead_fence_transferring_and_active_redirect():
    transferring = [
        {
            "repo": "djbclark-ade",
            "epoch": 3,
            "state": "transferring",
            "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
            "candidate": {"host": "vps-hub", "server_id": "srv_VPS", "attempt_id": "att-1"},
            "predecessor": {"host": "mac", "server_id": "srv_MAC", "agent_id": C},
        }
    ]
    d_owner = guard._check_fleet_lead_fence(A, fleet_leads=transferring)
    assert d_owner is not None and d_owner.action == guard.REFUSE and "transferring" in d_owner.reason
    d_pred = guard._check_fleet_lead_fence(C, fleet_leads=transferring)
    assert d_pred is not None and d_pred.action == guard.REFUSE and "transferring" in d_pred.reason

    active = [
        {
            "repo": "djbclark-ade",
            "epoch": 4,
            "state": "active",
            "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": B},
            "candidate": None,
            "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
        }
    ]
    d_redir = guard._check_fleet_lead_fence(A, fleet_leads=active)
    assert d_redir is not None
    assert d_redir.action == guard.REDIRECT
    assert d_redir.target == B
    assert d_redir.target_server_id == "srv_VPS"


def test_local_handoff_chained_to_cross_host_fleet_lead_redirects_to_final_host(rsw, lead_sock):
    # Local handoff A -> B, then cross-host handoff B -> C (live on srv_VPS).
    write_link(rsw.state, rsw.home, A, B)
    rsw.live(**{A: True, B: False, C: False})
    sock_path = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 2,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": C},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": B},
            }
        ]
    )
    p = rsw.run(
        "send",
        A,
        "chained hello",
        env={"ADE_FLEET_COORD_SOCK": str(sock_path), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"},
    )
    assert p.returncode == 0
    assert rsw.sends() == [["--host", VPS_ENDPOINT, "send", "--behavior", "queue", C, "chained hello"]]


# --- End-to-end shim tests (Phase 2D Gates 3 & 5) --------------------------------------------------------------------


def test_gate3_external_send_to_transferring_lead_refused_local_and_remote(rsw, lead_sock):
    rsw.live(**{A: False})
    sock_path = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 5,
                "state": "transferring",
                "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
                "candidate": {"host": "vps-hub", "server_id": "srv_VPS", "attempt_id": "att-5"},
                "predecessor": None,
            }
        ]
    )
    env = {"ADE_FLEET_COORD_SOCK": str(sock_path), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"}
    # Local send to transferring lead (both full UUID and prefix) is refused with exit 4.
    for argv in (["send", A, "wake up"], ["send", A[:8], "wake up"]):
        rsw.log.unlink(missing_ok=True)
        p = rsw.run(*argv, env=env)
        assert p.returncode == guard.EXIT_REFUSED
        assert "transferring" in p.stderr
        assert rsw.sends() == []

    # Remote `--host` send to transferring lead is also refused with exit 4.
    rsw.log.unlink(missing_ok=True)
    p_remote = rsw.run("--host", "srv_BIGMAC", "send", A, "wake up", env=env)
    assert p_remote.returncode == guard.EXIT_REFUSED
    assert "transferring" in p_remote.stderr
    assert rsw.sends() == []


def test_gate5_cross_host_redirect_rewrites_host_and_target_both_directions(rsw, lead_sock):
    rsw.live(**{A: True, B: False})
    sock_remote = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 6,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": B},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
            }
        ]
    )
    env = {"ADE_FLEET_COORD_SOCK": str(sock_remote), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"}

    # 1. Local send to A injects `--host srv_VPS` and rewrites A -> B.
    p1 = rsw.run("send", "--no-wait", A, "hello remote", env=env)
    assert p1.returncode == 0
    assert rsw.sends() == [["--host", VPS_ENDPOINT, "send", "--behavior", "queue", "--no-wait", B, "hello remote"]]
    assert f"replaced by {B} on srv_VPS" in p1.stderr

    # 2. Remote send targeting old host replaces `--host` and rewrites A -> B.
    rsw.log.unlink(missing_ok=True)
    p2 = rsw.run("--host", "srv_OLD", "send", A, "hello again", env=env)
    assert p2.returncode == 0
    assert rsw.sends() == [["--host", VPS_ENDPOINT, "send", "--behavior", "queue", B, "hello again"]]

    # 3. Redirect back to local host strips `--host` and rewrites B -> A (A live locally).
    rsw.live(**{A: False, B: True})
    sock_local = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 7,
                "state": "active",
                "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
                "candidate": None,
                "predecessor": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": B},
            }
        ]
    )
    rsw.log.unlink(missing_ok=True)
    p3 = rsw.run(
        "send",
        "--host=srv_VPS",
        B,
        "welcome home",
        env={"ADE_FLEET_COORD_SOCK": str(sock_local), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"},
    )
    assert p3.returncode == 0
    assert rsw.sends() == [["send", "--behavior", "queue", A, "welcome home"]]


def test_cross_host_redirect_refuses_archived_unknown_and_unreachable_successor(rsw, lead_sock):
    """Codex P1 guard: redirecting to an archived, unknown, or unreachable fleet successor fails closed (exit 4)."""
    sock_remote = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 10,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": B},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
            }
        ]
    )
    env = {"ADE_FLEET_COORD_SOCK": str(sock_remote), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"}

    # 1. Remote successor B is archived -> MUST REFUSE (never un-archive B)!
    rsw.live(**{A: True, B: True})
    p_arch = rsw.run("send", A, "do not wake archived successor", env=env)
    assert p_arch.returncode == guard.EXIT_REFUSED
    assert "archived" in p_arch.stderr
    assert rsw.sends() == []

    # 2. Remote daemon srv_VPS is unreachable -> MUST REFUSE fail-closed!
    rsw.live(**{A: True, B: False})
    rsw.log.unlink(missing_ok=True)
    p_unreach = rsw.run("send", A, "remote down", env={**env, "FAKE_UNREACHABLE_HOSTS": VPS_ENDPOINT})
    assert p_unreach.returncode == guard.EXIT_REFUSED
    assert "cannot verify fleet redirect successor" in p_unreach.stderr
    assert rsw.sends() == []

    # 3. Remote successor B is unknown on srv_VPS -> MUST REFUSE fail-closed!
    rsw.live(**{A: True})
    rsw.log.unlink(missing_ok=True)
    p_unk = rsw.run("send", A, "missing successor", env=env)
    assert p_unk.returncode == guard.EXIT_REFUSED
    assert "unknown" in p_unk.stderr
    assert rsw.sends() == []

    # 4. Local successor (redirected back to local srv_BIGMAC) is archived -> MUST REFUSE!
    rsw.live(**{A: True, B: True})
    sock_local = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 11,
                "state": "active",
                "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
                "candidate": None,
                "predecessor": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": B},
            }
        ]
    )
    rsw.log.unlink(missing_ok=True)
    p_loc_arch = rsw.run(
        "--host",
        "srv_VPS",
        "send",
        B,
        "do not wake archived local successor",
        env={"ADE_FLEET_COORD_SOCK": str(sock_local), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"},
    )
    assert p_loc_arch.returncode == guard.EXIT_REFUSED
    assert "archived" in p_loc_arch.stderr
    assert rsw.sends() == []


def test_cross_host_redirect_refuses_control_self_redirect_and_invalid_server_id(rsw, lead_sock):
    rsw.live(**{A: True, B: False})
    sock_ok = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 8,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": B},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
            }
        ]
    )
    env = {"ADE_FLEET_COORD_SOCK": str(sock_ok), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"}

    # Control behavior (`--behavior steer`) refused on cross-host redirect.
    p_ctl = rsw.run("send", "--behavior", "steer", A, "hold", env=env)
    assert p_ctl.returncode == guard.EXIT_REFUSED and rsw.sends() == []

    # Self-redirect refused when caller IS the successor.
    p_self = rsw.run("send", A, "loop", env={**env, guard.SENDER_ENV: B})
    assert p_self.returncode == guard.EXIT_REFUSED and rsw.sends() == []

    # Invalid/option-shaped server_id refused fail-closed.
    sock_bad = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 9,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": "--evil", "agent_id": B},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
            }
        ]
    )
    p_bad = rsw.run(
        "send",
        A,
        "hi",
        env={"ADE_FLEET_COORD_SOCK": str(sock_bad), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"},
    )
    assert p_bad.returncode == guard.EXIT_REFUSED
    assert "invalid cross-host target_server_id" in p_bad.stderr
    assert rsw.sends() == []

    # ADE_FLEET_DISABLE_LEADS=1 disables coord.sock lead lookup cleanly.
    rsw.live(**{A: False})
    p_dis = rsw.run("send", A, "local pass", env={**env, "ADE_FLEET_DISABLE_LEADS": "1"})
    assert p_dis.returncode == 0 and rsw.sends() == [["send", A, "local pass"]]


def test_coderabbit_hardening_unavailable_authority_archived_intermediate_prefix_and_callers(rsw, lead_sock, monkeypatch):
    """Regression coverage for CodeRabbit Major findings on PR #1437."""
    # 1. Unavailable fleet authority (BROKER_UNAVAILABLE) fails closed (exit 4); `provisioned: false` is no-op.
    rsw.live(**{A: False})
    sock_err = lead_sock([], response_override={"ok": False, "error": {"code": "BROKER_UNAVAILABLE"}})
    p_err = rsw.run("send", A, "during blip", env={"ADE_FLEET_COORD_SOCK": str(sock_err)})
    assert p_err.returncode == guard.EXIT_REFUSED
    assert "fleet lead authority unavailable" in p_err.stderr
    assert rsw.sends() == []

    sock_unprov = lead_sock([], response_override={"ok": True, "result": {"provisioned": False, "leads": []}})
    p_unprov = rsw.run("send", A, "unprovisioned ok", env={"ADE_FLEET_COORD_SOCK": str(sock_unprov)})
    assert p_unprov.returncode == 0 and rsw.sends() == [["send", A, "unprovisioned ok"]]

    # 2. Chained local A -> B (ARCHIVED locally!) -> fleet B -> C (live on srv_VPS) resolves to C on srv_VPS!
    write_link(rsw.state, rsw.home, A, B)
    rsw.live(**{A: True, B: True, C: False})
    sock_chain = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 12,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": C},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": B},
            }
        ]
    )
    rsw.log.unlink(missing_ok=True)
    p_chain = rsw.run(
        "send",
        A,
        "through archived B",
        env={"ADE_FLEET_COORD_SOCK": str(sock_chain), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"},
    )
    assert p_chain.returncode == 0
    assert rsw.sends() == [["--host", VPS_ENDPOINT, "send", "--behavior", "queue", C, "through archived B"]]

    # And if final successor C is ALSO archived, still refuses fail-closed!
    rsw.live(**{A: True, B: True, C: True})
    rsw.log.unlink(missing_ok=True)
    p_chain_dead = rsw.run(
        "send",
        A,
        "dead final C",
        env={"ADE_FLEET_COORD_SOCK": str(sock_chain), "ADE_LOCAL_SERVER_ID": "srv_BIGMAC"},
    )
    assert p_chain_dead.returncode == guard.EXIT_REFUSED and rsw.sends() == []

    # 3. Non-UUID target fails closed when local inspect fails while active fleet leads exist.
    rsw.live(**{A: False})
    sock_xfer = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 13,
                "state": "transferring",
                "owner": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
                "candidate": {"host": "vps-hub", "server_id": "srv_VPS", "attempt_id": "att-13"},
                "predecessor": None,
            }
        ]
    )
    d_bad_prefix = guard.guard(
        "lead-alias",
        paseo="/nonexistent/paseo",
        env={**rsw.env, "ADE_FLEET_COORD_SOCK": str(sock_xfer)},
    )
    assert d_bad_prefix.action == guard.REFUSE and "non-UUID" in d_bad_prefix.reason

    # 4. `completion-notice.guard_target` and `fable-wait.guarded_lead` preserve `.remote_host` + 2-tuple equality.
    rsw.live(**{A: True, B: False})
    sock_caller = lead_sock(
        [
            {
                "repo": "djbclark-ade",
                "epoch": 14,
                "state": "active",
                "owner": {"host": "vps-hub", "server_id": "srv_VPS", "agent_id": B},
                "candidate": None,
                "predecessor": {"host": "bigmac", "server_id": "srv_BIGMAC", "agent_id": A},
            }
        ]
    )
    for k in ("ADE_SELF_SESSION_STATE", "PASEO_HOME", "PATH", "FAKE_LOG", "FAKE_AGENTS", "ADE_SEND_GUARD_LOG"):
        monkeypatch.setenv(k, rsw.env[k])
    monkeypatch.setenv("ADE_FLEET_COORD_SOCK", str(sock_caller))
    monkeypatch.setenv("ADE_LOCAL_SERVER_ID", "srv_BIGMAC")

    cn_loader = importlib.machinery.SourceFileLoader("completion_notice_p2d", str(ROOT / "bin" / "completion-notice"))
    cn_mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(cn_loader.name, cn_loader))
    cn_loader.exec_module(cn_mod)
    cn_res = cn_mod.guard_target(A, str(rsw.bindir / "paseo"))
    assert cn_res == (B, None)
    assert getattr(cn_res, "remote_host", None) == VPS_ENDPOINT

    fw_loader = importlib.machinery.SourceFileLoader("fable_wait_p2d", str(ROOT / "bin" / "fable-wait"))
    fw_mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(fw_loader.name, fw_loader))
    fw_loader.exec_module(fw_mod)
    fw_res = fw_mod.guarded_lead(A, [str(rsw.bindir / "paseo")])
    assert fw_res == (B, None)
    assert getattr(fw_res, "remote_host", None) == VPS_ENDPOINT


def _start_custom_coord_sock(sock_path: Path, handler):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(8)
    stop = threading.Event()

    def _serve() -> None:
        srv.settimeout(0.1)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                raw = buf.split(b"\n", 1)[0].decode("utf-8").strip()
                if not raw:
                    continue
                req = json.loads(raw)
                resp = handler(req.get("command"), req.get("input") or {})
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
        srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return stop, t


def test_pre_phase2d_daemon_invalid_degrades_while_capable_daemon_fails_closed(rsw):
    """Live compat fix: pre-Phase-2D daemon returning INVALID without fleet_leads_v1 degrades cleanly;
    upgraded daemon advertising capabilities=['fleet_leads_v1'] or failing stats still fails closed."""
    rsw.live(**{A: False})
    with tempfile.TemporaryDirectory(prefix="fcmp-") as td:
        tdp = Path(td)
        # 1. Pre-Phase-2D daemon (e.g. release ff308c6e): INVALID on fleet lead list, healthy stats without capabilities.
        old_sock = tdp / "old.sock"
        stop1, t1 = _start_custom_coord_sock(
            old_sock,
            lambda cmd, _inp: (
                {"ok": True, "result": {"running": True, "connected": True, "release_id": "ff308c6ed7d6"}}
                if cmd == "daemon stats"
                else {"ok": False, "error": {"code": "INVALID", "message": "Coordination request failed; check safe status"}}
            ),
        )
        # 2. Upgraded Phase-2D daemon advertising fleet_leads_v1 returning INVALID -> MUST fail closed.
        new_sock = tdp / "new.sock"
        stop2, t2 = _start_custom_coord_sock(
            new_sock,
            lambda cmd, _inp: (
                {"ok": True, "result": {"running": True, "connected": True, "capabilities": ["fleet_leads_v1"]}}
                if cmd == "daemon stats"
                else {"ok": False, "error": {"code": "INVALID", "message": "Coordination request failed; check safe status"}}
            ),
        )
        # 3. Broken daemon where both fleet lead list and daemon stats fail -> MUST fail closed.
        bad_sock = tdp / "bad.sock"
        stop3, t3 = _start_custom_coord_sock(
            bad_sock,
            lambda _cmd, _inp: {"ok": False, "error": {"code": "INVALID", "message": "broken"}},
        )
        try:
            p_old = rsw.run("send", A, "ack ok", env={"ADE_FLEET_COORD_SOCK": str(old_sock)})
            assert p_old.returncode == 0
            assert rsw.sends() == [["send", A, "ack ok"]]

            rsw.log.unlink(missing_ok=True)
            p_new = rsw.run("send", A, "must refuse", env={"ADE_FLEET_COORD_SOCK": str(new_sock)})
            assert p_new.returncode == guard.EXIT_REFUSED
            assert "fleet_coord_error:INVALID" in p_new.stderr
            assert rsw.sends() == []

            rsw.log.unlink(missing_ok=True)
            p_bad = rsw.run("send", A, "must refuse", env={"ADE_FLEET_COORD_SOCK": str(bad_sock)})
            assert p_bad.returncode == guard.EXIT_REFUSED
            assert "fleet_coord_error:INVALID" in p_bad.stderr
            assert rsw.sends() == []
        finally:
            for st, th in ((stop1, t1), (stop2, t2), (stop3, t3)):
                st.set()
                th.join(timeout=2)



def transfer_source(destination_server="srv_VPS", destination=B, *, archived=True):
    return {"Archived": archived, "Labels": {
        "ade.retired": "1", "ade.retired_to": destination,
        "ade.transferred_to": f"{destination_server}:{destination}",
    }}


def transfer_destination(source_server="srv_BIGMAC", source=A, *, archived=False):
    return {"Archived": archived, "Labels": {"ade.transferred_from": f"{source_server}:{source}"}}


def test_transfer_redirects_local_archive_via_verified_reciprocal_proof(rsw):
    rsw.live(**{A: transfer_source()})
    env = {"FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: transfer_destination()}})}
    p = rsw.run("send", "--behavior", "queue", A, "hello relocated agent", env=env)
    assert p.returncode == 0, p.stderr
    assert rsw.sends() == [["--host", VPS_ENDPOINT, "send", "--behavior", "queue", B, "hello relocated agent"]]
    assert ["--host", VPS_ENDPOINT, "daemon", "status", "--json"] in rsw.calls()


def test_discovers_full_old_uuid_on_source_and_redirects_back_to_local(rsw):
    rsw.live(**{B: transfer_destination("srv_VPS")})
    env = {"FAKE_REMOTE_AGENTS": json.dumps({
        VPS_ENDPOINT: {A: transfer_source("srv_BIGMAC")},
        MAC_ENDPOINT: {},
    })}
    p = rsw.run("send", "--no-wait", A, "you are here", env=env)
    assert p.returncode == 0, p.stderr
    assert rsw.sends() == [["send", "--behavior", "queue", "--no-wait", B, "you are here"]]


def test_env_host_is_removed_when_redirecting_back_to_local(rsw):
    rsw.live(**{B: transfer_destination("srv_VPS")})
    env = {"PASEO_HOST": VPS_ENDPOINT, "FAKE_REMOTE_AGENTS": json.dumps({
        VPS_ENDPOINT: {A: transfer_source("srv_BIGMAC")},
    })}
    p = rsw.run("send", "--behavior", "queue", A, "you are here", env=env)
    assert p.returncode == 0, p.stderr
    assert rsw.sends() == [["send", "--behavior", "queue", B, "you are here"]]
    sent = [json.loads(line) for line in rsw.log.read_text().splitlines() if '"you are here"' in line]
    assert sent[0]["host_env"] is None


@pytest.mark.parametrize("old,new,overrides", [
    (transfer_source(archived=False), transfer_destination(), {}),
    (transfer_source(), transfer_destination(archived=True), {}),
    (transfer_source(), transfer_destination(source=B), {}),
    (transfer_source(), transfer_destination(), {"FAKE_UNREACHABLE_HOSTS": VPS_ENDPOINT}),
    (transfer_source(), transfer_destination(), {"FAKE_HOSTS": json.dumps([
        {"targetDescription": VPS_ENDPOINT, "serverId": "srv_VPS", "status": "online", "enabled": True},
        {"targetDescription": VPS_ENDPOINT, "serverId": "srv_OTHER", "status": "online", "enabled": True},
    ])}),
    (transfer_source(), transfer_destination(), {"FAKE_HOSTS": json.dumps([
        {"targetDescription": MAC_ENDPOINT, "serverId": "srv_VPS", "status": "online", "enabled": True},
    ])}),
])
def test_transfer_refuses_partial_retirement_or_unverified_route(rsw, old, new, overrides):
    rsw.live(**{A: old})
    env = {"FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: new}}), guard.ALLOW_ENV: A, **overrides}
    p = rsw.run("send", "--behavior", "queue", A, "invalid transfer", env=env)
    assert p.returncode == guard.EXIT_REFUSED
    assert "cannot verify transfer redirect" in p.stderr
    assert rsw.sends() == []


def test_transfer_cycle_cannot_wake_either_archived_agent(rsw):
    rsw.live(**{A: transfer_source()})
    b = transfer_source("srv_BIGMAC", A)
    b["Labels"]["ade.transferred_from"] = f"srv_BIGMAC:{A}"
    p = rsw.run("send", "--behavior", "queue", A, "cycle", env={
        "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: b}}),
        guard.ALLOW_ENV: A,
    })
    assert p.returncode == guard.EXIT_REFUSED
    assert "cyclic transfer retirement" in p.stderr
    assert rsw.sends() == []


def test_native_registry_takes_precedence_over_legacy_endpoint_auth(rsw):
    rsw.live(**{A: transfer_source()})
    env = {"FAKE_NATIVE": "1", "FAKE_UNREACHABLE_HOSTS": VPS_ENDPOINT,
           "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: transfer_destination()}})}
    p = rsw.run("send", "--behavior", "queue", A, "use registered route", env=env)
    assert p.returncode == 0, p.stderr
    assert rsw.sends() == [["send", "--server", "srv_VPS", "--behavior", "queue", B, "use registered route"]]
    assert ["agent", "inspect", "--server", "srv_VPS", B, "--json"] in rsw.calls()
    assert not any("--host" in call for call in rsw.calls())


@pytest.mark.parametrize("broken", [
    {"FAKE_NATIVE_FAILURE": "AUTH_REQUIRED"},
    {"FAKE_NATIVE_OBSERVED": "srv_WRONG"},
])
def test_native_failure_does_not_retry_through_a_legacy_host(rsw, broken):
    rsw.live(**{A: transfer_source()})
    env = {"FAKE_NATIVE": "1", "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {B: transfer_destination()}}),
           **broken}
    p = rsw.run("send", A, "do not fall back", env=env)
    assert p.returncode == guard.EXIT_REFUSED
    assert rsw.sends() == []
    assert not any("--host" in call for call in rsw.calls())


def test_explicit_registered_source_and_discovery_use_same_verified_relocation(rsw):
    rsw.live(**{B: transfer_destination("srv_VPS")})
    env = {"FAKE_NATIVE": "1", "FAKE_UNREACHABLE_HOSTS": VPS_ENDPOINT,
           "FAKE_HOSTS": json.dumps([{"serverId": "srv_VPS", "status": "online", "enabled": True}]),
           "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {A: transfer_source("srv_BIGMAC")}, MAC_ENDPOINT: {}})}
    for flags in (["--server", "srv_VPS"], ["--server=srv_VPS"], []):
        rsw.log.unlink(missing_ok=True)
        p = rsw.run("agent", "send", *flags, "--behavior", "queue", A, "rebind", env=env)
        assert p.returncode == 0, p.stderr
        assert rsw.sends() == [["agent", "send", "--behavior", "queue", B, "rebind"]]


def test_explicit_registered_send_refuses_conflicting_ambient_host(rsw):
    p = rsw.run("send", "--server", "srv_VPS", "--behavior", "queue", A, "conflicting host", env={
        "FAKE_NATIVE": "1", "PASEO_HOST": MAC_ENDPOINT,
    })
    assert p.returncode == guard.EXIT_REFUSED
    assert rsw.sends() == []


def test_registered_cli_probe_never_resumes_an_archived_agent(rsw):
    env = {"FAKE_NATIVE": "1", guard.ALLOW_ENV: A,
           "FAKE_REMOTE_AGENTS": json.dumps({VPS_ENDPOINT: {A: {"Archived": True}}})}
    p = rsw.run("send", "--server", "srv_VPS", "--behavior", "queue", A, "must not wake", env=env)
    assert p.returncode == guard.EXIT_REFUSED and rsw.sends() == []
