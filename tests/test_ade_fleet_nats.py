"""Fleet wrapper checks using an owned Unix socket and explicit test boundaries."""

import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("test_fleet_coord_driver", ROOT / "bin/ade_coord.py")
coord = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coord)


@pytest.fixture
def enrolled(monkeypatch, tmp_path):
    with tempfile.TemporaryDirectory(prefix="fleet-", dir="/tmp") as state:
        manifest = tmp_path / "generation.json"
        manifest.write_text(json.dumps({"generation": "g1", "reconciled": True}))
        cfg = {
            "state_dir": state, "generation_manifest": str(manifest), "generation": "g1",
            "identity": {"host": "mac", "server": "s1"},
            "roles": {}, "claims": {}, "aliases": {}, "assignments": {},
        }
        config = tmp_path / "config.json"
        config.write_text(json.dumps(cfg))
        marker = tmp_path / "marker.json"
        marker.write_text(json.dumps({"config": str(config)}))
        monkeypatch.setenv("ADE_COORD_CONFIG", str(config))
        monkeypatch.setenv("ADE_COORD_ENROLLMENT_MARKER", str(marker))
        yield cfg


@pytest.mark.parametrize("command", sorted(coord.FLEET_RUNTIME_COMMANDS))
def test_runtime_never_uses_credential_boundary(enrolled, monkeypatch, command):
    def forbidden(*_args):
        pytest.fail("Fleet runtime entered the CLI fallback")
    monkeypatch.setattr(coord, "pinned_credential_boundary", forbidden)
    monkeypatch.setattr(coord, "runtime_root", forbidden)
    with pytest.raises(coord.CoordinationError, match="^DAEMON_UNAVAILABLE$"):
        coord.call(command, {}, cfg=enrolled)


def test_missing_socket_returns_structured_cli_error(enrolled, monkeypatch, tmp_path):
    monkeypatch.setenv("ADE_COORD_NODE", str(tmp_path / "nonexistent-node"))
    monkeypatch.setenv("ADE_COORD_BUNDLE_ROOT", str(tmp_path / "nonexistent-bundle"))
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin/ade-coord"), "fleet", "health", "publish"],
        input='{"host":"mac","beacon":{}}', text=True, capture_output=True, timeout=10, check=False,
    )
    assert proc.returncode == 1
    assert json.loads(proc.stdout) == {"ok": False, "error": {"code": "DAEMON_UNAVAILABLE"}}


def test_cas_conflict_survives_socket_and_python_cli(enrolled):
    current = {"seq": 18, "record": {"interactive_host": "mac"}}
    request = {"key": "interactive", "expected_seq": 12, "record": {"interactive_host": "none"}}
    received = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(Path(enrolled["state_dir"]) / "coord.sock"))
        server.listen(1)
        server.settimeout(5)

        def reply():
            conn, _ = server.accept()
            with conn, conn.makefile("rb") as reader:
                conn.settimeout(5)
                received.append(json.loads(reader.readline()))
                body = {"ok": False, "error": {"code": "CAS_CONFLICT", "current": current}}
                conn.sendall(json.dumps(body).encode() + b"\n")

        worker = threading.Thread(target=reply)
        worker.start()
        try:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "bin/ade-coord"), "fleet", "state", "cas"],
                input=json.dumps(request), text=True, capture_output=True, timeout=10, check=False,
            )
        finally:
            worker.join(timeout=6)
    assert proc.returncode == 1
    assert json.loads(proc.stdout) == {"ok": False, "error": {"code": "CAS_CONFLICT", "current": current}}
    assert received[0]["command"] == "fleet state cas"
    assert received[0]["input"] == {**request, "generation": "g1"}


def test_provision_confirmation_fails_before_any_config_or_boundary(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("Unconfirmed fleet provisioning reached a managed boundary")
    monkeypatch.setattr(coord, "config", forbidden)
    with pytest.raises(coord.CoordinationError, match="^INVALID$"):
        coord.call("broker provision-fleet", {"confirm": "ADE_COORD_V1"})


@pytest.mark.parametrize(
    ("command", "payload"),
    [("fleet doctor", {}), ("broker provision-fleet", {"confirm": "ADE_FLEET_V1"})],
)
def test_explicit_admin_commands_keep_managed_cli_path(enrolled, monkeypatch, tmp_path, command, payload):
    boundary = str(tmp_path / "fake-boundary")
    monkeypatch.setattr(coord, "pinned_credential_boundary", lambda cfg: boundary)
    monkeypatch.setattr(coord, "runtime_root", lambda: ROOT)
    monkeypatch.setenv("ADE_COORD_NODE", str(tmp_path / "fake-node"))
    calls = []

    def invoke(argv, *, input, **_kwargs):
        calls.append(argv)
        assert json.loads(input) == {**payload, "generation": "g1"}
        return subprocess.CompletedProcess(argv, 0, b'{"ok":true,"result":{"streams":[]}}')

    monkeypatch.setattr(coord.subprocess, "run", invoke)
    assert coord.call(command, payload, cfg=enrolled) == {"streams": []}
    assert len(calls) == 1
    assert calls[0][0] == boundary
    assert calls[0][-4:-2] == command.split()
