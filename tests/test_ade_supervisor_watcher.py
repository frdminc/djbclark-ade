"""A host's system-origin admission cannot travel to another daemon."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_supervisor_watcher as watcher  # noqa: E402


@pytest.mark.parametrize(("environment", "server", "admitted"), [
    ({}, "srv_local", True),
    ({}, "srv_other", False),
    ({"ADE_PASEO_URL": "ws://localhost:7245/ws"}, "srv_other", False),
    ({"PASEO_HOST": "admitted-host"}, "srv_local", False),
])
def test_watcher_selection_binds_system_admission_to_local_daemon(monkeypatch, tmp_path, environment, server, admitted):
    target = "98dbfeb4-cdf0-42ec-a9b9-2612cf34ac09"
    (tmp_path / "server-id").write_text("srv_local\n")
    for key in ("ADE_PASEO_URL", "PASEO_HOST", "ADE_SEND_ORIGIN_OFF"):
        monkeypatch.delenv(key, raising=False)
    for key, value in environment.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(watcher, "resolve_paseo_home", lambda: tmp_path)
    monkeypatch.setattr(watcher, "clients_compatible", lambda *_: True)
    monkeypatch.setattr(watcher, "read_config",
                        lambda _: {"channel": "paseo", "target": target, "server_id": server})

    def fetch_agent(agent_id):
        assert admitted, "must not select an unadmitted fallback"
        return {"id": agent_id, "archivedAt": None, "status": "idle"}

    ws = SimpleNamespace(
        server_info={"serverId": server, "features": {"nonAgentMessageQueueArchiveGuard": True, "systemMessageOrigin": True}},
        fetch_agent=fetch_agent,
    )
    assert watcher.watcher(ws) == (target if admitted else None)
