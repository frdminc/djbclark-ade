"""Managed profiles reconcile by ID and verify both daemon and disk."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_paseo_profiles as profiles  # noqa: E402


class Daemon:
    def __init__(self, path):
        self.path = path
        self.live = [
            {"id": "local", "provider": "pi", "name": "Local", "custom": {"keep": True}},
            {"id": "ade-advisor-codex", "provider": "codex", "name": "Old"},
        ]
        self.models = ["gpt-6.2-sol", "gpt-6.2-astra"]
        self.patches = []
        self.mcp = self
        self.save()

    def save(self):
        self.path.write_text(json.dumps({"daemon": {"agentProfiles": self.live, "other": 1}, "plugins": {}}))

    def list_providers(self):
        return [{"id": "codex", "enabled": True, "status": "available"}]

    def list_models(self, provider):
        assert provider == "codex"
        return [{"id": model, "thinkingOptions": [{"id": "high"}]} for model in self.models]

    def call_tool(self, name, args=None):
        if name == "list_profiles":
            return {"profiles": [{"options": None, "thinkingOptionId": None, **row} for row in self.live]}
        assert name == "inspect_provider"
        return {"provider": args["provider"], "selectedModel": args["settings"]["model"],
                "enabled": True, "modes": [{"id": "full-access"}]}

    def _ws(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def rpc(self, message, *, expected_type):
        assert message["type"] == "set_daemon_config_request"
        assert expected_type == "set_daemon_config_response"
        assert set(message["config"]) == {"agentProfiles"}
        self.patches.append(message)
        self.live = message["config"]["agentProfiles"]
        self.save()
        return {"config": message["config"]}, []


@pytest.fixture
def daemon(monkeypatch, tmp_path):
    instance = Daemon(tmp_path / "config.json")
    monkeypatch.setattr(profiles, "PaseoClient", lambda **kwargs: instance)
    return instance


def test_preview_apply_and_noop(daemon, tmp_path):
    preview = profiles.provision(ROOT, home=tmp_path)
    assert preview["action"] == "preview"
    assert not daemon.patches

    applied = profiles.provision(ROOT, apply=True, home=tmp_path)
    assert applied["action"] == "applied"
    saved = json.loads(daemon.path.read_bytes())
    assert saved["daemon"]["other"] == 1
    assert saved["plugins"] == {}
    assert daemon.live[0]["custom"] == {"keep": True}
    assert [row["id"] for row in daemon.live] == ["local", "ade-advisor-codex", "ade-advisor-astra"]
    assert daemon.live[-1]["thinkingOptionId"] == "high"

    noop = profiles.provision(ROOT, apply=True, home=tmp_path)
    assert noop["action"] == "unchanged"
    assert len(daemon.patches) == 1


def test_unsupported_model_is_skipped(daemon, tmp_path):
    daemon.models = ["gpt-6.2-sol"]
    result = profiles.provision(ROOT, apply=True, home=tmp_path)
    assert result["skipped"] == {"ade-advisor-astra": "model unavailable"}
    assert len(daemon.live) == 2


def test_persisted_drift_refuses_patch(daemon, tmp_path):
    daemon.path.write_text('{"daemon":{"agentProfiles":[{"id":"new-local"}]}}')
    with pytest.raises(profiles.ProfilesError, match="live and persisted profiles differ"):
        profiles.provision(ROOT, apply=True, home=tmp_path)
    assert not daemon.patches
