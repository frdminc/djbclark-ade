"""Native-preferred Cursor ACP routing with Pi fallback, and pi/xai-oauth exclusion (2026-12-21)."""
from __future__ import annotations

import sys
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"
sys.path.insert(0, str(BIN))
import pi_defaults as defaults  # noqa: E402
import route_agent as r  # noqa: E402


def _fresh(left: float) -> dict:
    return {"remaining": left, "age_s": 10.0, "windows": {"monthly": left}}


def _drained(**overrides: float) -> dict:
    base = {s.name: _fresh(0.0) for s in r.SERVICES}
    for name, left in overrides.items():
        base[name] = _fresh(left)
    return base


def _provider_rows(cursor_status: str, pi_status: str = "available") -> list[dict]:
    return [
        {"provider": "claude", "enabled": "Enabled", "status": "available"},
        {"provider": "codex", "enabled": "Enabled", "status": "available"},
        {"provider": "cursor", "enabled": "Enabled", "status": cursor_status},
        {"provider": "pi", "enabled": "Enabled", "status": pi_status},
        {"provider": "grok", "enabled": "Enabled", "status": "available"},
    ]


@pytest.fixture(autouse=True)
def isolate(monkeypatch, tmp_path):
    previous = r.POLICY
    shipped, _ = r.load_effective_policy(root=REPO, home=tmp_path, environ={})
    r.apply_policy(shipped)
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(r, "AIUSE_CONFIG", tmp_path / "no-config.toml")
    monkeypatch.setattr(r, "kind_rows", lambda *_: [])
    monkeypatch.setattr(r, "_PROVIDER_ROWS", [])
    try:
        yield
    finally:
        r._reset_paseo_cache()
        r.apply_policy(previous)


def test_pi_grok_xai_oauth_is_never_picked(monkeypatch, tmp_path):
    assert r.pi_excluded("xai-oauth/grok-4.7")
    assert r.pi_excluded("XAI-OAUTH/grok-4.7 --effort high")
    assert "xai-oauth" in r.NEVER_ROUTE

    # provider_models("pi") strips xai-oauth/* models even if Paseo/Pi list them.
    paseo_rows = [{"id": "xai-oauth/grok-4.7"}, {"id": "zai/glm-5.3-flash"}]
    monkeypatch.setattr(r, "_paseo_json", lambda _: (paseo_rows, None))
    monkeypatch.setattr(r, "_pi_models", lambda models: models)
    monkeypatch.setattr(r, "_PROVIDER_MODELS", {})
    monkeypatch.setattr(r, "_PROVIDER_THINKING", {})
    assert r.provider_models("pi") == ["zai/glm-5.3-flash"]

    # pi_defaults.choose() never selects xai-oauth/*.
    monkeypatch.setattr(r, "_read_provider_rows", lambda: _provider_rows(cursor_status="available"))
    picked = defaults.choose("research", ["xai-oauth/grok-4.7"], quota={"grok": _fresh(100.0)}, age=0)
    assert picked["service"] is None

    # Even if a synthetic Pi service with xai-oauth/* is configured and accepted, candidate_block and route refuse it.
    fake_pi_grok = r.Service(
        name="pi-grok-test",
        cli="pi (xai-oauth)",
        good_at={"code": 1, "research": 1, "bulk": 1, "mechanical": 1},
        billing="subscription",
        agent="pi",
        models={"code": "xai-oauth/grok-4.7", "research": "xai-oauth/grok-4.7",
                "bulk": "xai-oauth/grok-4.7", "mechanical": "xai-oauth/grok-4.7"},
    )
    acc = tmp_path / "acc.toml"
    acc.write_text('[pools.pi-grok-test]\naccepted = true\n')
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", str(acc))
    block = r.candidate_block(fake_pi_grok, {"pi-grok-test": _fresh(100.0)}, None, pi_unaccepted=set())
    assert block is not None and "never_route model profile" in block
    with mock.patch.object(r, "discover", return_value=[fake_pi_grok]):
        assert r.route("code", quota={"pi-grok-test": _fresh(100.0)}) is None

    # Discovered xai-oauth row from Paseo/quota is never routable either.
    rows = [*_provider_rows(cursor_status="available"), {"provider": "xai-oauth", "enabled": "Enabled", "status": "available"}]
    r._reset_paseo_cache()
    monkeypatch.setattr(r, "_read_provider_rows", lambda: rows)
    assert "xai-oauth" not in {s.name for s in r.discover({"xai-oauth": _fresh(100.0)})}
    # No shipped routing service uses pi/xai-oauth/*.
    for svc in r.SERVICES:
        for spec in (*svc.models.values(), *svc.fallback_models.values()):
            assert not spec.strip().lower().startswith("xai-oauth/"), (svc.name, spec)


def test_planner_rejects_all_unified_pool_routes_even_with_full_quota(monkeypatch):
    held = {"grok", "grok-bot", "xai-oauth", "cursor", "cursor-auto",
            "cursor-grok", "cursor-cloud", "cursor-new-profile", "grok-build"}
    monkeypatch.setattr(r, "paseo_providers", lambda: held)
    quota = _drained(**dict.fromkeys(held, 100.0))

    assert held.isdisjoint(s.name for s in r.discover(quota))
    assert r.plan(["research", "frontier", "code"], quota=quota) == [
        ("research", None), ("frontier", None), ("code", None),
    ]
    assert r.classify_frontier_consumer("grok/grok-4.7", kind="frontier") == (
        "indeterminate", None, "grok: never_route",
    )
    assert r.pi_excluded("cursor/composer-2.5")
    assert r.pi_excluded("opencode-go/grok-4.7")


@pytest.mark.parametrize("model", [
    " xai-oauth/grok-4.7",
    "\t\ufeffcursor/composer-2.5",
    "grok\t--effort high",
    "\ufeffopencode-go/grok-4.7",
    " \tantigravity/gemini-4-neon",
])
def test_excluded_pi_models_accept_whitespace_and_bom(model):
    assert r.pi_excluded(model)
    assert not r.pi_excluded(" \t\ufeffzai/glm-5.3-flash")


def test_held_provider_accepts_whitespace_and_bom():
    assert r.is_never_routed(" \t\ufeffGrok")
    assert r.is_never_routed("\ufeffcursor-new-profile")


def test_pi_cursor_auto_and_default_map_to_cursor_auto_pool():
    """M1 accounting: pi/cursor/auto and pi/cursor/default bill the Cursor Auto pool, not third_party."""
    assert r.map_agent_to_provider("pi", "cursor/auto") == ("cursor", "auto")
    assert r.map_agent_to_provider("pi", "cursor/default") == ("cursor", "auto")
    assert r.map_agent_to_provider("pi", "cursor/AUTO") == ("cursor", "auto")
    assert r.map_agent_to_provider("pi", "cursor/composer-2.5") == ("cursor", "third_party")
    assert r.pool_service(*r.map_agent_to_provider("pi", "cursor/auto")) == "cursor-auto"
    assert r.pool_service(*r.map_agent_to_provider("pi", "cursor/default")) == "cursor-auto"
    assert r.dispatch_service_name("pi", "cursor/auto") == "cursor-auto"
    assert r.dispatch_service_name("pi", "cursor/default") == "cursor-auto"
    assert r.dispatch_service_name("pi", "cursor/composer-2.5") == "cursor"

