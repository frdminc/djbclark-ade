"""Native-preferred Cursor ACP routing with Pi fallback, and pi/xai-oauth exclusion (2026-12-21)."""
from __future__ import annotations

import contextlib
import io
import json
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


def test_native_cursor_available_picks_native_without_fallback_warning(monkeypatch):
    rows = _provider_rows(cursor_status="available", pi_status="available")
    monkeypatch.setattr(r, "_read_provider_rows", lambda: rows)

    c_composer = r.route("mechanical", quota=_drained(cursor=95.0))
    assert c_composer is not None
    assert c_composer.service.name == "cursor"
    assert c_composer.effective_agent == "cursor"
    assert c_composer.model == "composer-2.5"
    assert "--provider cursor/composer-2.5" in c_composer.dispatch
    assert c_composer.fallback_warning == ""
    assert not any("falling back to pi" in w for w in c_composer.dispatch_warnings)

    c_auto = r.route("code", quota=_drained(**{"cursor-auto": 95.0}))
    assert c_auto is not None
    assert c_auto.service.name == "cursor-auto"
    assert c_auto.effective_agent == "cursor"
    assert c_auto.model == "default"
    assert "--provider cursor/default" in c_auto.dispatch
    assert c_auto.fallback_warning == ""
    assert not any("falling back to pi" in w for w in c_auto.dispatch_warnings)


def test_native_cursor_in_error_falls_back_to_pi_with_dispatch_warning(monkeypatch):
    rows = _provider_rows(cursor_status="error", pi_status="available")
    monkeypatch.setattr(r, "_read_provider_rows", lambda: rows)

    c_composer = r.route("mechanical", quota=_drained(cursor=95.0))
    assert c_composer is not None
    assert c_composer.service.name == "cursor"
    assert c_composer.effective_agent == "pi"
    assert c_composer.model == "cursor/composer-2.5"
    assert "--provider pi/cursor/composer-2.5" in c_composer.dispatch
    assert "native cursor provider is unavailable (status: error)" in c_composer.fallback_warning
    assert "falling back to pi/cursor/composer-2.5" in c_composer.fallback_warning
    assert any("falling back to pi/cursor/composer-2.5" in w for w in c_composer.dispatch_warnings)

    c_auto = r.route("code", quota=_drained(**{"cursor-auto": 95.0}))
    assert c_auto is not None
    assert c_auto.service.name == "cursor-auto"
    assert c_auto.effective_agent == "pi"
    assert c_auto.model == "cursor/auto"
    assert "--provider pi/cursor/auto" in c_auto.dispatch
    assert "native cursor provider is unavailable (status: error)" in c_auto.fallback_warning
    assert any("falling back to pi/cursor/auto" in w for w in c_auto.dispatch_warnings)


def test_plan_json_reports_native_vs_pi_fallback_and_warning(monkeypatch):
    quota = _drained(cursor=95.0)
    lead_id = "11111111-1111-1111-1111-111111111111"

    def run_plan(cursor_status: str) -> dict:
        r._reset_paseo_cache()
        monkeypatch.setattr(r, "_read_provider_rows", lambda: _provider_rows(cursor_status=cursor_status))
        monkeypatch.setattr(r, "load_snapshot", lambda **_: (quota, 10.0))
        monkeypatch.setattr(r, "operator_disabled", lambda *_: set())
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = r.main([
                "plan", "--kinds", "mechanical", "--json",
                "--lead", lead_id, "--slice", "s1", "--cwd", str(REPO),
            ])
        assert rc == 0, err.getvalue()
        return json.loads(out.getvalue())["slices"][0]

    native_slice = run_plan("available")
    assert native_slice["service"] == "cursor"
    assert native_slice["agent"] == "cursor"
    assert native_slice["model"] == "composer-2.5"
    assert "--provider cursor/composer-2.5" in native_slice["dispatch"]
    assert not any("falling back" in w for w in native_slice["dispatch_warnings"])

    fallback_slice = run_plan("error")
    assert fallback_slice["service"] == "cursor"
    assert fallback_slice["agent"] == "pi"
    assert fallback_slice["model"] == "cursor/composer-2.5"
    assert "--provider pi/cursor/composer-2.5" in fallback_slice["dispatch"]
    assert any(
        "native cursor provider is unavailable (status: error)" in w
        and "falling back to pi/cursor/composer-2.5" in w
        for w in fallback_slice["dispatch_warnings"]
    )


def test_cursor_not_ready_when_both_native_and_pi_unavailable(monkeypatch):
    rows = _provider_rows(cursor_status="error", pi_status="error")
    monkeypatch.setattr(r, "_read_provider_rows", lambda: rows)

    assert not r.service_ready(r.BY_NAME["cursor"])
    assert r.route("mechanical", quota=_drained(cursor=95.0)) is None


def test_pi_grok_xai_oauth_is_never_picked(monkeypatch, tmp_path):
    assert r.pi_excluded("xai-oauth/grok-4.7")
    assert r.pi_excluded("XAI-OAUTH/grok-4.7 --effort high")
    assert "xai-oauth" in r.PI_EXCLUDED_NAMESPACES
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
    assert block is not None and "excluded Pi namespace" in block and "xai-oauth" in block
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


@pytest.mark.parametrize("cursor_status", ["available", "error"])
def test_pi_defaults_never_picks_cursor_auto(monkeypatch, cursor_status):
    """M1: Pi ade/auto keeps only Composer 2.5 (pi_auto_fallback=True) and never selects cursor-auto."""
    assert r.BY_NAME["cursor"].pi_auto_fallback is True
    assert r.BY_NAME["cursor-auto"].pi_auto_fallback is False
    rows = _provider_rows(cursor_status=cursor_status, pi_status="available")
    monkeypatch.setattr(r, "_read_provider_rows", lambda: rows)

    models_with_auto = ["cursor/auto", "cursor/composer-2.5", "zai/glm-5.3-flash"]
    # Even with cursor-auto at 95% and Composer drained, ade/auto must never select cursor-auto.
    auto_only_quota = _drained(**{"cursor-auto": 95.0})
    for kind in ("code", "bulk"):
        res = defaults.choose(kind, models_with_auto, quota=auto_only_quota, age=0)
        assert res["service"] != "cursor-auto", (cursor_status, kind, res)
        assert res.get("model_id") != "cursor/auto", (cursor_status, kind, res)

    # With both cursor-auto (rank 14) and cursor Composer (rank 20) healthy, ade/auto picks Composer, not Auto.
    both_quota = _drained(**{"cursor-auto": 95.0, "cursor": 90.0})
    code_res = defaults.choose("code", models_with_auto, quota=both_quota, age=0)
    assert code_res["service"] == "cursor"
    assert code_res["model_id"] == "cursor/composer-2.5"
    bulk_res = defaults.choose("bulk", models_with_auto, quota=both_quota, age=0)
    assert bulk_res["service"] == "cursor"
    assert bulk_res["model_id"] == "cursor/composer-2.5"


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

