"""Canonical aiuse subscription identity (`openai:codex`) binds `codex` and stays isolated from `openai_api`."""
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import route_agent as r


def subscription():
    # Sanitized shape observed from installed aiuse 5.1.2 / Schema 1.6-1.8.
    return {"provider": "codex", "vendor": "openai", "pool_id": "openai:codex",
            "pool_family": None, "quota_scope": "pool", "usable_now": True,
            "headroom_percent": 74.0, "age_seconds": 0,
            "windows": [{"label": "Codex weekly quota", "window_id": "secondary",
                         "state": "ok", "remaining_percent": 74.0,
                         "headroom_percent": 74.0}]}


def test_canonical_subscription_available_and_windows_bind_codex():
    pool = r._providers_from_available([subscription()], 0)
    assert pool["codex"]["remaining"] == 74.0
    assert pool["codex"]["windows"]["Codex weekly quota"] == 74.0
    assert r.pool_service("codex", None) is None  # unnamed metadata alone stays unknown
    assert r.pool_service("codex", "openai_api") is None  # prepaid API credits never map to codex


def test_parent_subscription_id_ignores_exhausted_api_window():
    account = subscription()
    account["windows"].extend([
        {"label": "session", "state": "ok", "remaining_percent": 17.0,
         "headroom_percent": 17.0},
        {"label": "OpenAI API credits", "pool_family": "openai_api",
         "state": "exhausted", "remaining_percent": 0.0, "headroom_percent": 0.0}])
    pools = r._providers_from_accounts([account], 0)
    assert pools["codex"]["remaining"] == 17.0


@pytest.mark.parametrize("change", [
    {"pool_id": None}, {"pool_id": "openai:unclaimed"},
    {"vendor": None}, {"vendor": "other"},
    {"pool_id": "openai:openai_api"},
    {"pool_family": "openai_api"}])
def test_missing_or_contradictory_identity_does_not_grant_codex(change):
    row = subscription()
    row.update(change)
    pools = r._providers_from_available([row], 0)
    assert "codex" not in pools


@pytest.mark.parametrize("change,expected", [
    ({"age_seconds": r.STALE_SOFT + 1}, None),
    ({"usable_now": False}, 0.0),
    ({"state": "blocked"}, 0.0),
    ({"headroom_percent": 0.0}, 0.0)])
def test_canonical_id_preserves_freshness_and_blocking(change, expected):
    row = subscription()
    row.update(change)
    assert r._providers_from_available([row], 0)["codex"]["remaining"] == expected


def test_exclusion_tightens_codex_subscription():
    pools = {"codex": {"remaining": 74.0}}
    row = subscription()
    row["reason"] = "operator-disabled"
    r._apply_excluded(pools, [row])
    assert pools["codex"]["remaining"] == 0.0


def test_subscription_routes_frontier_code_and_mechanical_despite_zero_api_credits():
    pools = r._providers_from_available([subscription()], 0)
    services = [r.BY_NAME["codex"]]
    with mock.patch.object(r, "discover", return_value=services), mock.patch.object(r, "operator_disabled", return_value=set()):
        mech = r.route("mechanical", quota=pools)
        assert mech.service.name == "codex"
        assert mech.model.startswith("gpt-6-luna")
        code = r.route("code", quota=pools)
        assert code.service.name == "codex"
        assert "sol" in code.model
        frontier = r.route("frontier", quota=pools)
        assert frontier.service.name == "codex"
        assert "astra" in frontier.model


@pytest.mark.parametrize("parent_change,child_change", [
    ({"pool_family": "openai_api"}, {}),
    ({"vendor": "other"}, {}),
    ({}, {"vendor": "other"}),
    ({}, {"vendor": None}),
    ({}, {"provider": "other"}),
    ({}, {"provider": None}),
    ({}, {"provider": "other", "vendor": "openai", "pool_id": "openai:codex"}),
])
def test_direct_snapshot_windows_cannot_inherit_contradictory_identity(parent_change, child_change):
    row = subscription()
    row.update(parent_change)
    row["windows"][0].update(child_change)
    pools = r._providers_from_accounts([row], 0)
    assert pools.get("codex", {}).get("remaining") is None


def test_conflicting_parent_family_is_closed_in_available_and_snapshot_paths():
    row = subscription()
    row["pool_family"] = "openai_api"
    for parse in (r._providers_from_available, r._providers_from_accounts):
        pools = parse([row], 0)
        assert pools.get("codex", {}).get("remaining") is None


def test_explicit_openai_api_pool_does_not_use_codex_subscription():
    api = subscription()
    api.update(pool_id="openai:openai_api", pool_family="openai_api", headroom_percent=0)
    pools = r._providers_from_available([subscription(), api], 0)
    assert r.dispatch_service_name("pi", "openai/gpt-6-luna") == "pi"
    assert pools["pi"]["remaining"] == 0
    assert pools["codex"]["remaining"] == 74.0


def test_metered_openai_quota_keys_never_enter_dispatch():
    quota = {key: {"remaining": 95, "age_s": 0} for key in ("pi", "openai:openai_api")}
    with mock.patch.object(r, "paseo_providers", return_value=set()), \
         mock.patch.object(r, "service_ready", return_value=False), \
         mock.patch.object(r, "operator_disabled", return_value=set()):
        assert {svc.name for svc in r.discover(quota)}.isdisjoint(quota)
        assert r.route("bulk", quota=quota) is None
