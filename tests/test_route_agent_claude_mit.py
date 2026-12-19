"""Account isolation and explicit routing for the MIT Claude subscription."""

import json
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))

import ade_claude_account
import route_agent as ra

MIT = "claude-mit"
MAX_EMAIL = "active-max@example.test"


@pytest.fixture
def account(monkeypatch):
    acct = ra._configured_claude_accounts()[MIT]
    providers = {MIT: ade_claude_account.provider_entry(acct)}
    monkeypatch.setattr(ra, "active_claude_account", lambda: MAX_EMAIL)
    monkeypatch.setattr(ra, "_paseo_config_providers", lambda: providers)
    monkeypatch.setattr(ra, "paseo_providers", lambda: {MIT})
    monkeypatch.setattr(ade_claude_account, "status_row", lambda _acct, **_kwargs: {"ready": True})
    return acct, providers


@pytest.fixture
def quota(account):
    acct, _ = account
    return {
        "claude": {"remaining": 65, "age_s": 60},
        MIT: {
            "account": acct.email, "vendor": "anthropic", "pool_id": "anthropic:subscription",
            "remaining": 45, "windows": {"5-hour": 45, "weekly": 94}, "age_own": True, "age_s": 60,
        },
    }


@pytest.fixture
def frontier_service(monkeypatch):
    svc = ra.BY_NAME[MIT]
    svc = replace(svc, good_at={**svc.good_at, "frontier": 1},
                  models={**svc.models, "frontier": "claude-fable-5-2 --effort high"})
    monkeypatch.setattr(ra, "BY_NAME", {**ra.BY_NAME, MIT: svc})
    monkeypatch.setattr(ra, "SERVICES", [svc if item.name == MIT else item for item in ra.SERVICES])
    return svc


def aiuse_row(email, remaining, **fields):
    return {
        "provider": "claude", "vendor": "anthropic", "pool_id": "anthropic:subscription",
        "account": email, "pool_family": "default", "age_seconds": 60,
        "headroom_percent": remaining, "usable_now": True, "binding_window": "Claude Code 5-hour",
        "windows": [{"label": "Claude Code 5-hour", "remaining_percent": remaining},
                    {"label": "Claude Code weekly", "remaining_percent": 94}],
        **fields,
    }


def paseo_row(email, remaining, source="claude"):
    return {
        "sourceId": source, "account": {"label": email}, "fetchedAt": datetime.now(UTC).isoformat(),
        "report": {"status": "available", "windows": [{"label": "Session", "remainingPct": remaining}]},
    }


def test_snapshot_isolates_account_quota_and_excludes_pro_display_row(monkeypatch, account):
    acct, _ = account
    payload = {"fresh": True, "age_seconds": 60, "available": [
        aiuse_row(MAX_EMAIL, 63),
        aiuse_row(f" {acct.email.upper()} ", 45),
    ]}
    reports = [
        paseo_row(MAX_EMAIL, 67),
        paseo_row(acct.email.upper(), 2),
        paseo_row(acct.email, 1, source=MIT),
    ]
    monkeypatch.setattr(ra, "_read_snapshot_file", lambda: ([], None))
    monkeypatch.setattr(ra, "_aiuse_wanted", lambda: True)
    monkeypatch.setattr(ra, "aiuse_available", lambda _: (payload, "test aiuse"))
    monkeypatch.setattr(ra, "paseo_usage", lambda _: (reports, "test Paseo"))
    quota, _ = ra.load_snapshot()
    assert quota["claude"]["remaining"] == 63
    assert quota["claude"]["other_accounts"][0]["account"].lower() == acct.email
    assert quota[MIT]["remaining"] == 45
    assert quota[MIT]["account"] == acct.email
    assert quota[MIT]["age_own"] is True

    # The GUI report's exact label is useful for exclusion, but cannot fund a route.
    payload["available"][1]["pool_id"] = "anthropic:other"
    payload["available"].append(aiuse_row(acct.email, 95, provider=MIT, pool_family=None))
    quota, _ = ra.load_snapshot()
    assert quota["claude"]["remaining"] == 63
    assert MIT not in quota


def test_unknown_active_login_does_not_let_named_quota_fund_default(monkeypatch, account):
    acct, _ = account
    row = aiuse_row(acct.email, 95)
    payload = {"fresh": True, "age_seconds": 60, "available": [row]}
    monkeypatch.setattr(ra, "active_claude_account", lambda: None)
    monkeypatch.setattr(ra, "_read_snapshot_file", lambda: ([row], 60))
    monkeypatch.setattr(ra, "_aiuse_wanted", lambda: True)
    monkeypatch.setattr(ra, "aiuse_available", lambda _: (payload, "test aiuse"))
    monkeypatch.setattr(ra, "paseo_usage", lambda _: ([paseo_row(acct.email, 95)], "test Paseo"))
    quota, _ = ra.load_snapshot()
    assert "claude" not in quota
    assert MIT not in quota

    payload["available"].append(aiuse_row(None, 52))
    quota, _ = ra.load_snapshot()
    assert quota["claude"]["remaining"] == 52
    assert MIT not in quota


@pytest.mark.parametrize(("kind", "model"), [
    ("code", "claude-sonnet-5-5"),
    ("judgment", "claude-opus-5-5"),
    ("bulk", "claude-haiku-5-5"),
])
def test_explicit_mit_selects_verified_exact_model(quota, kind, model):
    choice = ra.route(kind, quota=quota, account_pool=MIT)
    assert choice.service.name == MIT
    assert choice.model.split()[0] == model
    assert f"--provider {MIT}/{model}" in choice.dispatch


@pytest.mark.parametrize("invalid_fields", [
    {"account": MAX_EMAIL},
    {"pool_id": "anthropic:other"},
    {"age_s": None},
    {"age_s": ra.STALE_SOFT + 1},
    {"age_own": False},
    {"windows": {"5-hour": 45, "weekly": None}},
    {"remaining": 19, "windows": {"5-hour": 19, "weekly": 94}},
])
def test_explicit_mit_refuses_unproven_quota_without_fallback(quota, invalid_fields):
    quota[MIT].update(invalid_fields)
    assert ra.route("code", quota=quota, account_pool=MIT) is None


def test_named_profile_must_be_available_locally(monkeypatch, quota):
    monkeypatch.setattr(ra, "paseo_providers", set)
    assert ra.route("code", quota=quota, account_pool=MIT) is None


@pytest.mark.parametrize("target_var", ["PASEO_HOST", "PASEO_DAEMON_URL", "PASEO_TARGET"])
def test_named_profile_refuses_daemon_target_override(monkeypatch, quota, account, target_var):
    acct, _ = account
    monkeypatch.setenv(target_var, "alternate-daemon")
    assert "requires the default Paseo daemon target" in ra._named_claude_binding_block(acct)
    assert ra.route("code", quota=quota, account_pool=MIT) is None


@pytest.mark.parametrize("parent", [
    {"env": {"ANTHROPIC_API_KEY": "test-override"}},
    {"command": "/blocked-test-command"},
])
def test_named_profile_rejects_inherited_parent_overrides(monkeypatch, quota, account, frontier_service, parent):
    _, providers = account
    providers["claude"] = {"label": "Claude", "env": {}}
    assert ra.route("code", quota=quota, account_pool=MIT).service.name == MIT
    providers["claude"] = parent
    assert ra.route("code", quota=quota, account_pool=MIT) is None
    verdict, _, reason = ra.classify_frontier_consumer(f"{MIT}/fable", provider_meta={MIT: providers[MIT]})
    assert verdict == "indeterminate"
    assert "base Claude provider overrides" in reason


def test_explicit_default_waives_low_bid_cap_and_preserves_seat_and_floor(quota):
    assert ra.route("judgment", quota=quota, role="keeper").service.name == "claude"
    assert ra.route("judgment", quota=quota, account_pool="claude").service.name == "claude"
    assert ra.route("judgment", quota=quota, account_pool="claude", role="techno-euphora-lead") is None
    assert ra.route("judgment", quota=quota, account_pool="claude", min_headroom=66) is None
    assert ra.route("code", quota=quota, account_pool=MIT, role="keeper") is None


def test_stock_mit_frontier_is_refused_on_cli(monkeypatch, quota, capsys):
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 60))
    assert ra.main(["route", "--kind", "frontier", "--account-pool", MIT, "--json"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["service"] is None
    assert "frontier model is not configured and verified for this account" in result["reason"]
    assert not any(reason.startswith("claude:") for reason in result["skipped"])
    assert ra.classify_frontier_consumer("claude-mit/fable")[0] == "indeterminate"


def test_missing_model_remains_indeterminate_with_no_provider_config(monkeypatch):
    monkeypatch.setattr(ra, "_claude_account_profiles", set)
    assert ra.classify_frontier_consumer(MIT, provider_meta={})[0] == "indeterminate"


def test_verified_named_frontier_uses_own_scope_and_rechecks_binding(monkeypatch, quota, account, frontier_service):
    acct, providers = account
    assert ra.reservation_peers(MIT, quota) == {MIT}
    assert MIT not in ra.reservation_peers("claude", quota)
    refusals = []
    assert ra.plan(["frontier"], quota=quota, account_pool=MIT, refusals=refusals) == [("frontier", None)]
    assert "no fresh account-matched Fable sublimit" in refusals[0]

    quota[MIT].update(sublimits={"fable": 59}, sublimit_ages={"fable": 25})
    monkeypatch.setattr(ra, "kind_rows", lambda *_: [])
    assert ra.default_frontier_estimate(MIT, quota) == 3.0
    plan = ra.plan(["frontier", "frontier"], quota=quota, account_pool=MIT)
    assert [choice.service.name for _, choice in plan] == [MIT, MIT]
    remaining = ra.subtract_reservations(quota, [{"pool": MIT, "estimate_pct": 10}])
    assert remaining["claude"] == quota["claude"]
    assert remaining[MIT]["sublimits"]["fable"] == 49
    for model in ("fable", "claude-fable-5-2"):
        assert ra.classify_frontier_consumer(f"{MIT}/{model}", provider_meta=providers) == ("frontier", MIT, None)
    assert ra.classify_frontier_consumer(f"{MIT}/claude-mythos-5-2", provider_meta=providers)[0] == "indeterminate"

    quota[MIT].update(sublimits={"fable": 20})
    monkeypatch.setattr(ra, "kind_rows", lambda *_: [{"measured_usage_pct": 35}])
    assert not ra.pool_fits(frontier_service, "frontier", quota[MIT])
    assert ra.route("frontier", quota=quota, account_pool=MIT) is None

    # A once-valid reservation cannot admit after the provider has been rebound.
    providers[MIT]["env"] = {"CLAUDE_CONFIG_DIR": str(Path(acct.config_dir).parent / "rebound")}
    assert ra.classify_frontier_consumer(f"{MIT}/fable", provider_meta=providers)[0] == "indeterminate"
    assert ra.route("code", quota=quota, account_pool=MIT) is None


def test_named_frontier_wave_charges_the_fable_sublimit(monkeypatch, quota, frontier_service):
    monkeypatch.setattr(ra, "kind_rows", lambda *_: [{"measured_usage_pct": 35.0}] * 3)
    quota[MIT].update(remaining=90, windows={"5-hour": 90, "weekly": 94},
                      sublimits={"fable": 59}, sublimit_ages={"fable": 25})
    assert ra.default_frontier_estimate(MIT, quota) == 35.0
    plan = ra.plan(["frontier", "frontier"], quota=quota, account_pool=MIT)
    assert plan[0][1].service.name == frontier_service.name
    # The first slice leaves 55% on the tightest account window but 24% of Fable.
    assert plan[1] == ("frontier", None)


def test_named_plan_refuses_a_remote_pin(monkeypatch, quota, capsys):
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 60))
    monkeypatch.setattr(ra, "_ledger_for_plan",
                        lambda *_, **_kw: (quota, 60, ra._ledger.View([]), [], None, 100))
    assert ra.main(["plan", "--kinds", "code", "--account-pool", MIT, "--host", "other-test-host", "--json"]) == 0
    [slice_] = json.loads(capsys.readouterr().out)["slices"]
    assert slice_["service"] is None and slice_["dispatch"] is None
    assert "account readiness is verified locally; cannot use --host other-test-host" in slice_["why"]


def test_remote_plan_can_choose_a_pool_other_than_mit(monkeypatch, quota, capsys):
    import ade_fleet_router

    mit = replace(ra.BY_NAME[MIT], good_at={"code": 1})
    monkeypatch.setattr(ra, "SERVICES", [ra.BY_NAME["claude"], mit])
    monkeypatch.setattr(ra, "BY_NAME", {**ra.BY_NAME, MIT: mit})
    assert ra.route("code", quota=quota).service.name == MIT
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 60))
    monkeypatch.setattr(ra, "_ledger_for_plan",
                        lambda *_, **_kw: (quota, 60, ra._ledger.View([]), [], None, 100))
    monkeypatch.setattr(ade_fleet_router, "load_fleet_snapshot", lambda: None)
    assert ra.main(["plan", "--kinds", "code", "--host", "other-test-host", "--json"]) == 0
    [slice_] = json.loads(capsys.readouterr().out)["slices"]
    assert slice_["service"] == "claude"
    assert MIT not in slice_["dispatch"]


def test_named_reserve_requires_local_origin_and_target(monkeypatch, quota, frontier_service, capsys):
    quota[MIT].update(sublimits={"fable": 59}, sublimit_ages={"fable": 25})
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 60))
    monkeypatch.setattr(ra, "_local_paseo_server_id", lambda: "srv_local")
    reserved = []

    def reserve(**kwargs):
        reserved.append(kwargs)
        return {"id": "test-reservation"}

    monkeypatch.setattr(ra._ledger, "reserve", reserve)
    base = ["reserve", "--kinds", "frontier", "--pool", MIT, "--holder", "test-lead", "--json"]
    for remote in (["--origin-server-id", "srv_remote"], ["--target-server-id", "srv_remote"]):
        assert ra.main([*base, *remote]) == 75
        assert "verified only on this host" in capsys.readouterr().err
    assert reserved == []
    assert ra.main(base) == 0
    assert (reserved[0]["origin_server_id"], reserved[0]["target_server_id"]) == ("srv_local", "srv_local")


def test_settlement_accounts_for_named_fable_sublimit_age(quota):
    row = {"pool": MIT}
    quota[MIT].update(age_s=3, sublimits={"fable": 59}, sublimit_ages={"fable": 125})
    assert ra.reading_epoch(quota, now=1000)(row) == 875
    quota[MIT]["sublimit_ages"].clear()
    assert ra.reading_epoch(quota, now=1000)(row) is None
