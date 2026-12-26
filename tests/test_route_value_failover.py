"""Fixture tests for value-based per-model routing and plan-to-API failover (#1865)."""
from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import route_agent as ra  # noqa: E402


LEAD = "6302bea5-9b20-4134-bcc7-7726c403eea5"
WINDOW = "/tmp/route-value-failover-wt"


@pytest.fixture
def isolated_router(monkeypatch, tmp_path):
    """Isolate live host state (Paseo providers, Pi latches, Pi acceptance, fleet)."""
    monkeypatch.setattr(ra, "paseo_providers", lambda: {"pi", "claude", "codex", "cursor", "antigravity"})
    blocks = tmp_path / "blocks.json"
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(blocks))
    monkeypatch.setenv("ADE_FLEET_ENABLED", "0")
    monkeypatch.setenv("PASEO_AGENT_ID", "")
    monkeypatch.setattr(ra, "operator_disabled", ra.pi_blocked_services)
    return {"blocks": blocks, "tmp_path": tmp_path}


def _drained_other_pools() -> dict[str, dict]:
    return {
        "codex": {"remaining": 0.0, "age_s": 5.0},
        "antigravity-neon": {"remaining": 0.0, "age_s": 5.0},
        "antigravity-carbon": {"remaining": 0.0, "age_s": 5.0},
        "cursor-auto": {"remaining": 0.0, "age_s": 5.0},
        "cursor": {"remaining": 0.0, "age_s": 5.0},
        "cursor-cloud": {"remaining": 0.0, "age_s": 5.0},
        "cursor-grok": {"remaining": 0.0, "age_s": 5.0},
        "zai": {"remaining": 0.0, "age_s": 5.0},
    }


def _fresh_api(**over) -> dict:
    base = {
        "remaining": 95.0,
        "age_s": 10.0,
        "balance_usd": 190.0,
        "spent_usd": 10.0,
        "refill_capacity_usd": 200.0,
    }
    base.update(over)
    return base


# 1. Plan pool below reserve with an accepted API pool gives an API route plus a warning.

@pytest.mark.parametrize(
    ("kind", "expected_model", "expected_price"),
    [
        ("judgment", "anthropic/claude-opus-5-5 --effort high", "~$4/MTok"),
        ("ui-automation", "anthropic/claude-sonnet-5-5 --effort high", "~$2/MTok"),
    ],
)
def test_plan_below_reserve_fails_over_to_accepted_api_pool_with_warning(
    isolated_router, monkeypatch, capsys, kind, expected_model, expected_price
):
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 0.0, "age_s": 10.0},
        "anthropic": _fresh_api(),
    }
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 10.0))
    rc = ra.main([
        "plan", "--kinds", kind,
        "--lead", LEAD, "--slice", "probe", "--cwd", WINDOW, "--json",
    ])
    captured = capsys.readouterr()
    assert rc == 0
    payload = json.loads(captured.out)
    [sl] = payload["slices"]
    assert sl["service"] == "anthropic"
    assert sl["agent"] == "pi"
    assert sl["model"] == expected_model
    expected_provider = f"--provider pi/{expected_model.split()[0]}"
    assert expected_provider in sl["dispatch"]
    assert "--thinking high" in sl["dispatch"]
    assert any(
        "plan pool below reserve; using pi/anthropic API at " in w and expected_price in w
        for w in sl["dispatch_warnings"]
    )
    assert f"route_agent: failover {kind}:" in captured.err
    assert f"using pi/anthropic API at {expected_price}" in captured.err


# 2. Both routes ineligible gives (none) with both reasons.

def test_both_routes_ineligible_returns_none_with_both_reasons(isolated_router, monkeypatch, capsys):
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 0.0, "age_s": 10.0},
        "anthropic": _fresh_api(remaining=0.0, balance_usd=0.0, spent_usd=200.0,
                                exhausted_reason="Anthropic organization API spend limit"),
    }
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 10.0))
    rc = ra.main(["plan", "--kinds", "judgment", "--lead", LEAD, "--slice", "probe", "--cwd", WINDOW, "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    [sl] = json.loads(captured.out)["slices"]
    assert sl["service"] is None
    assert "claude: keeper-reserve low-bid cap" in sl["why"]
    assert "anthropic:" in sl["why"]
    assert "spend ceiling" in sl["why"] or "0% headroom" in sl["why"]


def test_both_routes_ineligible_with_pi_latch_names_both_reasons(isolated_router, monkeypatch, capsys):
    isolated_router["blocks"].write_text(json.dumps({
        "schema_version": 1,
        "blocked": {"anthropic": {"at": datetime.now(UTC).isoformat(), "reason": "billing"}},
    }))
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 0.0, "age_s": 10.0},
        "anthropic": _fresh_api(),
    }
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 10.0))
    rc = ra.main(["plan", "--kinds", "judgment", "--lead", LEAD, "--slice", "probe", "--cwd", WINDOW, "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    [sl] = json.loads(captured.out)["slices"]
    assert sl["service"] is None
    assert "claude: keeper-reserve low-bid cap" in sl["why"]
    assert "anthropic: Pi spend-cap latch active (billing)" in sl["why"]


# 3. Plan pool healthy gives the plan route (cheaper) and existing plan-healthy behaviour is unchanged.

def test_plan_healthy_prefers_cheaper_plan_route_even_with_expiring_api_grant(isolated_router):
    soon = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 80.0, "age_s": 10.0},
        "anthropic": _fresh_api(remaining=95.0, resets_at=soon),
    }
    for kind, expected_model in (("ui-automation", "sonnet --effort high"), ("code", "sonnet --effort high")):
        choice = ra.route(kind, quota=quota)
        assert choice is not None
        assert choice.service.name == "claude"
        assert choice.model == expected_model
        assert choice.failover_warning == ""
        assert choice.marginal_cost_usd_per_mtok == 0.0
        placed = ra.replace(choice, placement=ra.Placement(lead=LEAD, slice="ok", cwd=WINDOW))
        assert placed.dispatch_warnings == []


def test_plan_healthy_judgment_without_keeper_reserve_prefers_plan_over_api(isolated_router, monkeypatch):
    monkeypatch.setattr(ra, "KEEPER_RESERVE", None)
    soon = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 80.0, "age_s": 10.0},
        "anthropic": _fresh_api(remaining=95.0, resets_at=soon),
    }
    choice = ra.route("judgment", quota=quota)
    assert choice is not None
    assert choice.service.name == "claude"
    assert choice.model == "opus --effort high"
    assert choice.failover_warning == ""


def test_keeper_role_healthy_judgment_unchanged(isolated_router):
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 40.0, "age_s": 10.0},
        "anthropic": _fresh_api(remaining=95.0),
    }
    choice = ra.route("judgment", quota=quota, role="keeper")
    assert choice is not None
    assert choice.service.name == "claude"
    assert choice.model == "opus --effort high"
    assert choice.failover_warning == ""


# 4. Spend ceiling reached gives no API failover.

@pytest.mark.parametrize(
    ("api_reading", "expected_fragment"),
    [
        (_fresh_api(spent_usd=50.0, balance_usd=150.0, remaining=75.0), "spend ceiling reached ($50.00 >= $50"),
        (_fresh_api(spent_usd=None, balance_usd=145.0, refill_capacity_usd=200.0, remaining=72.5), "spend ceiling reached ($55.00 >= $50"),
        (_fresh_api(spent_usd=10.0, balance_usd=15.0, remaining=90.0), "balance below floor ($15.00 < $20"),
        ({"remaining": 75.0, "age_s": 10.0}, "spend ceiling reached (25% >= 25%"),
    ],
)
def test_spend_ceiling_reached_blocks_api_failover(isolated_router, api_reading, expected_fragment):
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 0.0, "age_s": 10.0},
        "anthropic": api_reading,
    }
    assert ra.route("judgment", quota=quota) is None
    why = ra.unrouted_why("judgment", quota)
    assert "claude: keeper-reserve low-bid cap" in why
    assert expected_fragment in why


def test_api_failover_disabled_in_config_blocks_failover(isolated_router, monkeypatch):
    monkeypatch.setattr(ra, "API_FAILOVER", ra.ApiFailoverConfig(enabled=False))
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 0.0, "age_s": 10.0},
        "anthropic": _fresh_api(),
    }
    assert ra.route("judgment", quota=quota) is None
    assert "API failover disabled" in ra.unrouted_why("judgment", quota)


def test_api_only_kind_is_not_blocked_by_plan_failover_ceiling(isolated_router):
    quota = {
        **_drained_other_pools(),
        "anthropic": _fresh_api(spent_usd=120.0, balance_usd=80.0, remaining=40.0),
    }
    choice = ra.route("api-only", quota=quota)
    assert choice is not None
    assert choice.service.name == "anthropic"
    assert choice.failover_warning == ""


# 5. Unaccepted API pool gives no failover.

def test_unaccepted_api_pool_gives_no_failover(isolated_router, monkeypatch, tmp_path):
    acceptance = tmp_path / "pi-pool-acceptance.toml"
    acceptance.write_text("[pools.anthropic]\naccepted = false\nnote = 'test disabled'\n")
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", str(acceptance))
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 0.0, "age_s": 10.0},
        "anthropic": _fresh_api(),
    }
    assert ra.route("judgment", quota=quota) is None
    why = ra.unrouted_why("judgment", quota)
    assert "claude: keeper-reserve low-bid cap" in why
    assert "anthropic: Pi pool not accepted for automatic routing" in why


# 6. Freshness: stale or unknown reading fails closed for that route only, not for the model.

def test_stale_plan_fails_over_to_fresh_api_and_stale_api_keeps_healthy_plan(isolated_router):
    # Stale plan + fresh API -> fails over to API for ui-automation.
    stale_plan = {
        **_drained_other_pools(),
        "claude": {"remaining": 90.0, "age_s": ra.STALE_SOFT + 60},
        "anthropic": _fresh_api(),
    }
    c1 = ra.route("ui-automation", quota=stale_plan)
    assert c1 is not None
    assert c1.service.name == "anthropic"
    assert any("plan pool below reserve; using pi/anthropic API at ~$2/MTok" in w for w in c1.dispatch_warnings)

    # Healthy plan + stale API -> plan wins, no warning.
    stale_api = {
        **_drained_other_pools(),
        "claude": {"remaining": 80.0, "age_s": 10.0},
        "anthropic": _fresh_api(age_s=ra.STALE_SOFT + 60),
    }
    c2 = ra.route("ui-automation", quota=stale_api)
    assert c2 is not None
    assert c2.service.name == "claude"
    assert c2.failover_warning == ""

    # Plan below reserve + stale API -> (none) naming both reasons.
    both_bad = {
        **_drained_other_pools(),
        "claude": {"remaining": 10.0, "age_s": 10.0},
        "anthropic": _fresh_api(age_s=ra.STALE_SOFT + 60),
    }
    assert ra.route("ui-automation", quota=both_bad) is None
    why = ra.unrouted_why("ui-automation", both_bad)
    assert "claude: keeper-reserve low-bid cap" in why
    assert "anthropic: stale quota reading" in why


# 7. Existing quota readers (aiuse + paseo usage) preserve USD spend/balance fields.

def test_aiuse_and_paseo_readers_preserve_usd_fields_for_spend_ceiling():
    aiuse_rows = [{
        "provider": "omp",
        "vendor": "anthropic",
        "pool_id": "anthropic:claude_api",
        "pool_family": "claude",
        "account": "Test Org",
        "age_seconds": 15.0,
        "usable_now": True,
        "headroom_percent": 70.0,
        "balance_usd": 140.0,
        "spent_usd": 60.0,
        "windows": [{
            "label": "credits",
            "remaining_percent": 70.0,
            "headroom_percent": 70.0,
            "refill_capacity": 200.0,
            "refill_capacity_unit": "usd",
            "pool_family": "claude",
            "state": "ok",
        }],
    }]
    folded = ra._providers_from_available(aiuse_rows, 15.0)
    assert folded["anthropic"]["spent_usd"] == 60.0
    assert folded["anthropic"]["balance_usd"] == 140.0
    assert folded["anthropic"]["refill_capacity_usd"] == 200.0

    paseo_rows = [{
        "sourceId": "omp",
        "id": "omp:test",
        "pool_family": "claude",
        "fetchedAt": datetime.now(UTC).isoformat(),
        "report": {
            "status": "available",
            "windows": [],
            "balances": [{"remaining": 135.0, "limit": 200.0, "unit": "usd"}],
        },
    }]
    paseo_folded = ra.usage_from_paseo(paseo_rows)
    assert paseo_folded["anthropic"]["spent_usd"] == 65.0
    assert paseo_folded["anthropic"]["balance_usd"] == 135.0
    assert paseo_folded["anthropic"]["refill_capacity_usd"] == 200.0

    # Conservative merge picks higher spend / lower balance.
    ra._fold_paseo(folded, paseo_folded)
    assert folded["anthropic"]["spent_usd"] == 65.0
    assert folded["anthropic"]["balance_usd"] == 135.0


# 8. Frontier / Mythos rules unchanged, policy --md shows failover, config validation rejects bad keys.

def test_frontier_rules_unchanged_and_policy_markdown_shows_failover(isolated_router):
    quota = {
        **_drained_other_pools(),
        "claude": {"remaining": 0.0, "age_s": 10.0},
        "anthropic": _fresh_api(),
    }
    assert ra.route("frontier", quota=quota) is None
    md = ra.policy_markdown()
    assert "## Value failover (plan -> API)" in md
    assert "routing.api_failover spend ceiling" in md
    assert "$50/window" in md
    assert "pi/anthropic (~$4/MTok)" in md
    assert "pi/anthropic (~$2/MTok)" in md
    assert "ui-automation" in md


def test_api_failover_config_validation():
    cfg = ra._parse_api_failover({
        "api_failover": {
            "enabled": True,
            "max_window_spend_usd": 40.0,
            "max_window_spend_pct": 20.0,
            "min_balance_usd": 25.0,
            "prices_usd_per_mtok": {"claude-opus-5-5": 4.0},
        }
    })
    assert cfg.max_window_spend_usd == 40.0
    with pytest.raises(ValueError, match="invalid routing.api_failover keys"):
        ra._parse_api_failover({"api_failover": {"bogus": 1}})
    with pytest.raises(ValueError, match="max_window_spend_usd"):
        ra._parse_api_failover({"api_failover": {"max_window_spend_usd": -5}})
    with pytest.raises(ValueError, match="max_window_spend_pct"):
        ra._parse_api_failover({"api_failover": {"max_window_spend_pct": 120}})
    with pytest.raises(ValueError, match="enabled must be a bool"):
        ra._parse_api_failover({"api_failover": {"enabled": "yes"}})
