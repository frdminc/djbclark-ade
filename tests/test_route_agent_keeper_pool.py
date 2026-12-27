"""Static keeper reservations on the route and plan entry points."""

import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import route_agent as ra  # noqa: E402


KINDS = {"code": 1, "research": 1, "judgment": 1, "frontier": 1, "bulk": 1}


@pytest.fixture
def services(monkeypatch):
    claude = ra.Service(
        name="claude", cli="claude", billing="subscription", good_at=KINDS, judgment_tier=True,
        models={"code": "sonnet --effort high", "research": "opus", "judgment": "opus",
                "frontier": "fable", "bulk": "haiku --effort low"},
    )
    other = ra.Service(
        name="other", cli="other", billing="subscription", judgment_tier=True,
        good_at={kind: 20 for kind in KINDS}, models=dict.fromkeys(KINDS, "other-model"),
    )
    monkeypatch.setattr(ra, "discover", lambda _: [claude, other])
    monkeypatch.setattr(ra, "service_ready", lambda _: True)
    monkeypatch.setattr(ra, "role_allowed_pools", lambda _: None)
    monkeypatch.setattr(ra, "KEEPER_RESERVE", ra._parse_keeper_reserve({
        "reserved_pools": {"keeper": ["claude"]},
        "keeper_low_bid": {"min_headroom": 60, "model_families": ["sonnet", "haiku"]},
    }))
    return claude, other


def reading(percent, **fields):
    return {"claude": {"remaining": percent, "age_s": 1, **fields}}


@pytest.mark.parametrize("config", [{}, {"reserved_pools": {}}, {"reserved_pools": {"keeper": []}}])
def test_omitted_or_empty_reservation_preserves_routing(monkeypatch, services, config):
    monkeypatch.setattr(ra, "KEEPER_RESERVE", ra._parse_keeper_reserve(config))
    choice = ra.route("judgment", quota=reading(40), role="thought-thread")
    assert choice.service == services[0]
    assert choice.model == "opus"
    assert "keeper-reserve" not in choice.why
    assert choice.skipped == []


@pytest.mark.parametrize(("kind", "model"), [("code", "sonnet --effort high"), ("bulk", "haiku --effort low")])
def test_transient_low_bid_at_floor(services, kind, model):
    [(_, choice)] = ra.plan([kind], quota=reading(60))
    assert choice.service == services[0]
    assert choice.model == model
    assert f"--provider claude/{model.split()[0]}" in choice.dispatch
    assert "keeper-reserve low-bid cap: 60% floor" in choice.why


def test_transient_low_bid_uses_the_resolved_family(services, monkeypatch):
    claude, _ = services
    claude.models["code"] = "claude-sonnet-* --effort high"
    monkeypatch.setattr(ra, "resolve_family", lambda *args, **kwargs: ra._family.Resolution(
        "claude-sonnet-*", "claude-sonnet-5-6", "catalog",
    ))
    [(_, choice)] = ra.plan(["code"], quota=reading(60))
    assert choice.service == claude
    assert "--provider claude/claude-sonnet-5-6" in choice.dispatch
    assert "keeper-reserve low-bid cap: 60% floor" in choice.why


@pytest.mark.parametrize(("quota", "reason"), [
    (reading(59), "59% headroom is below the 60% floor"),
    (reading(90, windows={"weekly": 58}), "58% headroom is below the 60% floor"),
    (reading(90, windows={"weekly": None}), "needs fresh headroom in every window"),
    (reading(90, age_s=ra.STALE_SOFT + 1), "needs fresh headroom in every window"),
    (reading(None), "needs fresh headroom in every window"),
])
def test_transient_skips_reserve_and_routes_elsewhere(services, quota, reason):
    choice = ra.route("code", quota=quota)
    assert choice.service == services[1]  # reserved Claude cannot anchor the quality band
    [note] = choice.skipped
    assert note.startswith("claude: keeper-reserve low-bid cap")
    assert reason in note


def test_explicit_floor_still_applies(services):
    assert ra.route("code", quota=reading(65), min_headroom=70) is None


@pytest.mark.parametrize(("kind", "model"), [("judgment", "opus"), ("frontier", "fable"), ("research", "opus")])
def test_transient_does_not_downgrade_premium_profiles(services, kind, model):
    choice = ra.route(kind, quota=reading(95))
    assert choice.service == services[1]
    assert choice.skipped == [f"claude: keeper-reserve low-bid cap rules out {kind} profile ({model})"]


def test_shared_pool_peer_is_capped(monkeypatch, services):
    claude, other = services
    peer = replace(claude, name="peer", shares_pool="claude", agent="claude")
    monkeypatch.setattr(ra, "discover", lambda _: [claude, peer, other])
    choice = ra.route("code", quota={**reading(59), "peer": {"remaining": 95, "age_s": 1}})
    assert choice.service == other
    assert any(note.startswith("peer: keeper-reserve low-bid cap") for note in choice.skipped)


def test_reserved_pool_below_floor_unblocks_fallback(monkeypatch, services):
    claude, other = services
    other = replace(other, fallback_after=("claude",))
    monkeypatch.setattr(ra, "discover", lambda _: [claude, other])
    quota = {**reading(45), "other": {"remaining": 90, "age_s": 1}}
    assert ra.route("code", quota=quota).service == other


def test_keeper_and_thought_thread_remain_on_separate_pools(services):
    keeper = ra.route("judgment", quota=reading(40), role="keeper")
    assert keeper.service == services[0]
    assert keeper.model == "opus"
    assert "low-bid cap" not in keeper.why
    assert ra.route("judgment", quota=reading(5), role="keeper") is None
    thought = ra.route("code", quota=reading(95), role="thought-thread")
    assert thought.service == services[1]
    assert any("excludes the thought-thread seat" in note for note in thought.skipped)


def test_cli_keeper_bypasses_cap_and_transient_gets_queued_reason(monkeypatch, services, capsys):
    monkeypatch.setattr(ra, "discover", lambda _: [services[0]])
    monkeypatch.setattr(ra, "load_snapshot", lambda: (reading(40), 1))
    monkeypatch.setattr(ra, "operator_disabled", set)
    assert ra.main(["route", "--kind", "code", "--json"]) == 1
    queued = json.loads(capsys.readouterr().out)
    assert "below the 60% floor" in queued["skipped"][0]
    assert ra.main(["route", "--kind", "judgment", "--role", "keeper", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["model"] == "opus"


def test_production_policy_and_configurable_cap():
    with (ROOT / "config/ade.toml").open("rb") as source:
        routing = ra.tomllib.load(source)["routing"]
    assert ra._parse_keeper_reserve(routing).pools == {"claude"}
    routing["keeper_low_bid"] = {"min_headroom": 75, "model_families": ["haiku"]}
    cap = ra._parse_keeper_reserve(routing)
    assert cap.min_headroom == 75
    assert cap.model_families == ("haiku",)
    routing["keeper_low_bid"]["model_families"] = ["opus"]
    with pytest.raises(ValueError, match="may only contain sonnet and haiku"):
        ra._parse_keeper_reserve(routing)
