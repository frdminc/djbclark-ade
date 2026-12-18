"""Two Claude subscriptions behind one aiuse pool_id: account keying and per-account wrap-up lines (2026-12-05).

aiuse reports a $200 Max 20x (max@example.com here) and a $20 Pro (pro@example.com here) under the same `pool_id`
`anthropic:subscription` and family `default`; only `account` tells them apart, and a default `claude` launch runs as
cswap's ACTIVE account. Rows below are trimmed copies of a real `aiuse --available --json` (2026-12-05)."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import quota_nudge as nudge  # noqa: E402
import route_agent as r  # noqa: E402

MAX = "max@example.com"
PRO = "pro@example.com"


def max_row(headroom=85.0, usable=True):
    return {"provider": "claude", "vendor": "anthropic", "pool_id": "anthropic:subscription", "account": MAX,
            "pool_family": "default", "usable_now": usable, "binding_window": "Claude Code weekly",
            "headroom_percent": headroom, "floor_percent": 5.0, "headroom_above_floor_percent": headroom - 5.0,
            "monthly_price": 200.0, "age_seconds": 30.0}


def pro_row(headroom=100.0, usable=True, weekly=100.0):
    return {"provider": "claude", "vendor": "anthropic", "pool_id": "anthropic:subscription", "account": PRO,
            "pool_family": "default", "usable_now": usable, "binding_window": "Claude Code 5-hour",
            "headroom_percent": headroom, "floor_percent": 20.0, "headroom_above_floor_percent": headroom - 20.0,
            "monthly_price": 20.0, "age_seconds": 30.0,
            "windows": [{"label": "Claude Code 5-hour", "remaining_percent": headroom, "headroom_percent": headroom,
                         "pool_family": "default", "state": "ok"},
                        {"label": "Claude Code weekly", "remaining_percent": weekly, "headroom_percent": weekly,
                         "pool_family": "default", "state": "ok"}]}


def claude(rows, active, monkeypatch):
    monkeypatch.setenv("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT", active)
    return r._providers_from_available(rows, 30.0).get("claude")


def test_pro_exhausted_does_not_read_as_max_headroom_for_default_launch(monkeypatch):
    entry = claude([max_row(85.0), pro_row(0.0, usable=False)], MAX, monkeypatch)
    assert entry["remaining"] == 85.0
    assert entry["account"] == MAX
    assert entry["floor_percent"] == 5.0
    assert [o["account"] for o in entry["other_accounts"]] == [PRO]
    assert entry["other_accounts"][0]["launchable"] is False


def test_max_headroom_is_never_offered_for_the_pro_account_and_vice_versa(monkeypatch):
    entry = claude([max_row(85.0), pro_row(40.0)], PRO, monkeypatch)
    assert entry["remaining"] == 40.0 and entry["account"] == PRO and entry["floor_percent"] == 20.0
    entry = claude([max_row(85.0), pro_row(40.0)], MAX, monkeypatch)
    assert entry["remaining"] == 85.0 and entry["account"] == MAX


def test_account_match_ignores_case_and_a_missing_active_row_reads_unavailable_not_the_other_account(monkeypatch):
    entry = claude([max_row(85.0), pro_row(40.0)], MAX.upper(), monkeypatch)
    assert entry["remaining"] == 85.0
    # the active (Max) account is absent from --available (exhausted): the Pro row must not stand in for it
    monkeypatch.setenv("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT", MAX)
    assert "claude" not in r._providers_from_available([pro_row(40.0)], 30.0)


def test_unknown_active_account_keeps_the_fail_closed_fold(monkeypatch):
    entry = claude([max_row(85.0), pro_row(40.0)], "", monkeypatch)
    assert entry["remaining"] == 40.0          # tightest wins; nothing is dropped
    assert "other_accounts" not in entry


def write_login(path, email):
    path.write_text(json.dumps({"oauthAccount": {"emailAddress": email, "accountUuid": "u"}, "other": 1}))


def write_seq(path, slot, accounts):
    path.write_text(json.dumps({"activeAccountNumber": slot, "accounts": {str(n): {"email": e} for n, e in accounts.items()}}))


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A host with a live login file and a cswap record, no override."""
    monkeypatch.delenv("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT", raising=False)
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    login, seq = tmp_path / "claude.json", tmp_path / "sequence.json"
    monkeypatch.setenv("ROUTE_AGENT_CLAUDE_JSON", str(login))
    monkeypatch.setenv("CSWAP_SEQUENCE_JSON", str(seq))
    return login, seq


def test_active_account_is_the_live_login_confirmed_by_cswap(host):
    login, seq = host
    assert r.active_claude_account() is None                      # nothing readable
    write_login(login, "PRO@Example.com")
    assert r.active_claude_account() == PRO                       # live login alone (no cswap record)
    write_seq(seq, 3, {2: MAX, 3: PRO})
    assert r.active_claude_account() == PRO                       # record agrees
    seq.write_text("[1]")
    assert r.active_claude_account() == PRO                       # malformed record is no veto
    for bad in ('{"oauthAccount": 5}', '{"oauthAccount": {"emailAddress": 7}}', "[]", "not json", "[" * 5000):
        login.write_text(bad)
        assert r.active_claude_account() is None


def test_stale_cswap_record_never_picks_an_account(host):
    """The operator `/login`s as Max while cswap last switched to Pro: the record is stale, the pool must not read Pro's
    headroom for a launch that runs as Max (adversary finding 1)."""
    login, seq = host
    write_seq(seq, 3, {2: MAX, 3: PRO})
    write_login(login, MAX)
    assert r.active_claude_account() is None
    entry = r._providers_from_available([max_row(0.0, usable=False), pro_row(60.0)], 30.0)["claude"]
    assert entry["remaining"] == 0.0 and "other_accounts" not in entry      # old fold: tightest, closed


def test_claude_config_dir_is_ignored_workers_run_on_the_default_login(tmp_path, monkeypatch):
    monkeypatch.delenv("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT", raising=False)
    monkeypatch.delenv("ROUTE_AGENT_CLAUDE_JSON", raising=False)
    monkeypatch.setenv("CSWAP_SEQUENCE_JSON", str(tmp_path / "none.json"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    write_login(tmp_path / "home" / ".claude.json", MAX)
    profile = tmp_path / "profile"                      # a `cswap run 3` terminal's config dir: the planner's, not the worker's
    profile.mkdir()
    write_login(profile / ".claude.json", PRO)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(profile))
    assert r.active_claude_account() == MAX


def test_set_override_beats_files_and_empty_means_unknown(host, monkeypatch):
    login, _ = host
    write_login(login, PRO)
    monkeypatch.setenv("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT", MAX)
    assert r.active_claude_account() == MAX
    monkeypatch.setenv("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT", "")
    assert r.active_claude_account() is None


def test_other_accounts_cap_error_and_sublimit_rows_do_not_leak_into_the_active_pool(monkeypatch):
    other_cap = {**pro_row(0.0), "pool_family": "fable", "account": PRO}
    other_err = {"provider": "claude", "account": PRO, "error": "boom", "pool_family": "default"}
    other_sub = {**pro_row(40.0), "model_sublimits": [{"pool_family": "fable", "usable_now": False}]}
    entry = claude([max_row(85.0), other_cap, other_err, other_sub], MAX, monkeypatch)
    assert entry["remaining"] == 85.0 and not entry["sublimits"] and "(unmeasured)" not in entry["windows"]


def test_other_account_reading_that_is_unusable_prints_zero_not_stale_headroom(monkeypatch):
    entry = claude([max_row(85.0), {**pro_row(70.0), "usable_now": False}], MAX, monkeypatch)
    assert entry["other_accounts"][0]["remaining"] == 0.0


def test_price_and_non_string_account_are_carried_as_data(monkeypatch):
    entry = claude([max_row(85.0)], MAX, monkeypatch)
    assert entry["monthly_price"] == 200.0                                    # a price, not a clamped percentage
    weird = r._providers_from_available([{**max_row(85.0), "account": 12345}], 30.0)["claude"]
    assert weird["account"] is None


def test_canned_payload_end_to_end_with_active_account(tmp_path, monkeypatch):
    payload = tmp_path / "avail.json"
    payload.write_text(json.dumps({"schema_version": "1.3", "age_seconds": 20.0, "fresh": True,
                                   "available": [pro_row(100.0), max_row(85.0)], "excluded": [], "unavailable": []}))
    monkeypatch.setenv("ROUTE_AGENT_AIUSE_JSON", str(payload))
    monkeypatch.setenv("ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT", MAX)
    r._reset_aiuse_cache()
    try:
        quota, _age = r.load_snapshot(bypass_memo=True)
    finally:
        r._reset_aiuse_cache()
    assert quota["claude"]["remaining"] == 85.0 and quota["claude"]["account"] == MAX


def advisory(quota):
    return {row["pool"]: row for row in nudge.report(quota, profiles={})}


def test_wrap_up_lines_scale_with_the_accounts_price(monkeypatch):
    base = {"age_s": 30, "windows": {}}
    max_ = {**base, "remaining": 20.0, "floor_percent": 5.0, "account": MAX}
    pro = {**base, "remaining": 20.0, "floor_percent": 20.0, "account": PRO}
    rows = advisory({"max": max_, "pro": pro})
    # the same 20% left: ok on the $200 account (lines 5/15), a wrap-up trigger on the $20 one (lines 20/60)
    assert (rows["max"]["level"], rows["max"]["critical_left"], rows["max"]["conserve_left"]) == ("ok", 5, 15)
    assert (rows["pro"]["level"], rows["pro"]["critical_left"], rows["pro"]["conserve_left"]) == ("critical", 20, 60)
    assert rows["pro"]["basis"] == "floor_percent"
    assert advisory({"pro": {**pro, "remaining": 59.0}})["pro"]["level"] == "conserve"
    assert advisory({"pro": {**pro, "remaining": 61.0}})["pro"]["level"] == "ok"


def test_weekly_window_is_the_named_binding_window_for_pro(monkeypatch):
    pro = {"age_s": 30, "remaining": 35.0, "floor_percent": 20.0, "account": PRO,
           "windows": {"Claude Code 5-hour": 90.0, "Claude Code weekly": 35.0}}
    row = advisory({"claude": pro})["claude"]
    assert row["level"] == "conserve" and row["window"] == "Claude Code weekly"


def test_missing_or_invalid_floor_falls_back_to_the_global_lines():
    for floor in (None, 0, -3, float("nan"), True, "20", 101):
        row = advisory({"p": {"age_s": 1, "remaining": 25.0, "floor_percent": floor}})["p"]
        assert (row["level"], row["critical_left"], row["conserve_left"], row["basis"]) == ("conserve", 10, 30, "global")


def test_explicit_pool_override_beats_the_floor_and_old_config_has_no_derivation(tmp_path):
    cfg = tmp_path / "c.toml"
    quota = {"p": {"age_s": 1, "remaining": 25.0, "floor_percent": 20.0}}
    cfg.write_text("[thresholds]\ncritical_left=10\nconserve_left=30\nmax_age_seconds=60\n"
                   "critical_floor_multiple=1\nconserve_floor_multiple=3\n[pools.p]\nconserve_left=40\n")
    row = nudge.report(quota, config=cfg, profiles={})[0]
    assert (row["critical_left"], row["conserve_left"], row["level"]) == (20, 40, "conserve")   # floor 20 -> critical; 40 overridden
    cfg.write_text("[thresholds]\ncritical_left=10\nconserve_left=30\nmax_age_seconds=60\n")   # no multiples
    row = nudge.report(quota, config=cfg, profiles={})[0]
    assert (row["basis"], row["critical_left"], row["conserve_left"]) == ("global", 10, 30)


def test_reminder_survives_a_non_string_account_and_list_windows(capsys, monkeypatch):
    monkeypatch.setattr(nudge, "load_profiles", lambda *a, **k: {})
    nudge.print_reminder({"claude": {"age_s": 1, "remaining": 50.0, "account": 12345, "windows": ["x"]}})
    assert "claude: ok (50% left)" in capsys.readouterr().out


def test_reminder_prints_account_lines_and_the_other_account(capsys, monkeypatch):
    monkeypatch.setattr(nudge, "load_profiles", lambda *a, **k: {})
    quota = {"claude": {"age_s": 1, "remaining": 85.0, "floor_percent": 5.0, "account": MAX,
                        "windows": {"Claude Code weekly": 85.0},
                        "other_accounts": [{"account": PRO, "remaining": 100.0, "binding_window": "Claude Code 5-hour"}]}}
    nudge.print_reminder(quota)
    out = capsys.readouterr().out
    assert "claude: ok (85% left)" in out and MAX in out and "lines 5/15 (floor_percent)" in out
    assert f"not launchable by default: {PRO}" in out


def test_a_tighter_paseo_reading_keeps_the_aiuse_account_metadata(monkeypatch):
    # PR 1313 review (codex P2, bugbot): the Paseo entry carries no account fields, and when its remaining is
    # strictly lower `_merge_pool` used to take it wholesale, dropping the floor, identity and other accounts
    providers = {"claude": claude([pro_row(50.0), max_row(85.0)], PRO, monkeypatch)}
    assert providers["claude"]["other_accounts"] and providers["claude"]["floor_percent"] == 20.0
    paseo = {"claude": {"remaining": 45.0, "age_s": 30.0, "windows": {"Claude Code weekly": 45.0}, "sublimits": {}}}
    r._fold_paseo(providers, paseo)
    entry = providers["claude"]
    assert entry["remaining"] == 45.0                      # the tighter reading still wins
    assert entry["account"] == PRO and entry["floor_percent"] == 20.0 and entry["monthly_price"] == 20.0
    assert [o["account"] for o in entry["other_accounts"]] == [MAX]
    row = advisory({"claude": entry})["claude"]
    assert (row["level"], row["critical_left"], row["conserve_left"], row["basis"]) == ("conserve", 20, 60, "floor_percent")


def test_a_looser_paseo_reading_and_a_cross_account_fold_keep_their_old_behaviour(monkeypatch):
    providers = {"claude": claude([pro_row(50.0)], PRO, monkeypatch)}
    r._fold_paseo(providers, {"claude": {"remaining": 90.0, "windows": {}, "sublimits": {}}})
    assert providers["claude"]["remaining"] == 50.0 and providers["claude"]["account"] == PRO
    # two accounts folded as accounts keep the winner's own identity, never a mixed one
    merged = {}
    r._merge_pool(merged, "claude", {"remaining": 85.0, "account": MAX, "floor_percent": 5.0, "windows": {}})
    r._merge_pool(merged, "claude", {"remaining": 40.0, "account": PRO, "windows": {}}, accounts=True)
    assert merged["claude"]["account"] == PRO and merged["claude"].get("floor_percent") is None


def test_basis_names_the_pool_override_when_it_replaces_the_lines(tmp_path):
    cfg = tmp_path / "c.toml"
    quota = {"p": {"age_s": 1, "remaining": 25.0, "floor_percent": 20.0}}
    head = "[thresholds]\ncritical_left=10\nconserve_left=30\nmax_age_seconds=60\ncritical_floor_multiple=1\nconserve_floor_multiple=3\n"
    cfg.write_text(head + "[pools.p]\ncritical_left=5\nconserve_left=40\n")
    assert nudge.report(quota, config=cfg, profiles={})[0]["basis"] == "pool override"
    cfg.write_text(head + "[pools.p]\nconserve_left=40\n")
    assert nudge.report(quota, config=cfg, profiles={})[0]["basis"] == "floor_percent + pool override"
    cfg.write_text(head)
    assert nudge.report(quota, config=cfg, profiles={})[0]["basis"] == "floor_percent"
    cfg.write_text("[thresholds]\ncritical_left=10\nconserve_left=30\nmax_age_seconds=60\n[pools.p]\ncritical_left=5\n")
    assert nudge.report(quota, config=cfg, profiles={})[0]["basis"] == "global + pool override"
