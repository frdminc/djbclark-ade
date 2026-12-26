"""CLI-level tests for `route_agent.py route` when no service can be chosen (Carried 57, B6)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))

import ade_claude_account  # noqa: E402
import route_agent as ra  # noqa: E402

NO_CHOICE_KEYS = {"kind", "service", "reason", "skipped", "barred"}

ACCEPT_ALL = """
[pools.cursor]
accepted = true
[pools.zai]
accepted = true
[pools.clinepass]
accepted = true
"""


def _drained_quota(**overrides: dict) -> dict[str, dict]:
    """Fresh 0% reading for every curated service, with per-service overrides."""
    quota = {s.name: {"remaining": 0.0, "age_s": 1.0} for s in ra.SERVICES}
    quota.update(overrides)
    return quota


def _make_git_repo(parent: Path, dirname: str, origin: str | None) -> Path:
    repo = parent / dirname
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    if origin is not None:
        subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", origin], check=True)
    return repo


def _parse_single_json(stdout: str) -> dict:
    """Assert stdout contains exactly one JSON object and return it."""
    text = stdout.strip()
    decoder = json.JSONDecoder()
    payload, end = decoder.raw_decode(text)
    assert text[end:].strip() == "", f"unexpected trailing output: {text[end:]!r}"
    assert isinstance(payload, dict)
    return payload


def _assert_no_choice_shape(payload: dict, *, kind: str) -> None:
    assert set(payload) == NO_CHOICE_KEYS
    assert payload["kind"] == kind
    assert payload["service"] is None
    assert isinstance(payload["reason"], str) and payload["reason"].strip()
    assert isinstance(payload["skipped"], list) and all(isinstance(x, str) for x in payload["skipped"])
    assert isinstance(payload["barred"], list) and all(isinstance(x, str) for x in payload["barred"])


def _isolated_subprocess_env(
    tmp_path: Path,
    *,
    snapshot_accounts: list[dict],
    aiuse_config_text: str | None = None,
    acceptance_text: str = ACCEPT_ALL,
) -> dict[str, str]:
    """Build a hermetic environment for invoking `bin/route_agent.py` as a subprocess."""
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    snap_path = tmp_path / "latest.json"
    snap_path.write_text(json.dumps({
        "collected_at": datetime.now(UTC).isoformat(),
        "snapshot": {"accounts": snapshot_accounts},
    }))
    aiuse_cfg = tmp_path / "aiuse-config.toml"
    if aiuse_config_text is not None:
        aiuse_cfg.write_text(aiuse_config_text)
    accept_path = tmp_path / "pi-pool-acceptance.toml"
    accept_path.write_text(acceptance_text)
    empty_paseo_ls = tmp_path / "empty-paseo-ls.json"
    empty_paseo_ls.write_text("[]\n")

    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_STATE_HOME": str(home / ".local" / "state"),
        "AIUSE_CONFIG": str(aiuse_cfg),
        "AIUSE_SNAPSHOT": str(snap_path),
        "ROUTE_AGENT_AIUSE": "off",
        "ROUTE_AGENT_PASEO": "off",
        "ROUTE_AGENT_PASEO_LS_JSON": str(empty_paseo_ls),
        "ROUTE_AGENT_OMP_READY": "0",
        "ROUTE_AGENT_CLAUDE_ACTIVE_ACCOUNT": "",
        "ROUTE_AGENT_CALIBRATED_FLOOR": "off",
        "ROUTE_AGENT_MODEL_CATALOG_JSON": str(ROOT / "tests" / "fixtures" / "model_catalog.json"),
        "ROUTE_AGENT_MODEL_STATE": str(tmp_path / "route-model-resolved.json"),
        "PI_POOL_ACCEPTANCE": str(accept_path),
        "ADE_PI_DEFAULTS_BLOCKS": str(tmp_path / "blocks.json"),
        "ADE_FLEET_ENABLED": "0",
        "ADE_FRONTIER_RESERVATIONS": str(tmp_path / "frontier-reservations.json"),
    }


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    """Isolate in-process `ra.main(["route", ...])` calls from live host config and state."""
    aiuse_cfg = tmp_path / "aiuse-config.toml"
    accept_path = tmp_path / "pi-pool-acceptance.toml"
    accept_path.write_text(ACCEPT_ALL)
    monkeypatch.setattr(ra, "AIUSE_CONFIG", aiuse_cfg)
    monkeypatch.setenv("PI_POOL_ACCEPTANCE", str(accept_path))
    monkeypatch.setenv("ADE_PI_DEFAULTS_BLOCKS", str(tmp_path / "blocks.json"))
    monkeypatch.setattr(ra, "paseo_providers", set)
    monkeypatch.setattr(ra, "active_claude_account", lambda: None)
    monkeypatch.setattr(ra, "service_ready", lambda _: True)
    return aiuse_cfg, accept_path


# -- Scenario 1: exit code 1 and exact JSON contract with and without --json --


@pytest.mark.parametrize("json_flag", [(), ("--json",)])
def test_no_choice_prints_json_with_exact_keys_and_exits_one(isolated, monkeypatch, capsys, json_flag):
    quota = _drained_quota()
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 5.0))
    code = ra.main(["route", "--kind", "bulk", *json_flag])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.err == ""
    payload = _parse_single_json(captured.out)
    _assert_no_choice_shape(payload, kind="bulk")
    assert payload["reason"] == ra.unrouted_why("bulk", quota, ra.operator_disabled())


@pytest.mark.parametrize("json_flag", [(), ("--json",)])
def test_subprocess_route_no_choice_exits_one_with_json(tmp_path, json_flag):
    env = _isolated_subprocess_env(tmp_path, snapshot_accounts=[])
    proc = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "route_agent.py"), "route", "--kind", "bulk", *json_flag],
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert proc.stderr == ""
    payload = _parse_single_json(proc.stdout)
    _assert_no_choice_shape(payload, kind="bulk")
    assert payload["reason"] == "no pool has room: keep queued"


# -- Scenario 2: exhausted / below-headroom quota matches unrouted_why --


@pytest.mark.parametrize(("kind", "remaining", "expected_snippet"), [
    ("bulk", 0.0, "no pool has room: keep queued"),
    ("bulk", 5.0, "no pool has room: keep queued"),
    ("code", 5.0, "no pool within"),
    ("judgment", 0.0, "no pool within"),
])
def test_exhausted_and_below_headroom_match_unrouted_why(isolated, monkeypatch, capsys, kind, remaining, expected_snippet):
    quota = {s.name: {"remaining": remaining, "age_s": 1.0} for s in ra.SERVICES}
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 1.0))
    code = ra.main(["route", "--kind", kind, "--min-headroom", "15", "--json"])
    assert code == 1
    payload = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload, kind=kind)
    expected = ra.unrouted_why(kind, quota, ra.operator_disabled())
    assert payload["reason"] == expected
    assert expected_snippet in payload["reason"]


# -- Scenario 3: profile_skips populates skipped --


def test_profile_skips_appear_in_skipped_and_reason(isolated, monkeypatch, capsys):
    profiled = ra.Service(
        name="alpha",
        cli="alpha",
        good_at={"bulk": 5},
        billing="subscription",
        models={"bulk": "alpha-fast"},
    )
    unprofiled = ra.Service(
        name="herdr-generic",
        cli="herdr-generic",
        good_at={"bulk": 10},
        billing="subscription",
        models={},
    )
    quota = {
        "alpha": {"remaining": 0.0, "age_s": 1.0},
        "herdr-generic": {"remaining": 90.0, "age_s": 1.0},
    }
    monkeypatch.setattr(ra, "discover", lambda _: [profiled, unprofiled])
    monkeypatch.setattr(ra, "KEEPER_RESERVE", None)
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 1.0))

    code = ra.main(["route", "--kind", "bulk", "--json"])
    assert code == 1
    payload = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload, kind="bulk")
    expected_note = "herdr-generic skipped: no model profile for bulk"
    assert payload["skipped"] == [expected_note]
    assert payload["reason"] == ra.unrouted_why("bulk", quota, ra.operator_disabled())
    assert expected_note in payload["reason"]


# -- Scenario 4: keeper_skip_notes populates skipped --


@pytest.mark.parametrize(("kind", "role", "remaining", "expected_fragment"), [
    ("judgment", "worker", 95.0, "keeper-reserve low-bid cap rules out judgment profile (opus)"),
    ("code", "techno-euphora-lead", 95.0, "excludes the techno-euphora-lead seat from the keeper pool"),
    ("code", "worker", 40.0, "40% headroom is below the 60% floor"),
])
def test_keeper_skip_notes_appear_in_skipped(isolated, monkeypatch, capsys, kind, role, remaining, expected_fragment):
    claude = ra.Service(
        name="claude",
        cli="claude",
        billing="subscription",
        judgment_tier=True,
        good_at={"code": 1, "judgment": 1},
        models={"code": "sonnet --effort high", "judgment": "opus"},
    )
    quota = {"claude": {"remaining": remaining, "age_s": 1.0}}
    monkeypatch.setattr(ra, "discover", lambda _: [claude])
    monkeypatch.setattr(ra, "role_allowed_pools", lambda _: None)
    monkeypatch.setattr(ra, "KEEPER_RESERVE", ra._parse_keeper_reserve({
        "reserved_pools": {"keeper": ["claude"]},
        "keeper_low_bid": {"min_headroom": 60.0, "model_families": ["sonnet", "haiku"]},
    }))
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 1.0))

    code = ra.main(["route", "--kind", kind, "--role", role, "--json"])
    assert code == 1
    payload = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload, kind=kind)
    assert payload["skipped"] == ra.keeper_skip_notes(kind, quota, role, None)
    assert any(note.startswith("claude: keeper-reserve low-bid cap") and expected_fragment in note
               for note in payload["skipped"])


# -- Scenario 5: repo/scope barring and never_route populate barred --


def test_repo_scoped_barring_appears_in_barred_and_ignores_repo_name(isolated, monkeypatch, tmp_path, capsys):
    other_repo = _make_git_repo(tmp_path, "tc", "https://example.test/djbclark/tendcf.git")
    quota = _drained_quota(clinepass={"remaining": 100.0, "pi_account_readings": {"t-e": {"remaining": 100.0}}})
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 1.0))

    code = ra.main([
        "route", "--kind", "bulk", "--cwd", str(other_repo), "--repo", "techno-euphora", "--json",
    ])
    assert code == 1
    payload = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload, kind="bulk")
    expected_barred = ra.barred_notes("bulk", quota, "tendcf", min_headroom=15.0, repo="techno-euphora")
    assert payload["barred"] == expected_barred
    assert any(note.startswith("clinepass: only for techno-euphora") and "tendcf" in note
               for note in payload["barred"])


def test_never_route_entry_appears_in_barred(isolated, monkeypatch, tmp_path, capsys):
    other_repo = _make_git_repo(tmp_path, "tc", "https://example.test/djbclark/tendcf.git")
    quota = _drained_quota(clinepass={"remaining": 100.0, "pi_account_readings": {"t-e": {"remaining": 100.0}}})
    monkeypatch.setattr(ra, "REPO_SCOPED", {})
    monkeypatch.setattr(ra, "discover", lambda _: [ra.BY_NAME["clinepass"]])
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 1.0))

    code = ra.main(["route", "--kind", "bulk", "--cwd", str(other_repo), "--json"])
    assert code == 1
    payload = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload, kind="bulk")
    assert "clinepass: never_route" in payload["barred"]


# -- Scenario 6: named Claude frontier block overrides generic unrouted_why --


@pytest.fixture
def mit_ready(isolated, monkeypatch):
    acct = ra._configured_claude_accounts()["claude-mit"]
    providers = {"claude-mit": ade_claude_account.provider_entry(acct)}
    monkeypatch.setattr(ra, "active_claude_account", lambda: "active-max@example.test")
    monkeypatch.setattr(ra, "_paseo_config_providers", lambda: providers)
    monkeypatch.setattr(ra, "paseo_providers", lambda: {"claude-mit"})
    monkeypatch.setattr(ade_claude_account, "status_row", lambda _acct, **_kwargs: {"ready": True})
    return {
        "claude": {"remaining": 65.0, "age_s": 60.0},
        "claude-mit": {
            "account": acct.email,
            "vendor": "anthropic",
            "pool_id": "anthropic:subscription",
            "remaining": 45.0,
            "windows": {"5-hour": 45.0, "weekly": 94.0},
            "age_own": True,
            "age_s": 60.0,
        },
    }


def test_named_claude_frontier_block_unverified_model(mit_ready, monkeypatch, capsys):
    monkeypatch.setattr(ra, "load_snapshot", lambda: (mit_ready, 60.0))
    code = ra.main(["route", "--kind", "frontier", "--account-pool", "claude-mit", "--json"])
    assert code == 1
    payload = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload, kind="frontier")
    expected = "claude-mit: frontier model is not configured and verified for this account"
    assert payload["reason"] == expected
    assert payload["reason"] != ra.unrouted_why("frontier", mit_ready, ra.operator_disabled())


@pytest.mark.parametrize(("sublimits", "sublimit_ages", "expected"), [
    ({}, {}, "claude-mit: no fresh account-matched Fable sublimit"),
    ({"fable": 80.0}, {"fable": ra.STALE_SOFT + 1}, "claude-mit: no fresh account-matched Fable sublimit"),
    ({"fable": 0.0}, {"fable": 1.0}, "claude-mit: Fable headroom is below its frontier floor"),
])
def test_named_claude_frontier_block_sublimit_reasons(
    mit_ready, monkeypatch, capsys, sublimits, sublimit_ages, expected,
):
    svc = replace(
        ra.BY_NAME["claude-mit"],
        good_at={**ra.BY_NAME["claude-mit"].good_at, "frontier": 1},
        models={**ra.BY_NAME["claude-mit"].models, "frontier": "claude-fable-5-2 --effort high"},
    )
    monkeypatch.setattr(ra, "BY_NAME", {**ra.BY_NAME, "claude-mit": svc})
    monkeypatch.setattr(ra, "SERVICES", [svc if s.name == "claude-mit" else s for s in ra.SERVICES])
    quota = {
        **mit_ready,
        "claude-mit": {
            **mit_ready["claude-mit"],
            "sublimits": sublimits,
            "sublimit_ages": sublimit_ages,
        },
    }
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 60.0))

    code = ra.main(["route", "--kind", "frontier", "--account-pool", "claude-mit", "--json"])
    assert code == 1
    payload = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload, kind="frontier")
    assert payload["reason"] == expected
    assert payload["reason"] != ra.unrouted_why("frontier", quota, ra.operator_disabled())


# -- Scenario 7: operator-disabled services affect reason and skipped --


def test_operator_disabled_filters_unprofiled_skip_and_best_anchor(isolated, monkeypatch, capsys):
    aiuse_cfg, _ = isolated
    profiled = ra.Service(
        name="alpha",
        cli="alpha",
        good_at={"bulk": 5},
        billing="subscription",
        models={"bulk": "alpha-fast"},
    )
    unprofiled = ra.Service(
        name="herdr-generic",
        cli="herdr-generic",
        good_at={"bulk": 10},
        billing="subscription",
        models={},
    )
    quota = {
        "alpha": {"remaining": 90.0, "age_s": 1.0},
        "herdr-generic": {"remaining": 90.0, "age_s": 1.0},
    }
    monkeypatch.setattr(ra, "discover", lambda _: [profiled, unprofiled])
    monkeypatch.setattr(ra, "KEEPER_RESERVE", None)
    monkeypatch.setattr(ra, "load_snapshot", lambda: (quota, 1.0))

    # Control: before disabling alpha, route succeeds and selects alpha.
    assert ra.main(["route", "--kind", "bulk", "--json"]) == 0
    assert _parse_single_json(capsys.readouterr().out)["service"] == "alpha"

    # Disable only alpha: no-choice JSON surfaces herdr-generic in skipped and reason.
    aiuse_cfg.write_text('[disabled_services]\n"alpha" = "maintenance"\n')
    assert ra.main(["route", "--kind", "bulk", "--json"]) == 1
    payload_one = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload_one, kind="bulk")
    assert payload_one["skipped"] == ["herdr-generic skipped: no model profile for bulk"]
    assert "herdr-generic skipped: no model profile for bulk" in payload_one["reason"]

    # Disable herdr-generic too: operator_disabled removes it from both skipped and reason.
    aiuse_cfg.write_text('[disabled_services]\n"alpha" = "maintenance"\n"herdr-generic" = "maintenance"\n')
    assert ra.main(["route", "--kind", "bulk", "--json"]) == 1
    payload_both = _parse_single_json(capsys.readouterr().out)
    _assert_no_choice_shape(payload_both, kind="bulk")
    assert payload_both["skipped"] == []
    assert "herdr-generic" not in payload_both["reason"]
    assert payload_both["reason"] == "no pool has room: keep queued"


def test_subprocess_operator_disabled_blocks_only_open_pool(tmp_path):
    open_accounts = [{
        "provider": "codex",
        "collected_at": datetime.now(UTC).isoformat(),
        "windows": [{
            "label": "5-hour",
            "pool_family": "default",
            "remaining_percent": 90.0,
            "state": "ok",
        }],
    }]
    # Control: with codex enabled, the CLI exits 0 and picks codex.
    env_enabled = _isolated_subprocess_env(tmp_path / "enabled", snapshot_accounts=open_accounts)
    enabled = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "route_agent.py"), "route", "--kind", "code", "--json"],
        env=env_enabled,
        capture_output=True,
        text=True,
    )
    assert enabled.returncode == 0, enabled.stderr
    assert _parse_single_json(enabled.stdout)["service"] == "codex"

    # With codex disabled in isolated AIUSE_CONFIG, the CLI exits 1 with no-choice JSON
    # and does not name codex as the quality-band anchor in reason.
    env_disabled = _isolated_subprocess_env(
        tmp_path / "disabled",
        snapshot_accounts=open_accounts,
        aiuse_config_text='[disabled_services]\n"codex" = "operator-hold"\n',
    )
    disabled = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "route_agent.py"), "route", "--kind", "code"],
        env=env_disabled,
        capture_output=True,
        text=True,
    )
    assert disabled.returncode == 1
    assert disabled.stderr == ""
    payload = _parse_single_json(disabled.stdout)
    _assert_no_choice_shape(payload, kind="code")
    assert "codex" not in payload["reason"]
    assert "keep queued" in payload["reason"]
