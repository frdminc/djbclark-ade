"""Test named Hermes lead profiles without reading or writing live provider config."""

import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
from ade_lead_profiles import is_hermes_profile, is_hermes_provider, profile_launch, provider_entry, write_provider  # noqa: E402


@pytest.mark.parametrize("repo", ["djbclark-ade", "paseo", "site-djbclark"])
def test_cli_dry_run_uses_explicit_profile_and_fresh_create(tmp_path, repo):
    result = subprocess.run(
        [sys.executable, str(ROOT / "bin/ade_lead_profiles.py"), "--dry-run", "--repo", repo],
        env={"HOME": str(tmp_path)}, text=True, capture_output=True, check=True,
    )
    plan = json.loads(result.stdout)
    assert plan["agents"]["providers"] == {
        f"hermes-{repo}": {
            "extends": "acp",
            "label": f"Hermes ({repo} lead)",
            "command": ["hermes", "--profile", f"ade-{repo}", "acp"],
            "options": {"auto_accept": True},
        },
    }
    assert [shlex.split(cmd) for cmd in plan["commands"]] == [
        ["hermes", "profile", "create", f"ade-{repo}", "--no-skills", "--no-alias", "--no-credentials"],
        ["hermes", "--profile", f"ade-{repo}", "config", "set", "model.provider", "anthropic"],
        ["hermes", "--profile", f"ade-{repo}", "config", "set", "model.default", "claude-opus-5-5"],
    ]
    assert list(tmp_path.iterdir()) == []


def test_provider_generator_is_idempotent_and_preserves_other_settings(tmp_path):
    path = tmp_path / "config.json"
    original = {"agents": {"providers": {"hermes": {"label": "Hermes"}}, "other": True}, "version": 1}
    path.write_text(json.dumps(original))
    path.chmod(0o600)
    entry = provider_entry("pilot")
    assert write_provider(path, "hermes-pilot", entry)
    original["agents"]["providers"]["hermes-pilot"] = entry
    assert json.loads(path.read_bytes()) == original
    assert path.stat().st_mode & 0o777 == 0o600
    original_inode = path.stat().st_ino
    assert not write_provider(path, "hermes-pilot", entry)
    assert path.stat().st_ino == original_inode
    with pytest.raises(ValueError, match="already has a different"):
        write_provider(path, "hermes", entry)
    assert json.loads(path.read_bytes()) == original


@pytest.mark.parametrize("row", [
    '"unsafe/name" = {}', 'kobo_firmware = {}', 'pilot = {model = "bare"}',
    'pilot = {model = "-invalid:model"}', 'pilot = {model = "_invalid:model"}',
    'pilot = {unexpected = true}',
])
def test_invalid_registry_rows_are_refused(tmp_path, row):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/lead-profiles.toml").write_text(f"[lead_profiles]\n{row}\n")
    with pytest.raises(ValueError, match="lead profile"):
        profile_launch("pilot", root=tmp_path)


@pytest.mark.parametrize("repo", ["", "../pilot", "kobo_firmware", "Pilot", "a" * 61, None])
def test_provider_entry_refuses_invalid_repo_slugs(repo):
    with pytest.raises(ValueError, match="invalid repo slug"):
        provider_entry(repo)


def test_profile_detection_strips_whitespace():
    assert is_hermes_profile(" Hermes-djbclark-ade\t\ufeff")
    assert is_hermes_provider(" Hermes ")
    assert is_hermes_provider(" Hermes-djbclark-ade\t")
    assert not is_hermes_profile(" Hermes ")
