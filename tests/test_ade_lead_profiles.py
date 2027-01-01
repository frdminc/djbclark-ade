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


def test_profile_launch_rejects_unhashable_and_non_string_repo(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/lead-profiles.toml").write_text("[lead_profiles]\npilot = {}\n")
    for repo in (["pilot"], {"repo": "pilot"}, 123, None):
        assert profile_launch(repo, root=tmp_path) is None


def test_profile_launch_reads_valid_symlink_and_ignores_broken_symlink(tmp_path):
    (tmp_path / "config").mkdir()
    target = tmp_path / "real-profiles.toml"
    target.write_text("[lead_profiles]\npilot = {}\n")
    link = tmp_path / "config/lead-profiles.toml"
    link.symlink_to(target)
    assert profile_launch("pilot", root=tmp_path) == {"provider": "hermes-pilot"}
    link.unlink()
    link.symlink_to(tmp_path / "missing.toml")
    assert profile_launch("pilot", root=tmp_path) is None


def test_profile_launch_refuses_oversized_nonregular_fifo_and_bad_toml(tmp_path, monkeypatch):
    import ade_lead_profiles as mod

    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir()
    toml_path = cfg_dir / "lead-profiles.toml"

    toml_path.write_bytes(b"a" * (mod._MAX_TOML_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        profile_launch("pilot", root=tmp_path)

    toml_path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ValueError, match="invalid lead-profiles.toml"):
        profile_launch("pilot", root=tmp_path)

    toml_path.write_text("[lead_profiles\nbroken = true\n")
    with pytest.raises(ValueError, match="invalid lead-profiles.toml"):
        profile_launch("pilot", root=tmp_path)

    toml_path.write_text("[lead_profiles]\npilot = {}\n")

    def boom(_text):
        raise RecursionError("too deep")

    monkeypatch.setattr(mod.tomllib, "loads", boom)
    with pytest.raises(ValueError, match="invalid lead-profiles.toml"):
        profile_launch("pilot", root=tmp_path)

    toml_path.unlink()
    toml_path.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        profile_launch("pilot", root=tmp_path)
    toml_path.rmdir()

    import os

    if hasattr(os, "mkfifo"):
        os.mkfifo(toml_path)
        with pytest.raises(ValueError, match="regular file"):
            profile_launch("pilot", root=tmp_path)


def test_validate_path_rejects_bad_types_nul_and_unexpanded_tilde(monkeypatch):
    import ade_lead_profiles as mod

    class BadFspath:
        def __fspath__(self):
            raise TypeError("not a path")

    class BytesFspath:
        def __fspath__(self):
            return b"config.json"

    for bad in (b"config.json", "", "   ", "bad\x00path", 42, None, BadFspath(), BytesFspath()):
        with pytest.raises(ValueError):
            mod._validate_path(bad, "test")

    with pytest.raises(ValueError):
        profile_launch("pilot", root="bad\x00root")
    with pytest.raises(ValueError):
        profile_launch("pilot", root=b"root")

    orig_expanduser = Path.expanduser

    monkeypatch.setattr(Path, "expanduser", lambda self: self)
    for raw in ("~", "~/config.json", "~nosuchuser/config.json"):
        with pytest.raises(ValueError, match="could not expand"):
            mod._validate_path(raw, "Paseo config", expand_user=True)

    def fail_expanduser(_self):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "expanduser", fail_expanduser)
    with pytest.raises(ValueError, match="cannot expand"):
        mod._validate_path("~/config.json", "Paseo config", expand_user=True)

    monkeypatch.setattr(Path, "expanduser", orig_expanduser)


def test_write_provider_validates_provider_entry_and_path(tmp_path):
    path = tmp_path / "config.json"
    path.write_text("{}")
    entry = provider_entry("pilot")

    for bad_provider in ("", "   ", " hermes-pilot", "hermes-pilot ", "hermes\x1b[31m", "hermes\npilot", "a\x7fb", "a\x85b", None):
        with pytest.raises(ValueError, match="invalid provider name"):
            write_provider(path, bad_provider, entry)

    for bad_entry in ([], "entry", None, 1):
        with pytest.raises(ValueError, match="provider entry must be a dict"):
            write_provider(path, "hermes-pilot", bad_entry)

    for bad_path in (b"config.json", "", "   ", f"{tmp_path}/bad\x00.json"):
        with pytest.raises(ValueError):
            write_provider(bad_path, "hermes-pilot", entry)

    assert json.loads(path.read_text()) == {}


def test_write_provider_refuses_symlink_dir_fifo_oversized_and_bad_json(tmp_path, monkeypatch):
    import os
    import ade_lead_profiles as mod

    entry = provider_entry("pilot")
    real = tmp_path / "real.json"
    real.write_text("{}")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="regular JSON file"):
        write_provider(link, "hermes-pilot", entry)

    directory = tmp_path / "dir.json"
    directory.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        write_provider(directory, "hermes-pilot", entry)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.json"
        os.mkfifo(fifo)
        with pytest.raises(ValueError, match="regular file"):
            write_provider(fifo, "hermes-pilot", entry)

    oversized = tmp_path / "big.json"
    oversized.write_bytes(b" " * (mod._MAX_CONFIG_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        write_provider(oversized, "hermes-pilot", entry)

    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match="cannot parse Paseo config JSON"):
        write_provider(bad_utf8, "hermes-pilot", entry)

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json")
    with pytest.raises(ValueError, match="cannot parse Paseo config JSON"):
        write_provider(corrupt, "hermes-pilot", entry)

    valid = tmp_path / "valid.json"
    valid.write_text("{}")

    def boom(_raw):
        raise RecursionError("too deep")

    monkeypatch.setattr(mod.json, "loads", boom)
    with pytest.raises(ValueError, match="cannot parse Paseo config JSON"):
        write_provider(valid, "hermes-pilot", entry)


def test_write_provider_rejects_nan_and_recheck_tampering(tmp_path, monkeypatch):
    import os
    import ade_lead_profiles as mod

    path = tmp_path / "config.json"
    path.write_text("{}")
    with pytest.raises(ValueError):
        write_provider(path, "hermes-pilot", {"bad": float("nan")})
    assert path.read_text() == "{}"
    assert [p.name for p in tmp_path.iterdir()] == ["config.json"]

    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"x": NaN}')
    with pytest.raises(ValueError):
        write_provider(nan_file, "hermes-pilot", provider_entry("pilot"))
    assert nan_file.read_text() == '{"x": NaN}'

    other = tmp_path / "other.json"
    other.write_text("{}")
    orig_fsync = os.fsync

    def swap_to_symlink(fd):
        orig_fsync(fd)
        path.unlink()
        path.symlink_to(other)

    monkeypatch.setattr(os, "fsync", swap_to_symlink)
    with pytest.raises(ValueError, match="regular JSON file"):
        write_provider(path, "hermes-pilot", provider_entry("pilot"))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json", "nan.json", "other.json"]

    path.unlink()
    path.write_text("{}")

    def swap_to_oversized(fd):
        orig_fsync(fd)
        path.write_bytes(b" " * (mod._MAX_CONFIG_BYTES + 1))

    monkeypatch.setattr(os, "fsync", swap_to_oversized)
    with pytest.raises(ValueError, match="exceeds"):
        write_provider(path, "hermes-pilot", provider_entry("pilot"))
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.json", "nan.json", "other.json"]


def test_main_handles_keyboard_interrupt_bad_launch_and_control_chars(monkeypatch, capsys):
    import ade_lead_of
    import ade_lead_profiles as mod

    def interrupt(_repo):
        raise KeyboardInterrupt()

    monkeypatch.setattr(mod, "profile_launch", interrupt)
    assert mod.main(["--dry-run", "--repo", "djbclark-ade"]) == 130

    monkeypatch.setattr(mod, "profile_launch", lambda _repo: {"provider": "hermes-djbclark-ade"})
    for bad_launch in (None, "bad", {}, {"model": 123}):
        monkeypatch.setattr(ade_lead_of, "load_lead_launch", lambda val=bad_launch: val)
        with pytest.raises(SystemExit) as excinfo:
            mod.main(["--dry-run", "--repo", "djbclark-ade"])
        assert excinfo.value.code == 1
        err = capsys.readouterr().err
        assert "lead launch config" in err

    def dirty_error(_repo):
        raise ValueError("line1\x1b[31m\nline2\x00\x7f\x85\tend")

    monkeypatch.setattr(mod, "profile_launch", dirty_error)
    with pytest.raises(SystemExit) as excinfo:
        mod.main(["--dry-run", "--repo", "djbclark-ade"])
    assert excinfo.value.code == 1
    err = capsys.readouterr().err
    assert err == "lead profiles: line1[31m line2 end\n"
    assert not mod._has_control_chars(err.rstrip("\n"))

    with pytest.raises(SystemExit) as excinfo:
        mod.main(["--dry-run", "--repo", "   "])
    assert excinfo.value.code == 1
    assert "non-empty string" in capsys.readouterr().err

    monkeypatch.setattr(mod, "profile_launch", lambda _repo: {"provider": "hermes-djbclark-ade"})
    monkeypatch.setattr(ade_lead_of, "check_hermes_host", lambda _p, _h: None)
    monkeypatch.setattr(ade_lead_of, "local_host_name", lambda: "bigmac")
    for bad_target in ("", "   ", "bad\x00path"):
        with pytest.raises(SystemExit) as excinfo:
            mod.main(["--write-provider", bad_target, "--repo", "djbclark-ade"])
        assert excinfo.value.code == 1
        err = capsys.readouterr().err
        assert err.startswith("lead profiles: ")
        assert not mod._has_control_chars(err.rstrip("\n"))


def test_validate_path_rejects_fspath_value_error_leading_space_tilde_and_empty_home(tmp_path, monkeypatch):
    import ade_lead_profiles as mod

    class ValueErrorFspath:
        def __fspath__(self):
            raise ValueError("bad fspath")

    with pytest.raises(ValueError, match="must be a valid path"):
        mod._validate_path(ValueErrorFspath(), "Paseo config")

    monkeypatch.setenv("HOME", str(tmp_path))
    for raw in ("  ~/cfg.json", "\t~/cfg.json", "  ~nosuchuser/cfg.json"):
        with pytest.raises(ValueError, match="leading whitespace"):
            mod._validate_path(raw, "Paseo config", expand_user=True)

    monkeypatch.setenv("HOME", "")
    for raw in ("~", "~/cfg.json"):
        with pytest.raises(ValueError, match="cannot expand '~'"):
            mod._validate_path(raw, "Paseo config", expand_user=True)

    monkeypatch.setenv("HOME", "   ")
    with pytest.raises(ValueError, match="cannot expand '~'"):
        mod._validate_path("~/cfg.json", "Paseo config", expand_user=True)

    monkeypatch.delenv("HOME", raising=False)
    for raw in ("~", "~/cfg.json"):
        with pytest.raises(ValueError, match="cannot expand '~'"):
            mod._validate_path(raw, "Paseo config", expand_user=True)


def test_write_provider_rejects_nan_on_noop_and_recursion_errors(tmp_path, monkeypatch):
    import ade_lead_profiles as mod

    entry = provider_entry("pilot")
    nan_noop = tmp_path / "nan_noop.json"
    raw_nan = json.dumps({"x": float("nan"), "agents": {"providers": {"hermes-pilot": entry}}})
    nan_noop.write_text(raw_nan)
    with pytest.raises(ValueError):
        write_provider(nan_noop, "hermes-pilot", entry)
    assert nan_noop.read_text() == raw_nan

    existing = tmp_path / "existing.json"
    existing.write_text(json.dumps({"agents": {"providers": {"hermes-pilot": entry}}}))

    def boom_dumps(*_args, **_kwargs):
        raise RecursionError("too deep")

    with monkeypatch.context() as mp:
        mp.setattr(mod.json, "dumps", boom_dumps)
        with pytest.raises(ValueError, match="cannot parse Paseo config JSON"):
            write_provider(existing, "hermes-pilot", entry)

    fresh = tmp_path / "fresh.json"
    fresh.write_text("{}")
    with monkeypatch.context() as mp:
        mp.setattr(mod.json, "dumps", boom_dumps)
        with pytest.raises(ValueError, match="cannot parse Paseo config JSON"):
            write_provider(fresh, "hermes-pilot", entry)
    assert fresh.read_text() == "{}"

    class RecursiveEq(dict):
        def __eq__(self, _other):
            raise RecursionError("eq too deep")

    with pytest.raises(ValueError, match="cannot parse Paseo config JSON"):
        write_provider(existing, "hermes-pilot", RecursiveEq(entry))
