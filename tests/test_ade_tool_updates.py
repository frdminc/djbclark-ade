"""Unit and integration tests for bin/ade_fork_guard.py, bin/ade-tool-updates, and libexec/ade-updates.d/*."""
from __future__ import annotations

import fcntl
import importlib.machinery
import importlib.util
import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN_DIR = REPO / "bin"
DROPIN_DIR = REPO / "libexec" / "ade-updates.d"
FORKS_TOML = REPO / "config" / "forks.toml"
RUNNER_CLI = BIN_DIR / "ade-tool-updates"
PLIST_PATH = REPO / "config" / "launchd" / "com.djbclark.ade-tool-updates.plist"

if str(BIN_DIR) not in sys.path:
    sys.path.insert(0, str(BIN_DIR))

import ade_fork_guard  # noqa: E402


def _load_script_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    loader.exec_module(mod)
    return mod


def _cp(stdout: str = "", stderr: str = "", rc: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr=stderr)


# --- ade_fork_guard ----------------------------------------------------------------


def test_fork_catalog_loads_repo_forks_and_fails_closed_when_missing(tmp_path: Path) -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert "paseo" in cat.component_ids
    assert "pr-radar" in cat.component_ids
    assert "baton" in cat.component_ids
    assert "session-recovery" in cat.component_ids
    assert "paseo-plugin-pr-radar" in cat.catalog_ids
    assert "frdminc/paseo-plugins-omercnet" in cat.github_slugs
    assert "omercnet/paseo-plugins" in cat.github_slugs

    with pytest.raises(FileNotFoundError):
        ade_fork_guard.load_fork_catalog(tmp_path / "missing.toml")


def test_normalize_github_slug_variants() -> None:
    assert ade_fork_guard.normalize_github_slug("https://github.com/FRDMInc/Paseo.git") == "frdminc/paseo"
    assert ade_fork_guard.normalize_github_slug("git:github.com/stnly/pi-grok") == "stnly/pi-grok"
    assert ade_fork_guard.normalize_github_slug("git@github.com:djbclark/hermes-agent.git") == "djbclark/hermes-agent"
    assert ade_fork_guard.normalize_github_slug("github.com/djbclark/foo#main") == "djbclark/foo"
    assert ade_fork_guard.normalize_github_slug("https://gitlab.com/a/b") is None
    assert ade_fork_guard.normalize_github_slug("/Users/djbclark/src/foo") is None


def test_fork_guards_for_pi_paseo_claude_and_apps() -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)

    # Apps
    assert ade_fork_guard.is_protected_app("paseo", cat)[0] is True
    assert ade_fork_guard.is_protected_app("hermes", cat)[0] is True
    assert ade_fork_guard.is_protected_app("codex", cat)[0] is False

    # Pi extensions
    assert ade_fork_guard.is_fork_pi_extension("/Users/djbclark/src/djbclark-ade/pi-extensions/x.mjs", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("git:github.com/djbclark/pi-custom", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("git:github.com/frdminc/pi-custom", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:@djbclark/foo", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:@netandreus/pi-cursor-provider", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("git:github.com/frdminc/pi-cursor-provider", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:pi-antigravity", cat)[0] is False
    assert ade_fork_guard.is_fork_pi_extension("git:github.com/stnly/pi-grok", cat)[0] is False

    # Paseo plugins
    assert ade_fork_guard.is_fork_paseo_plugin({"id": "pr-radar", "outcome": "update"}, cat)[0] is True
    assert ade_fork_guard.is_fork_paseo_plugin({"id": "ade-claim", "outcome": "local"}, cat)[0] is True
    assert ade_fork_guard.is_fork_paseo_plugin(
        {"id": "custom", "current": {"identity": {"kind": "directory", "path": "/x"}}}, cat
    )[0] is True
    assert ade_fork_guard.is_fork_paseo_plugin(
        {"id": "custom", "current": {"identity": {"kind": "git", "remote": "https://github.com/frdminc/x.git"}}}, cat
    )[0] is True
    assert ade_fork_guard.is_fork_paseo_plugin(
        {"id": "better-paseo", "outcome": "update", "current": {"identity": {"kind": "git", "remote": "https://github.com/RoundRedDot/better-paseo.git"}}},
        cat,
    )[0] is True
    assert ade_fork_guard.is_fork_paseo_plugin(
        {"id": "session-janitor", "outcome": "update", "current": {"identity": {"kind": "git", "remote": "https://github.com/sm1ee/session-janitor.git"}}},
        cat,
    )[0] is False

    # Claude marketplaces & plugins
    assert ade_fork_guard.is_fork_claude_marketplace("local", {}, cat)[0] is True
    assert ade_fork_guard.is_fork_claude_marketplace("djbclark-ade", {}, cat)[0] is True
    assert ade_fork_guard.is_fork_claude_marketplace("macroscope-local", {}, cat)[0] is True
    assert ade_fork_guard.is_fork_claude_marketplace("custom-dir", {"source": {"source": "directory", "path": "/tmp/x"}}, cat)[0] is True
    assert ade_fork_guard.is_fork_claude_marketplace("mine", {"source": {"source": "github", "repo": "djbclark/mp"}}, cat)[0] is True
    assert ade_fork_guard.is_fork_claude_marketplace("claude-plugins-official", {"source": {"source": "github", "repo": "anthropics/claude-plugins-official"}}, cat)[0] is False

    assert ade_fork_guard.is_fork_claude_plugin("macroscope@macroscope-local", {"macroscope-local"}, cat)[0] is True
    assert ade_fork_guard.is_fork_claude_plugin("composio@composio", {"local"}, cat)[0] is False


# --- ade-tool-updates runner -------------------------------------------------------


def _write_exec(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def test_runner_discovery_ordering_override_masking_and_filtering(tmp_path: Path) -> None:
    primary = tmp_path / "primary"
    override = tmp_path / "override"
    primary.mkdir()
    override.mkdir()

    _write_exec(primary / "20-second", "#!/bin/sh\necho 'UPDATED second'\n")
    _write_exec(primary / "10-first", "#!/bin/sh\necho 'UPDATED first'\n")
    _write_exec(primary / "30-masked", "#!/bin/sh\necho 'UPDATED masked'\n")
    _write_exec(primary / "bad.sh", "#!/bin/sh\necho 'SHOULD NOT RUN'\n")
    _write_exec(primary / ".hidden", "#!/bin/sh\necho 'SHOULD NOT RUN'\n")
    (primary / "40-nonexec").write_text("#!/bin/sh\necho 'NO'\n", encoding="utf-8")

    _write_exec(override / "20-second", "#!/bin/sh\necho 'UPDATED second-override'\n")
    (override / "30-masked").symlink_to("/dev/null")

    runner = _load_script_module("ade_tool_updates_mod", RUNNER_CLI)
    specs = runner.discover_units(primary, override)
    assert [(s.name, s.source) for s in specs] == [
        ("10-first", "repo"),
        ("20-second", "override"),
        ("30-masked", "masked"),
    ]


def test_runner_executes_with_isolation_timeout_dry_run_and_lock(tmp_path: Path) -> None:
    primary = tmp_path / "primary"
    override = tmp_path / "override"
    state = tmp_path / "state"
    primary.mkdir()
    override.mkdir()

    _write_exec(primary / "10-ok", "#!/bin/sh\necho \"UPDATED ok dry=$ADE_DRY_RUN\"\n")
    _write_exec(primary / "20-fail", "#!/bin/sh\necho 'FAILED broken'\nexit 1\n")
    _write_exec(primary / "30-after", "#!/bin/sh\necho 'UPDATED ran-after-fail'\n")

    proc = subprocess.run(
        [
            sys.executable, str(RUNNER_CLI),
            "--dir", str(primary),
            "--override-dir", str(override),
            "--state-dir", str(state),
            "--forks-toml", str(FORKS_TOML),
            "--host-lock", str(tmp_path / "host.lock"),
            "--dry-run", "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["ok"] is False
    assert data["dry_run"] is True
    assert data["failed_count"] == 1
    by_name = {u["name"]: u for u in data["units"]}
    assert by_name["10-ok"]["status"] == "ok"
    assert by_name["10-ok"]["updated"] == ["ok dry=1"]
    assert by_name["20-fail"]["status"] == "failed"
    assert by_name["30-after"]["status"] == "ok"
    assert by_name["30-after"]["updated"] == ["ran-after-fail"]
    assert (state / "10-ok.log").is_file()

    # --only with unprefixed name
    proc_only = subprocess.run(
        [
            sys.executable, str(RUNNER_CLI),
            "--dir", str(primary),
            "--override-dir", str(override),
            "--state-dir", str(state),
            "--forks-toml", str(FORKS_TOML),
            "--host-lock", str(tmp_path / "host.lock"),
            "--only", "after", "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert proc_only.returncode == 0
    only_data = json.loads(proc_only.stdout)
    assert [u["name"] for u in only_data["units"]] == ["30-after"]

    # Lock contention exits 3
    lock_path = state / "ade-tool-updates.lock"
    with lock_path.open("a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            proc_locked = subprocess.run(
                [
                    sys.executable, str(RUNNER_CLI),
                    "--dir", str(primary),
                    "--override-dir", str(override),
                    "--state-dir", str(state),
                    "--forks-toml", str(FORKS_TOML),
                    "--host-lock", str(tmp_path / "host.lock"),
                    "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            assert proc_locked.returncode == 3
            assert json.loads(proc_locked.stdout)["locked"] is True
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


# --- Individual drop-in units ------------------------------------------------------


def test_dropin_10_npm_agents_skips_npm_and_owned_and_updates_rest(tmp_path: Path, monkeypatch, capsys) -> None:
    prefix = tmp_path / "local"
    (prefix / "lib" / "node_modules").mkdir(parents=True)
    monkeypatch.setenv("ADE_NPM_USER_PREFIX", str(prefix))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_10_npm", DROPIN_DIR / "10-npm-agents")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/npm" if name == "npm" else None)

    calls: list[list[str]] = []
    outdated = {
        "npm": {"current": "10.0.0", "latest": "11.0.0"},
        "@djbclark/internal": {"current": "1.0.0", "latest": "1.1.0"},
        "pi-acp": {"current": "0.1.0", "latest": "0.2.0"},
        "@earendil-works/pi-coding-agent": {"current": "1.6.0", "latest": "1.7.0"},
    }

    def fake_run(argv: list[str], timeout: int = 300):
        calls.append(argv)
        if "outdated" in argv:
            return _cp(stdout=json.dumps(outdated), rc=1)
        return _cp(stdout="added 2 packages", rc=0)

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED npm (self-managed by node)" in out
    assert "SKIPPED npm:@djbclark/internal" in out
    assert "UPDATED npm:pi-acp (0.1.0 -> 0.2.0)" in out
    assert "UPDATED npm:@earendil-works/pi-coding-agent (1.6.0 -> 1.7.0)" in out
    install_cmd = calls[1]
    assert "@earendil-works/pi-coding-agent@latest" in install_cmd
    assert "pi-acp@latest" in install_cmd
    assert "npm@latest" not in install_cmd


def test_dropin_20_pi_extensions_handles_strings_dicts_and_skips_forks(tmp_path: Path, monkeypatch, capsys) -> None:
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "packages": [
            "npm:@netandreus/pi-cursor-provider",
            "git:github.com/frdminc/pi-cursor-provider",
            {"source": "npm:pi-antigravity", "extensions": ["src/index.ts"]},
            "git:github.com/stnly/pi-grok",
            "git:github.com/djbclark/my-fork",
            "/Users/djbclark/local/pkg",
        ],
        "extensions": ["/Users/djbclark/src/djbclark-ade/pi-extensions/venice/index.mjs"],
    }), encoding="utf-8")
    monkeypatch.setenv("PI_SETTINGS_PATH", str(settings))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_20_pi", DROPIN_DIR / "20-pi-extensions")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/pi" if name == "pi" else None)

    calls: list[list[str]] = []

    def fake_run(argv: list[str], timeout: int = 300):
        calls.append(argv)
        return _cp(stdout="Updated", rc=0)

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED pi-extension git:github.com/djbclark/my-fork" in out
    assert "SKIPPED pi-extension /Users/djbclark/local/pkg" in out
    assert "SKIPPED pi-extension npm:@netandreus/pi-cursor-provider" in out
    assert "SKIPPED pi-extension git:github.com/frdminc/pi-cursor-provider" in out
    assert ["/usr/bin/pi", "update", "--no-approve", "--extension", "npm:@netandreus/pi-cursor-provider"] not in calls
    assert ["/usr/bin/pi", "update", "--no-approve", "--extension", "git:github.com/frdminc/pi-cursor-provider"] not in calls
    assert ["/usr/bin/pi", "update", "--no-approve", "--extension", "npm:pi-antigravity"] in calls
    assert ["/usr/bin/pi", "update", "--no-approve", "--extension", "git:github.com/stnly/pi-grok"] in calls
    assert ["/usr/bin/pi", "update", "--no-approve", "--models"] in calls
    assert not any("djbclark/my-fork" in " ".join(c) for c in calls)
    assert ["/usr/bin/pi", "install", "npm:@juicesharp/rpiv-ask-user-question"] in calls

    settings.unlink()
    calls.clear()
    assert mod.main() == 0
    assert ["/usr/bin/pi", "install", "npm:@juicesharp/rpiv-ask-user-question"] in calls

    # A configured required package, pinned or filtered off, is never reinstalled.
    for entry in (
        "npm:@juicesharp/rpiv-ask-user-question@2.16.0",
        {"source": "npm:@juicesharp/rpiv-ask-user-question", "extensions": []},
    ):
        settings.write_text(json.dumps({"packages": [entry]}), encoding="utf-8")
        calls.clear()
        assert mod.main() == 0
        assert not any("install" in c for c in calls)


def test_dropin_30_paseo_plugins_parses_rc1_skips_forks_and_updates_enabled_and_disabled(monkeypatch, capsys) -> None:
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_30_paseo", DROPIN_DIR / "30-paseo-plugins")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/paseo" if name == "paseo" else None)

    ls_rows = [
        {"id": "better-paseo", "enabled": True},
        {"id": "session-janitor", "enabled": True},
        {"id": "atrium", "enabled": False},
        {"id": "pr-radar", "enabled": True},
        {"id": "ade-claim", "enabled": True},
        {"id": "paseo-screen", "enabled": False},
    ]
    check_rows = [
        {"id": "better-paseo", "outcome": "update", "current": {"identity": {"kind": "git", "remote": "https://github.com/RoundRedDot/better-paseo.git"}, "currentRevision": "1111111111111111111111111111111111111111"}, "target": {"kind": "git", "commit": "2222222222222222222222222222222222222222"}},
        {"id": "session-janitor", "outcome": "update", "current": {"identity": {"kind": "git", "remote": "https://github.com/sm1ee/session-janitor.git"}, "currentRevision": "1111111111111111111111111111111111111111"}, "target": {"kind": "git", "commit": "2222222222222222222222222222222222222222"}},
        {"id": "atrium", "outcome": "update", "current": {"identity": {"kind": "git", "remote": "https://github.com/Mr-DooSun/atrium.git"}, "currentRevision": "aaaa"}, "target": {"kind": "git", "commit": "bbbb"}},
        {"id": "pr-radar", "outcome": "update", "current": {"identity": {"kind": "git", "remote": "https://github.com/omercnet/paseo-plugins.git"}, "currentRevision": "cccc"}, "target": {"kind": "git", "commit": "dddd"}},
        {"id": "ade-claim", "outcome": "local", "current": {"identity": {"kind": "directory", "path": "/x"}}},
        {"id": "paseo-screen", "outcome": "error", "error": "Registry artifact source changed"},
    ]

    calls: list[list[str]] = []

    def fake_run(argv: list[str], timeout: int = 240):
        calls.append(argv)
        if argv[1:3] == ["plugin", "ls"]:
            return _cp(stdout=json.dumps(ls_rows), rc=0)
        if "--check" in argv:
            # Simulates real Paseo exiting 1 because paseo-screen has outcome=error
            return _cp(stdout=json.dumps(check_rows), rc=1)
        return _cp(stdout="Updated", rc=0)

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED paseo-plugin pr-radar" in out
    assert "SKIPPED paseo-plugin better-paseo" in out
    assert "SKIPPED paseo-plugin ade-claim" in out
    assert "WARNING paseo-plugin paseo-screen (disabled): Registry artifact source changed" in out
    assert "UPDATED paseo-plugin session-janitor" in out
    assert "UPDATED paseo-plugin atrium" in out
    assert ["/usr/bin/paseo", "plugin", "update", "session-janitor", "--yes"] in calls
    assert ["/usr/bin/paseo", "plugin", "update", "atrium", "--yes"] in calls
    assert not any("pr-radar" in c for c in calls)
    assert not any("better-paseo" in c for c in calls)


def test_dropin_40_claude_plugins_never_passes_yes_and_skips_local_marketplaces(tmp_path: Path, monkeypatch, capsys) -> None:
    pdir = tmp_path / "plugins"
    pdir.mkdir()
    (pdir / "known_marketplaces.json").write_text(json.dumps({
        "claude-plugins-official": {"source": {"source": "github", "repo": "anthropics/claude-plugins-official"}},
        "local": {"source": {"source": "directory", "path": "/tmp/local"}},
        "djbclark-ade": {"source": {"source": "directory", "path": "/Users/djbclark/src/djbclark-ade"}},
        "macroscope-local": {"source": {"source": "directory", "path": "/Users/djbclark/.local/share/macroscope"}},
    }), encoding="utf-8")
    (pdir / "installed_plugins.json").write_text(json.dumps({
        "version": 2,
        "plugins": {
            "foo@claude-plugins-official": [{"scope": "user", "version": "1.0.0"}],
            "macroscope@macroscope-local": [{"scope": "user", "version": "1.0.0"}],
            "bar@djbclark-ade": [{"scope": "user", "version": "1.0.0"}],
        },
    }), encoding="utf-8")
    monkeypatch.setenv("CLAUDE_PLUGINS_DIR", str(pdir))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_40_claude", DROPIN_DIR / "40-claude-plugins")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/claude" if name == "claude" else None)

    calls: list[list[str]] = []

    def fake_run(argv: list[str], timeout: int = 180):
        calls.append(argv)
        return _cp(stdout="Updated", rc=0)

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED claude-marketplace local" in out
    assert "SKIPPED claude-marketplace macroscope-local" in out
    assert "SKIPPED claude-plugin macroscope@macroscope-local" in out
    assert "SKIPPED claude-plugin bar@djbclark-ade" in out
    assert ["/usr/bin/claude", "plugin", "marketplace", "update", "claude-plugins-official"] in calls
    assert ["/usr/bin/claude", "plugin", "update", "foo@claude-plugins-official"] in calls
    for c in calls:
        assert "-y" not in c and "--yes" not in c


def test_dropin_50_codex_uses_positive_standalone_allowlist_and_skips_forks_and_npm(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")
    monkeypatch.setenv("ADE_UPDATE_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("ADE_CODEX_REFRESH_ONLY", raising=False)
    standalone = tmp_path / "standalone"
    real_standalone = standalone / "current" / "bin" / "codex"
    real_standalone.parent.mkdir(parents=True)
    _write_exec(real_standalone, "#!/bin/sh\necho ok\n")
    fork_bin = tmp_path / "src" / "codex-fork" / "target" / "release" / "codex"
    fork_bin.parent.mkdir(parents=True)
    _write_exec(fork_bin, "#!/bin/sh\necho ok\n")
    npm_bin = tmp_path / "local" / "lib" / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
    npm_bin.parent.mkdir(parents=True)
    _write_exec(npm_bin, "#!/bin/sh\necho ok\n")

    monkeypatch.setenv("CODEX_STANDALONE_ROOT", str(standalone))
    mod = _load_script_module("dropin_50_codex", DROPIN_DIR / "50-codex")

    assert mod.is_standalone_codex(str(real_standalone)) is True
    assert mod.is_standalone_codex(str(fork_bin)) is False
    assert mod.is_standalone_codex(str(npm_bin)) is False

    # Fork path must NEVER invoke curl/sh installer; still runs marketplace upgrade.
    monkeypatch.setattr(mod.shutil, "which", lambda name: str(fork_bin) if name == "codex" else None)
    calls: list[list[str]] = []
    monkeypatch.setattr(mod, "run", lambda argv, **kw: (calls.append(argv), _cp(stdout="ok", rc=0))[1])
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED codex-cli" in out
    assert [str(fork_bin), "plugin", "marketplace", "upgrade"] in calls
    assert not any("install.sh" in " ".join(c) for c in calls)


@pytest.fixture
def codex_update(tmp_path, monkeypatch):
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")
    monkeypatch.setenv("ADE_UPDATE_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.delenv("ADE_CODEX_REFRESH_ONLY", raising=False)
    monkeypatch.setenv("PASEO_HOST", "remote.example:7263")
    monkeypatch.setenv("PASEO_HOME", "/local/paseo")
    mod = _load_script_module("dropin_50_codex_refresh", DROPIN_DIR / "50-codex")
    monkeypatch.setattr(mod, "is_standalone_codex", lambda _: True)
    monkeypatch.setattr(mod.shutil, "which", lambda name: f"/bin/{name}")
    return mod, tmp_path / "state" / "codex-catalog-refresh-needed.json"


def codex_diagnostic(detail, provider="codex"):
    return json.dumps({"provider": provider, "diagnostic": detail})


@pytest.mark.parametrize(
    "stdout, refresh_rc, expected_reason, summary",
    [
        (codex_diagnostic("Codex\r\n  Models: 9\r\n  Status: Ready\r\n"), 0, None, ""),
        (codex_diagnostic("  Models: 9\n  Status: Error: discovery failed " + "x" * 500 + "\n  Error: runtime"),
         0, "nonempty", "Status: Error: discovery failed"),
        (codex_diagnostic("  Models: 9\n  Status: Ready\n  Models: 0\n  Status: Ready"), 0, "nonempty", "Models: 0"),
        (codex_diagnostic("  Models: —\n  Status: Unavailable"), 0, "nonempty", "Status: Unavailable, Models: —"),
        (codex_diagnostic("  Models: —\n  Status: Loading"), 0, "nonempty", "Status: Loading, Models: —"),
        ("{invalid", 0, "invalid diagnostic JSON", "line 1 column"),
        ("[]", 0, "diagnostic JSON is not an object", ""),
        (codex_diagnostic("", "claude"), 0, "provider mismatch", "expected codex"),
        (codex_diagnostic(None), 0, "invalid diagnostic text", ""),
        ("", 1, "diagnostic exited 1", "daemon unreachable"),
        ("", 124, "timed out after 110s", ""),
    ],
)
def test_dropin_50_codex_refreshes_local_catalog_after_install(
    codex_update, monkeypatch, capsys, stdout, refresh_rc, expected_reason, summary,
) -> None:
    mod, state = codex_update
    calls = []

    def run(argv, *, env=None, timeout, **kw):
        calls.append(argv)
        if argv[0] == "/bin/curl":
            return _cp(stdout="installer", rc=0)
        if argv[0] == "/bin/sh":
            return _cp()
        if argv[0] == "/bin/paseo":
            assert "PASEO_HOST" not in env
            assert env["PASEO_HOME"] == "/local/paseo"
            assert timeout == 110
            return _cp(stdout=stdout, stderr="daemon unreachable" if refresh_rc else "", rc=refresh_rc)
        return _cp()

    monkeypatch.setattr(mod, "run", run)
    assert mod.main() == int(expected_reason is not None)
    assert calls == [
        ["/bin/curl", "-fsSL", mod.CODEX_INSTALL_URL],
        ["/bin/sh", "-s"],
        ["/bin/paseo", "provider", "diagnostic", "codex", "--json"],
        ["/bin/codex", "plugin", "marketplace", "upgrade"],
    ]
    out = capsys.readouterr().out
    if expected_reason is None:
        assert "UPDATED codex-catalog" in out
        assert not state.exists()
        return
    line, = [line for line in out.splitlines() if line.startswith("FAILED codex-catalog")]
    assert "refresh-needed:" in line and expected_reason in line and summary in line
    assert len(line) < 470
    if "discovery failed" in stdout:
        assert "Error: runtime" in line
    record = json.loads(state.read_text())
    assert set(record) == {"paseo_home", "codex_bin", "reason", "updated_at"}
    assert record["paseo_home"] == "/local/paseo"
    assert record["codex_bin"] == "/bin/codex"
    assert expected_reason in record["reason"]
    assert record["updated_at"].endswith("+00:00")
    assert "discovery failed" not in record["reason"]
    assert "daemon unreachable" not in record["reason"]
    assert state.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "case, pending, expected_calls, expected_rc",
    [
        ("refresh-only", True, ["paseo"], 0),
        ("refresh-only", False, ["paseo"], 0),
        ("no-codex", True, ["paseo"], 0),
        ("protected", True, ["paseo"], 0),
        ("non-standalone", True, ["paseo", "codex"], 0),
        ("no-curl", True, ["paseo", "codex"], 1),
        ("download-failure", True, ["curl", "paseo", "codex"], 1),
        ("download-failure", False, ["curl", "codex"], 1),
        ("installer-failure", True, ["curl", "sh", "paseo", "codex"], 1),
        ("installer-failure", False, ["curl", "sh", "codex"], 1),
        ("no-paseo", False, ["curl", "sh", "codex"], 1),
        ("no-paseo", True, ["curl", "sh", "codex"], 1),
        ("dry-run", False, [], 0),
        ("dry-run", True, [], 0),
    ],
)
def test_dropin_50_codex_recovers_pending_refresh(
    codex_update, monkeypatch, capsys, case, pending, expected_calls, expected_rc,
) -> None:
    mod, state = codex_update
    if pending:
        mod.save_pending(state, "/previous/paseo", "/previous/codex", "older failure")
        saved = state.read_bytes()
    if case == "refresh-only":
        monkeypatch.setenv("ADE_CODEX_REFRESH_ONLY", "1")
        monkeypatch.setenv("ADE_FORKS_TOML", "/not-used-in-refresh-only")
    elif case == "dry-run":
        monkeypatch.setattr(mod, "DRY_RUN", True)
    elif case == "non-standalone":
        monkeypatch.setattr(mod, "is_standalone_codex", lambda _: False)
    elif case == "protected":
        monkeypatch.setattr(mod.ade_fork_guard, "is_protected_app", lambda *_: (True, "protected"))
    missing = {"no-codex": "codex", "no-curl": "curl", "no-paseo": "paseo"}.get(case)
    monkeypatch.setattr(mod.shutil, "which", lambda name: None if name == missing else f"/bin/{name}")
    calls = []

    def run(argv, **kwargs):
        name = Path(argv[0]).name
        calls.append(name)
        if name == "curl":
            return _cp(stdout="installer", rc=int(case == "download-failure"))
        if name == "sh":
            return _cp(rc=int(case == "installer-failure"))
        if name == "paseo":
            assert kwargs["env"]["PASEO_HOME"] == ("/previous/paseo" if pending else "/local/paseo")
            assert "PASEO_HOST" not in kwargs["env"]
            return _cp(stdout=codex_diagnostic("  Models: 1\n  Status: Ready"))
        return _cp()

    monkeypatch.setattr(mod, "run", run)
    assert mod.main() == expected_rc
    assert calls == expected_calls
    out = capsys.readouterr().out
    if case == "no-paseo":
        assert "SKIPPED codex-catalog (paseo not on PATH)" in out
        assert "FAILED codex-catalog (refresh-needed: paseo not on PATH)" in out
        assert json.loads(state.read_text())["reason"] == "paseo not on PATH"
    elif case == "dry-run":
        assert "WOULD_UPDATE codex-catalog" in out
        if pending:
            assert state.read_bytes() == saved
        else:
            assert not state.exists()
    else:
        assert not state.exists()


def test_dropin_50_codex_preserves_pending_on_replace_failure(codex_update, monkeypatch, capsys) -> None:
    mod, state = codex_update
    mod.save_pending(state, "/local/paseo", "/bin/codex", "older failure")
    saved = state.read_bytes()
    monkeypatch.setenv("ADE_CODEX_REFRESH_ONLY", "1")
    monkeypatch.setattr(mod, "run", lambda *_, **kw: _cp(rc=1))

    def fail_replace(source, target):
        assert source.parent == target.parent == state.parent
        raise OSError(5, "replace failed")

    monkeypatch.setattr(mod.os, "replace", fail_replace)
    assert mod.main() == 1
    assert "could not save refresh-needed state" in capsys.readouterr().out
    assert state.read_bytes() == saved
    assert list(state.parent.iterdir()) == [state]


def test_dropin_50_codex_refuses_unreadable_pending_record(codex_update, monkeypatch, capsys) -> None:
    mod, state = codex_update
    state.parent.mkdir()
    state.write_text('{"paseo_home": "relative"}')
    monkeypatch.setattr(mod, "run", lambda *_, **kw: pytest.fail("unexpected subprocess"))
    assert mod.main() == 1
    assert "cannot read refresh-needed state" in capsys.readouterr().out
    assert state.read_text() == '{"paseo_home": "relative"}'


def test_dropin_50_codex_reports_pending_clear_failure(codex_update, monkeypatch, capsys) -> None:
    mod, state = codex_update
    mod.save_pending(state, "/local/paseo", "/bin/codex", "older failure")
    monkeypatch.setenv("ADE_CODEX_REFRESH_ONLY", "1")
    monkeypatch.setattr(mod, "run", lambda *_, **kw: _cp(stdout=codex_diagnostic("  Models: 1\n  Status: Ready")))

    def fail_unlink(path, *, missing_ok=False):
        assert path == state and missing_ok
        raise OSError(5, "unlink failed")

    monkeypatch.setattr(Path, "unlink", fail_unlink)
    assert mod.main() == 1
    assert "could not clear refresh-needed state" in capsys.readouterr().out
    assert state.is_file()


def test_runner_skips_when_host_updater_lock_is_held(tmp_path: Path) -> None:
    primary = tmp_path / "primary"
    override = tmp_path / "override"
    state = tmp_path / "state"
    primary.mkdir()
    override.mkdir()
    _write_exec(primary / "10-ok", "#!/bin/sh\necho 'UPDATED should-not-run'\n")

    host_lock = tmp_path / "brew.lock"
    with host_lock.open("a+") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            proc = subprocess.run(
                [
                    sys.executable, str(RUNNER_CLI),
                    "--dir", str(primary),
                    "--override-dir", str(override),
                    "--state-dir", str(state),
                    "--forks-toml", str(FORKS_TOML),
                    "--host-lock", str(host_lock),
                    "--json",
                ],
                capture_output=True, text=True, check=False,
            )
            assert proc.returncode == 0
            data = json.loads(proc.stdout)
            assert data["skipped_host_lock"] is True
            assert data["units"] == []
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def test_runner_timeout_kills_grandchild_process_group(tmp_path: Path) -> None:
    primary = tmp_path / "primary"
    override = tmp_path / "override"
    state = tmp_path / "state"
    primary.mkdir()
    override.mkdir()
    pid_file = tmp_path / "grandchild.pid"
    _write_exec(
        primary / "10-hang",
        f"#!/bin/sh\nsleep 45 &\necho $! > {shlex.quote(str(pid_file))}\nwait\n",
    )

    proc = subprocess.run(
        [
            sys.executable, str(RUNNER_CLI),
            "--dir", str(primary),
            "--override-dir", str(override),
            "--state-dir", str(state),
            "--forks-toml", str(FORKS_TOML),
            "--host-lock", str(tmp_path / "unused.lock"),
            "--timeout", "1",
            "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 1
    data = json.loads(proc.stdout)
    assert data["units"][0]["status"] == "timeout"
    assert pid_file.is_file()
    gpid = int(pid_file.read_text().strip())
    # Grandchild must be dead (not still running after process-group teardown).
    _assert_pid_terminated(gpid)


def _assert_pid_terminated(pid: int) -> None:
    """Assert `pid` is gone (or a Linux zombie awaiting PID 1 reap, never running)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return
    # On Linux, an orphan killed by SIGKILL can briefly remain a zombie ('Z') until PID 1 reaps it,
    # or vanish between os.kill(pid, 0) and reading /proc/<pid>/stat.
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace")
    except (FileNotFoundError, ProcessLookupError):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        raise AssertionError(f"descendant pid={pid} is still alive after process-group teardown") from None
    rparen = raw.rfind(")")
    if rparen != -1:
        fields = raw[rparen + 2 :].split()
        if fields and fields[0] == "Z":
            return
    raise AssertionError(f"descendant pid={pid} is still alive after process-group teardown")


def test_run_safe_timeout_kills_descendant_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "inner-child.pid"
    res = ade_fork_guard.run_safe(
        ["/bin/sh", "-c", f"sleep 45 &\necho $! > {shlex.quote(str(pid_file))}\nwait\n"],
        timeout=1,
    )
    assert res.returncode == 124
    assert "timed out" in res.stderr
    assert pid_file.is_file()
    gpid = int(pid_file.read_text().strip())
    _assert_pid_terminated(gpid)


def test_run_safe_timeout_kills_sigterm_ignoring_descendant_after_leader_exits(tmp_path: Path) -> None:
    """Regression: a SIGTERM-ignoring grandchild that closes stdio is still SIGKILLed after leader exits."""
    pid_file = tmp_path / "stubborn-child.pid"
    py = shlex.quote(sys.executable)
    pf = shlex.quote(str(pid_file))
    res = ade_fork_guard.run_safe(
        [
            "/bin/sh",
            "-c",
            (
                f"{py} -c 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(45)' "
                "</dev/null >/dev/null 2>&1 &\n"
                f"echo $! > {pf}\n"
                "echo leader-diag >&2\n"
                "trap 'exit 0' TERM\n"
                "while true; do sleep 0.1; done\n"
            ),
        ],
        timeout=2,
    )
    assert res.returncode == 124
    assert "leader-diag" in res.stderr
    assert pid_file.is_file()
    gpid = int(pid_file.read_text().strip())
    _assert_pid_terminated(gpid)


def test_run_safe_drains_buffered_output_when_descendant_holds_pipes_until_sigkill(tmp_path: Path) -> None:
    """Regression: output written before timeout is drained after SIGKILL even when leader exited during TERM."""
    pid_file = tmp_path / "pipe-holder.pid"
    py = shlex.quote(sys.executable)
    pf = shlex.quote(str(pid_file))
    res = ade_fork_guard.run_safe(
        [
            "/bin/sh",
            "-c",
            (
                f"{py} -c 'import signal, sys, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "sys.stderr.write(\"pipe-holder-diag\\n\"); sys.stderr.flush(); time.sleep(45)' &\n"
                f"echo $! > {pf}\n"
                "trap 'exit 0' TERM\n"
                "while true; do sleep 0.1; done\n"
            ),
        ],
        timeout=2,
    )
    assert res.returncode == 124
    assert "pipe-holder-diag" in res.stderr
    assert pid_file.is_file()
    gpid = int(pid_file.read_text().strip())
    _assert_pid_terminated(gpid)


def test_runner_holds_host_lock_during_dropin_execution(tmp_path: Path) -> None:
    primary = tmp_path / "primary"
    override = tmp_path / "override"
    state = tmp_path / "state"
    primary.mkdir()
    override.mkdir()
    host_lock = tmp_path / "shared-brew.lock"
    probe_out = tmp_path / "lock-held.txt"
    _write_exec(
        primary / "10-check-lock",
        f"""#!/usr/bin/env python3
import errno, fcntl, os
fd = os.open({str(host_lock)!r}, os.O_RDONLY)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError as exc:
    open({str(probe_out)!r}, "w").write("held" if exc.errno in (errno.EACCES, errno.EAGAIN) else "other")
else:
    fcntl.flock(fd, fcntl.LOCK_UN)
    open({str(probe_out)!r}, "w").write("unlocked")
finally:
    os.close(fd)
""",
    )
    proc = subprocess.run(
        [
            sys.executable, str(RUNNER_CLI),
            "--dir", str(primary),
            "--override-dir", str(override),
            "--state-dir", str(state),
            "--forks-toml", str(FORKS_TOML),
            "--host-lock", str(host_lock),
            "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert probe_out.read_text() == "held"


def test_dropin_10_npm_skips_symlink_and_non_registry_packages(tmp_path: Path, monkeypatch, capsys) -> None:
    prefix = tmp_path / "local"
    nm = prefix / "lib" / "node_modules"
    nm.mkdir(parents=True)
    linked_target = tmp_path / "linked-pkg"
    linked_target.mkdir()
    (nm / "linked-tool").symlink_to(linked_target)
    git_pkg = nm / "git-tool"
    git_pkg.mkdir()
    (git_pkg / "package.json").write_text(json.dumps({"name": "git-tool", "_resolved": "git+https://github.com/someone/git-tool.git"}), encoding="utf-8")

    monkeypatch.setenv("ADE_NPM_USER_PREFIX", str(prefix))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")
    mod = _load_script_module("dropin_10_npm_nr", DROPIN_DIR / "10-npm-agents")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/npm" if name == "npm" else None)

    outdated = {
        "linked-tool": {"current": "1.0.0", "latest": "2.0.0"},
        "git-tool": {"current": "1.0.0", "latest": "2.0.0"},
    }
    monkeypatch.setattr(mod, "run", lambda argv, timeout=300: _cp(stdout=json.dumps(outdated), rc=1))
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED npm:linked-tool (symlinked npm install" in out
    assert "SKIPPED npm:git-tool (non-registry _resolved" in out


def test_dropin_60_other_agent_clis_skips_hermes_and_checks_macroscope_state(tmp_path: Path, monkeypatch, capsys) -> None:
    fake_home = tmp_path / "home"
    (fake_home / ".hermes" / "hermes-agent").mkdir(parents=True)
    macro_bin = fake_home / ".local" / "bin" / "macroscope"
    macro_bin.parent.mkdir(parents=True)
    _write_exec(macro_bin, "#!/bin/sh\necho ok\n")

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("XDG_STATE_HOME", str(fake_home / ".local" / "state"))
    monkeypatch.setenv("MACROSCOPE_BIN", str(macro_bin))
    monkeypatch.setenv("CHROME_USE_REPO", str(tmp_path / "no-chrome-use"))
    monkeypatch.setenv("VENICECODE_SRC", str(tmp_path / "no-venice"))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_60_other", DROPIN_DIR / "60-other-agent-clis")
    monkeypatch.setattr(mod.shutil, "which", lambda name: None)

    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED hermes (protected fork" in out
    assert "SKIPPED macroscope (no install state" in out

    # When XDG_STATE_HOME/macroscope/install.json exists, macroscope runs with MACROSCOPE_REQUIRE_CHECKSUM=1.
    state_file = fake_home / ".local" / "state" / "macroscope" / "install.json"
    state_file.parent.mkdir(parents=True)
    state_file.write_text('{"tools": ["claude"], "pathPolicy": "skip"}', encoding="utf-8")
    seen_calls: list[tuple[list[str], dict[str, str] | None]] = []

    def fake_run(argv: list[str], *, env: dict[str, str] | None = None, timeout: int = 240):
        seen_calls.append((argv, env))
        return _cp(stdout="ok", rc=0)

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out2 = capsys.readouterr().out
    assert "UPDATED macroscope (CLI + plugin)" in out2
    assert len(seen_calls) == 1
    assert seen_calls[0][0] == [str(macro_bin), "update", "--yes"]
    assert (seen_calls[0][1] or {}).get("MACROSCOPE_REQUIRE_CHECKSUM") == "1"


def test_dropin_60_dedups_identical_chrome_use_pi_skill_and_preserves_divergent(tmp_path: Path, monkeypatch, capsys) -> None:
    fake_home = tmp_path / "home"
    pi_skill = fake_home / ".pi" / "agent" / "skills" / "chrome-use"
    shared_skill = fake_home / ".agents" / "skills" / "chrome-use"
    pi_skill.mkdir(parents=True)
    shared_skill.mkdir(parents=True)
    (pi_skill / "SKILL.md").write_text("---\nname: chrome-use\n---\nsame\n", encoding="utf-8")
    (shared_skill / "SKILL.md").write_text("---\nname: chrome-use\n---\nsame\n", encoding="utf-8")

    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("CHROME_USE_REPO", str(tmp_path / "no-chrome-use"))
    monkeypatch.setenv("VENICECODE_SRC", str(tmp_path / "no-venice"))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))

    # Dry-run reports WOULD_DEDUP and leaves directory intact.
    monkeypatch.setenv("ADE_DRY_RUN", "1")
    mod_dry = _load_script_module("dropin_60_dry", DROPIN_DIR / "60-other-agent-clis")
    assert mod_dry.dedup_chrome_use_pi_skill() == 0
    assert "WOULD_DEDUP pi-skill:chrome-use" in capsys.readouterr().out
    assert pi_skill.exists()

    # Differing bytes are NEVER deleted.
    (pi_skill / "SKILL.md").write_text("---\nname: chrome-use\n---\nnewer local\n", encoding="utf-8")
    monkeypatch.setenv("ADE_DRY_RUN", "0")
    mod_live = _load_script_module("dropin_60_live", DROPIN_DIR / "60-other-agent-clis")
    assert mod_live.dedup_chrome_use_pi_skill() == 0
    assert "SKIPPED pi-skill:chrome-use" in capsys.readouterr().out
    assert pi_skill.exists()

    # Extra file in pi_skill is NEVER deleted.
    (pi_skill / "SKILL.md").write_text("---\nname: chrome-use\n---\nsame\n", encoding="utf-8")
    (pi_skill / "extra.txt").write_text("keep me\n", encoding="utf-8")
    assert mod_live.dedup_chrome_use_pi_skill() == 0
    assert "SKIPPED pi-skill:chrome-use" in capsys.readouterr().out
    assert pi_skill.exists()
    (pi_skill / "extra.txt").unlink()

    # Identical copy is removed cleanly.
    assert mod_live.dedup_chrome_use_pi_skill() == 0
    assert "DEDUPED pi-skill:chrome-use" in capsys.readouterr().out
    assert not pi_skill.exists()
    assert shared_skill.exists()

    # Symlinked pi_skill is refused without following.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "SKILL.md").write_text("---\nname: chrome-use\n---\nsame\n", encoding="utf-8")
    pi_skill.symlink_to(outside)
    assert mod_live.dedup_chrome_use_pi_skill() == 0
    assert "SKIPPED pi-skill:chrome-use" in capsys.readouterr().out
    assert pi_skill.is_symlink() and outside.exists()
    pi_skill.unlink()

    # B2 Case A: ancestor symlink aliasing pi root to shared root NEVER deletes the sole copy.
    alias_base = tmp_path / "alias_case"
    shared_parent = alias_base / "shared"
    (shared_parent / "skills" / "chrome-use").mkdir(parents=True)
    (shared_parent / "skills" / "chrome-use" / "SKILL.md").write_text("---\nname: chrome-use\n---\nsame\n", encoding="utf-8")
    pi_alias = alias_base / "pialias"
    pi_alias.symlink_to(shared_parent)
    monkeypatch.setenv("PI_SKILLS_DIR", str(pi_alias / "skills"))
    monkeypatch.setenv("AGENTS_SKILLS_DIR", str(shared_parent / "skills"))
    assert mod_live.dedup_chrome_use_pi_skill() == 0
    assert "alias or overlap" in capsys.readouterr().out
    assert (shared_parent / "skills" / "chrome-use" / "SKILL.md").is_file()

    # B2 Case B: identical PI_SKILLS_DIR and AGENTS_SKILLS_DIR NEVER deletes the sole copy.
    monkeypatch.setenv("PI_SKILLS_DIR", str(shared_parent / "skills"))
    monkeypatch.setenv("AGENTS_SKILLS_DIR", str(shared_parent / "skills"))
    assert mod_live.dedup_chrome_use_pi_skill() == 0
    assert "alias or overlap" in capsys.readouterr().out
    assert (shared_parent / "skills" / "chrome-use" / "SKILL.md").is_file()


def test_plist_renders_cleanly_with_ade_sched() -> None:
    for backend in ("launchd", "systemd", "cron"):
        proc = subprocess.run(
            [
                sys.executable, str(BIN_DIR / "ade-sched"),
                "--backend", backend,
                "--set", "__STATE__=/tmp/ade-tool-updates-state",
                "render", str(PLIST_PATH),
            ],
            capture_output=True, text=True, check=False,
        )
        assert proc.returncode == 0, f"{backend} render failed: {proc.stderr}"
        assert "com.djbclark.ade-tool-updates" in proc.stdout
        assert "ade-tool-updates" in proc.stdout


def test_pi_goal_fork_guard_skips_update_and_verifies_continuation_pacing(tmp_path: Path, monkeypatch, capsys) -> None:
    """Issue #1157: `npm:pi-goal` (including `@version`) is fork-guarded and `20-pi-extensions`
    fails closed if `continuation-pacing.ts` is missing, symlinked, or unreferenced by `index.ts`."""
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert "pi-goal" in cat.component_ids
    assert ade_fork_guard.is_fork_pi_extension("npm:pi-goal", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:pi-goal@0.1.8", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("git:github.com/Michaelliv/pi-goal", cat)[0] is True
    assert ade_fork_guard.is_pi_goal_source("npm:pi-goal@0.1.8") is True
    assert ade_fork_guard.is_pi_goal_source("npm:pi-antigravity") is False

    pi_agent = tmp_path / "agent"
    ext_dir = pi_agent / "npm" / "node_modules" / "pi-goal" / ".pi" / "extensions" / "pi-goal"
    ext_dir.mkdir(parents=True)
    settings = pi_agent / "settings.json"
    settings.write_text(json.dumps({"packages": ["npm:pi-goal", "npm:pi-antigravity"]}), encoding="utf-8")

    monkeypatch.setenv("PI_SETTINGS_PATH", str(settings))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")
    monkeypatch.delenv("PI_GOAL_INSTALL_DIR", raising=False)

    mod = _load_script_module("dropin_20_pi_goal", DROPIN_DIR / "20-pi-extensions")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/pi" if name == "pi" else None)
    calls: list[list[str]] = []
    monkeypatch.setattr(mod, "run", lambda argv, timeout=300: (calls.append(argv), _cp(stdout="ok", rc=0))[1])

    # 1. Missing continuation-pacing.ts -> fails closed (rc=1) and never updates npm:pi-goal.
    assert mod.main() == 1
    out = capsys.readouterr().out
    assert "SKIPPED pi-extension npm:pi-goal" in out
    assert "FAILED pi-extension pi-goal pacing-guard" in out
    assert not any("pi-goal" in " ".join(c) for c in calls)

    # 2. Symlinked continuation-pacing.ts -> fails closed (O_NOFOLLOW).
    real_pacing = tmp_path / "real.ts"
    real_pacing.write_text("export const PI_GOAL_MIN_INTERVAL_MS = 30000; export function readPacingOptions() {}", encoding="utf-8")
    (ext_dir / "continuation-pacing.ts").symlink_to(real_pacing)
    (ext_dir / "index.ts").write_text('import { readPacingOptions } from "./continuation-pacing.js";\n', encoding="utf-8")
    assert mod.main() == 1
    assert "FAILED pi-extension pi-goal pacing-guard" in capsys.readouterr().out

    # 3. Regular continuation-pacing.ts + index.ts import -> passes cleanly (rc=0).
    (ext_dir / "continuation-pacing.ts").unlink()
    (ext_dir / "continuation-pacing.ts").write_text(
        "export const PI_GOAL_MIN_INTERVAL_MS = 30000;\nexport function readPacingOptions() { return {}; }\n",
        encoding="utf-8",
    )
    calls.clear()
    assert mod.main() == 0
    out_ok = capsys.readouterr().out
    assert "SKIPPED pi-extension npm:pi-goal" in out_ok
    assert "continuation-pacing.ts verified" in out_ok
    assert not any("pi-goal" in " ".join(c) for c in calls)

