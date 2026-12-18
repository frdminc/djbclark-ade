"""Unit tests for bin/ade_fork_guard.py npm package normalization and @getpaseo/cli protection."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
BIN_DIR = REPO / "bin"
DROPIN_DIR = REPO / "libexec" / "ade-updates.d"
FORKS_TOML = REPO / "config" / "forks.toml"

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


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("@getpaseo/cli", "@getpaseo/cli"),
        ("@getpaseo/cli@0.21.1", "@getpaseo/cli"),
        ("@getpaseo/cli@latest", "@getpaseo/cli"),
        ("@GetPaseo/CLI@^0.21.1-rc.1", "@getpaseo/cli"),
        ("  @scope/pkg@1.2.3  ", "@scope/pkg"),
        ("npm:@getpaseo/cli@0.21.1", "@getpaseo/cli"),
        ("NPM:@GetPaseo/CLI", "@getpaseo/cli"),
        ("npm:pi-goal@0.1.8", "pi-goal"),
        ("pi-goal@0.1.8", "pi-goal"),
        ("paseo@1.0.0@extra", "paseo"),
        ("paseo", "paseo"),
        ("  Paseo  ", "paseo"),
        ("@scope/", ""),
        ("@scope/@1.0.0", ""),
        ("@/pkg", ""),
        ("@onlyscope", "@onlyscope"),
        ("", ""),
        ("   ", ""),
        ("npm:", ""),
    ],
)
def test_npm_pkg_name_normalization(raw: str, expected: str) -> None:
    assert ade_fork_guard._npm_pkg_name(raw) == expected


@pytest.mark.parametrize(
    "spec",
    [
        "@getpaseo/cli",
        "@getpaseo/cli@0.21.1",
        "@GetPaseo/CLI",
        "@GetPaseo/CLI@0.21.1",
        "  @getpaseo/cli@latest  ",
        "@getpaseo/cli@^0.21.1",
        "npm:@getpaseo/cli",
        "npm:@getpaseo/cli@0.21.1",
        "paseo",
        "paseo@0.21.1",
        "hermes@1.0.0",
        "hermes-agent@2.3.4",
        "pi-goal@0.1.8",
    ],
)
def test_is_protected_app_blocks_paseo_npm_cli_and_versioned_specs(spec: str) -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert "@getpaseo/cli" in ade_fork_guard.PROTECTED_APP_IDS
    assert "@getpaseo/cli" in cat.npm_packages

    is_prot, reason = ade_fork_guard.is_protected_app(spec, cat)
    assert is_prot is True, f"expected {spec!r} to be protected"
    assert reason


@pytest.mark.parametrize(
    "spec",
    [
        "",
        "   ",
        "codex",
        "codex@1.0.0",
        "@getpaseo/other",
        "@getpaseo/cli-plugin",
        "@getpaseo/cli-plugin@0.21.1",
        "@earendil-works/pi-coding-agent",
        "@earendil-works/pi-coding-agent@1.7.0",
        "@1.0.0",
        "@getpaseo/",
        "@getpaseo/@0.21.1",
    ],
)
def test_is_protected_app_allows_non_protected_and_malformed_specs(spec: str) -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert ade_fork_guard.is_protected_app(spec, cat) == (False, "")


def test_is_protected_app_honors_forks_toml_npm_packages_without_hardcoded_apps(tmp_path: Path) -> None:
    forks = tmp_path / "forks.toml"
    forks.write_text(
        'schema_version = 1\n'
        '[[component]]\n'
        'id = "custom-fork"\n'
        'owner = "djbclark-ade"\n'
        'upstream = "https://github.com/upstream/custom"\n'
        'fork = "https://github.com/frdminc/custom"\n'
        'channel = "stable"\n'
        'strategy = "merge"\n'
        'compatibility_group = "custom-runtime"\n'
        'catalog_ids = ["custom-cat"]\n'
        'npm_packages = ["@getpaseo/cli", "custom-npm-pkg"]\n'
        'required_features = ["f1"]\n',
        encoding="utf-8",
    )
    loaded = ade_fork_guard.load_fork_catalog(forks)
    cat = ade_fork_guard.ForkCatalog(
        component_ids=loaded.component_ids,
        catalog_ids=loaded.catalog_ids,
        github_slugs=loaded.github_slugs,
        npm_packages=loaded.npm_packages,
        owned_orgs=loaded.owned_orgs,
        protected_apps=frozenset(),
    )

    for spec in ("@getpaseo/cli", "@getpaseo/cli@0.21.1", "custom-npm-pkg", "custom-npm-pkg@3.0.0", "custom-cat@1.0.0"):
        is_prot, reason = ade_fork_guard.is_protected_app(spec, cat)
        assert is_prot is True, f"expected {spec!r} to be protected from forks.toml"
        assert "config/forks.toml" in reason


def test_is_fork_pi_extension_blocks_paseo_npm_cli() -> None:
    cat = ade_fork_guard.load_fork_catalog(FORKS_TOML)
    assert ade_fork_guard.is_fork_pi_extension("npm:@getpaseo/cli", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:@getpaseo/cli@0.21.1", cat)[0] is True
    assert ade_fork_guard.is_fork_pi_extension("npm:@netandreus/pi-cursor-provider@1.0.0", cat) == (False, "")


def test_dropin_10_npm_agents_skips_getpaseo_cli(tmp_path: Path, monkeypatch, capsys) -> None:
    prefix = tmp_path / ".local"
    (prefix / "lib" / "node_modules").mkdir(parents=True)
    monkeypatch.setenv("ADE_NPM_USER_PREFIX", str(prefix))
    monkeypatch.setenv("ADE_FORKS_TOML", str(FORKS_TOML))
    monkeypatch.setenv("ADE_DRY_RUN", "0")

    mod = _load_script_module("dropin_10_npm_agents_paseo_guard", DROPIN_DIR / "10-npm-agents")
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/npm" if name == "npm" else None)

    calls: list[list[str]] = []
    outdated = {
        "@getpaseo/cli": {"current": "0.21.0", "latest": "0.21.1"},
        "pi-acp": {"current": "0.1.0", "latest": "0.2.0"},
    }

    def fake_run(argv: list[str], timeout: int = 300):
        calls.append(argv)
        if "outdated" in argv:
            return subprocess.CompletedProcess(args=argv, returncode=1, stdout=json.dumps(outdated), stderr="")
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout="added 1 package", stderr="")

    monkeypatch.setattr(mod, "run", fake_run)
    assert mod.main() == 0
    out = capsys.readouterr().out
    assert "SKIPPED npm:@getpaseo/cli" in out
    assert "UPDATED npm:pi-acp (0.1.0 -> 0.2.0)" in out
    assert len(calls) == 2
    assert "pi-acp@latest" in calls[1]
    assert not any("@getpaseo/cli" in arg for arg in calls[1])
