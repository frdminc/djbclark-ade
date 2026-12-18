from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path
from subprocess import CompletedProcess

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_parity_install as parity  # noqa: E402


@pytest.fixture
def seat(tmp_path, monkeypatch):
    monkeypatch.delenv("PI_CODING_AGENT_DIR", raising=False)
    home = tmp_path / "home"
    (home / "src").mkdir(parents=True)
    (home / "src/djbclark-ade").symlink_to(ROOT)
    instructions = home / "ops/site-public-djbclark/home-agents.md"
    site_bin = instructions.parent / "bin"
    site_bin.mkdir(parents=True)
    instructions.write_text("# Home instructions\n")
    for name in ("bgrun", "hermes-ping", "hook-deadline", "sed", "date"):
        path = site_bin / name
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)
    (home / "ops/site-private-djbclark").symlink_to(instructions.parent)
    monkeypatch.setattr(parity, "_gnu_tool", lambda alias, native, product: site_bin / native)
    return home, home / ".local/bin", instructions


def write(path: Path, data: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)
    return path


def test_dry_run_apply_and_rerun_keep_unmanaged_settings(seat):
    home, prefix, instructions = seat
    claude = write(home / ".claude/settings.json", json.dumps({
        "model": "local-model",
        "permissions": {"allow": ["Custom"]},
        "hooks": {"PreToolUse": [{"matcher": "Custom", "hooks": [{"type": "command", "command": "my-hook"}]}]},
    }))
    codex = write(home / ".codex/config.toml", 'model = "existing"\n[hooks.state]\n')
    pi = write(home / ".pi/agent/settings.json", '{"extensions": ["plugin:example"], "defaultModel": "existing"}')
    for path in (claude, codex, pi):
        path.chmod(0o600)
    initial = [path.read_bytes() for path in (claude, codex, pi)]
    plan = parity.provision(ROOT, home, prefix, instructions, ["pro"])
    assert plan["action"] == "planned"
    assert not prefix.exists() and not (home / "AGENTS.md").exists()
    assert [path.read_bytes() for path in (claude, codex, pi)] == initial

    result = parity.provision(ROOT, home, prefix, instructions, ["pro"], apply=True)
    assert result["action"] == "applied"
    for path in ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md", ".claude-accounts/pro/CLAUDE.md"):
        assert (home / path).resolve() == instructions
    assert (home / ".claude-accounts/pro/settings.json").resolve() == claude
    assert (home / ".claude-accounts/pro/agents/adversary.md").resolve() == ROOT / "claude/agents/adversary.md"
    assert (home / ".agents/skills/steps/SKILL.md").is_file()
    assert (prefix / "git-commit-own").resolve() == ROOT / "bin/git-commit-own"
    assert (prefix / "bgrun").resolve() == instructions.parent / "bin/bgrun"
    assert (prefix / "gsed").resolve() == instructions.parent / "bin/sed"
    settings = json.loads(claude.read_text())
    assert settings["model"] == "local-model"
    assert settings["permissions"] == {"allow": ["Custom"]}
    assert "PermissionRequest" not in settings["hooks"]
    assert settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "my-hook"
    assert "agent_footer_gate.py" in json.dumps(settings)
    installed = tomllib.loads(codex.read_text())
    assert installed["model"] == "existing" and installed["hooks"]["state"] == {}
    assert installed["hooks"]["PreToolUse"][0]["hooks"][0]["command"].endswith("secret_read_gate.py")
    pi_data = json.loads(pi.read_text())
    assert pi_data["defaultModel"] == "existing" and pi_data["extensions"][0] == "plugin:example"
    assert set(pi_data["extensions"][1:]) == {str(ROOT / f"pi-extensions/{name}/index.mjs") for name in parity.PI_EXTENSIONS}
    for path in (claude, codex, pi):
        assert path.stat().st_mode & 0o777 == 0o600
    initial = [path.read_bytes() for path in (claude, codex, pi)]
    second = parity.provision(ROOT, home, prefix, instructions, ["pro"], apply=True)
    assert not second["links"] and not second["settings"]
    assert [path.read_bytes() for path in (claude, codex, pi)] == initial


def test_external_codex_hooks_and_existing_pi_links_stay_in_place(seat):
    home, prefix, instructions = seat
    codex = write(home / ".codex/config.toml", 'model = "keep"\n')
    hooks = write(home / ".codex/hooks.json", '{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"custom"}]}]}}')
    pi_extensions = home / ".pi/agent/extensions"
    pi_extensions.mkdir(parents=True)
    for name in parity.PI_EXTENSIONS:
        (pi_extensions / name).symlink_to(ROOT / "pi-extensions" / name)
    pi = write(home / ".pi/agent/settings.json", '{"defaultModel":"keep"}')
    parity.provision(ROOT, home, prefix, instructions, [], apply=True)
    assert codex.read_text() == 'model = "keep"\n'
    parsed = json.loads(hooks.read_text())["hooks"]
    assert parsed["Stop"][0]["hooks"][0]["command"] == "custom"
    assert "secret_read_gate.py" in json.dumps(parsed["PreToolUse"])
    assert pi.read_text() == '{"defaultModel":"keep"}'


def test_installer_updates_only_the_configured_pi_home(seat, monkeypatch):
    home, prefix, instructions = seat
    custom = home / "custom-pi"
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(custom))
    default = write(home / ".pi/agent/settings.json", '{"defaultModel":"untouched"}')

    parity.provision(ROOT, home, prefix, instructions, [], apply=True)

    assert default.read_text() == '{"defaultModel":"untouched"}'
    assert set(json.loads((custom / "settings.json").read_text())["extensions"]) == {
        str(ROOT / f"pi-extensions/{name}/index.mjs") for name in parity.PI_EXTENSIONS
    }


def test_known_archive_gate_matcher_expands_without_changing_other_hooks(seat):
    home, prefix, instructions = seat
    legacy = "Bash|mcp__.*send_agent_prompt"
    custom = {"type": "command", "command": "local-pre-tool-audit"}
    gate = {"type": "command", "command": 'python3 "$HOME/.claude/hooks/archived_send_gate.py"'}
    claude = write(home / ".claude/settings.json", json.dumps({
        "hooks": {"PreToolUse": [{"matcher": legacy, "hooks": [custom, gate]}]},
    }))
    original = claude.read_bytes()
    preview = parity.provision(ROOT, home, prefix, instructions, [])
    assert str(claude) in preview["settings"]
    assert claude.read_bytes() == original
    parity.provision(ROOT, home, prefix, instructions, [], apply=True)
    groups = json.loads(claude.read_text())["hooks"]["PreToolUse"]
    assert {"matcher": legacy, "hooks": [custom]} in groups
    expanded = next(group for group in groups if "mcp__paseo__cancel_agent" in group["matcher"])
    assert any("archived_send_gate.py" in hook["command"] for hook in expanded["hooks"])
    assert not parity.provision(ROOT, home, prefix, instructions, [], apply=True)["changed"]


def test_installer_leaves_disabled_claude_hooks_disabled(seat):
    home, prefix, instructions = seat
    settings = write(home / ".claude/settings.json", '{"disableAllHooks": true}')
    original = settings.read_bytes()
    with pytest.raises(parity.ParityInstallError, match="Claude hooks are disabled"):
        parity.provision(ROOT, home, prefix, instructions, [], apply=True)
    assert settings.read_bytes() == original
    assert not prefix.exists() and not (home / "AGENTS.md").exists()


def test_existing_entry_blocks_provisioning_before_changes(seat):
    home, prefix, instructions = seat
    existing = write(home / ".claude-accounts/pro/settings.json", '{"model":"different"}')
    with pytest.raises(parity.ParityInstallError, match="existing Claude account entry"):
        parity.provision(ROOT, home, prefix, instructions, ["pro"], apply=True)
    assert existing.read_text() == '{"model":"different"}'
    assert not prefix.exists() and not (home / ".claude").exists() and not (home / "AGENTS.md").exists()


def test_gnu_alias_checks_native_binary_and_refuses_bsd(tmp_path, monkeypatch):
    native = str(tmp_path / "sed")
    monkeypatch.setattr(parity.shutil, "which", lambda name: native if name == "sed" else None)
    monkeypatch.setattr(parity.subprocess, "run", lambda argv, **kw: CompletedProcess(argv, 0, "sed (GNU sed) 4.9\n", ""))
    assert parity._gnu_tool("gsed", "sed", "GNU sed") == Path(native)
    monkeypatch.setattr(parity.subprocess, "run", lambda argv, **kw: CompletedProcess(argv, 1, "", "illegal option"))
    with pytest.raises(parity.ParityInstallError, match="GNU sed is missing"):
        parity._gnu_tool("gsed", "sed", "GNU sed")
