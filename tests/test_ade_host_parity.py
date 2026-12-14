import json
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
import ade_host_parity as parity


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def link(path, target):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)


def hook_config(names):
    return {"hooks": {"PostToolUse": [{"hooks": [
        {"type": "command", "command": f'python3 "$HOME/.claude/hooks/{name}"'}
        for name in names
    ]}]}}


def test_parity_checks_shared_sources_and_client_registrations(tmp_path, monkeypatch):
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    monkeypatch.delenv("PI_CODING_AGENT_DIR", raising=False)
    source = write(parity.instructions_path(home), "# Home rules\n")
    for rel in ("AGENTS.md", "CLAUDE.md", ".claude/CLAUDE.md"):
        link(home / rel, source)
    names = ("archived_send_gate.py", "adversary_marker_gate.py", "secret_read_gate.py")
    for name in names:
        hook = write(repo / "claude/hooks" / name, "# hook")
        link(home / ".claude/hooks" / name, hook)
    agent = write(repo / "claude/agents/adversary.md", "# Adversary")
    link(home / ".claude/agents/adversary.md", agent)
    claude_hooks = hook_config(names)
    codex_hooks = {"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{
        "type": "command", "command": f"python3 {home}/.claude/hooks/secret_read_gate.py",
    }]}]}}
    monkeypatch.setattr(parity.installer, "_selected_claude_hooks", lambda *_: claude_hooks["hooks"])
    monkeypatch.setattr(parity.installer, "_codex_groups", lambda *_: codex_hooks["hooks"])
    claude_settings = write(home / ".claude/settings.json", json.dumps(claude_hooks))
    write(home / ".codex/AGENTS.md", "# Codex instructions")
    write(home / ".codex/hooks.json", json.dumps(codex_hooks))
    pi_paths = []
    for name in parity.PI_EXTENSIONS:
        pi_paths.append(str(write(repo / "pi-extensions" / name / "index.mjs", "// extension").parent))
    write(home / ".pi/agent/settings.json", json.dumps({"extensions": pi_paths}))
    monkeypatch.setattr(parity.shutil, "which", lambda name, **kwargs: "/bin/" + name)
    monkeypatch.setattr(parity.subprocess, "run", lambda *a, **kw:
                        subprocess.CompletedProcess(a[0], 0, "gsed (GNU sed) 4.9", ""))
    report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert report["ok"]
    gate = home / ".claude/hooks/secret_read_gate.py"
    gate.unlink()
    assert parity.check("srv_target", ["codex"], home=home, repo=repo)["missing"] == [
        "codex:hook-file:secret_read_gate.py",
    ]
    link(gate, repo / "claude/hooks/secret_read_gate.py")
    claude_settings.write_text(json.dumps(claude_hooks | {"disableAllHooks": True}))
    disabled = parity.check("srv_target", ["claude"], home=home, repo=repo)
    assert "claude:hook-registrations" in disabled["missing"]
    # The names appearing on Stop commands do not install the required hooks.
    claude_settings.write_text(json.dumps({"hooks": {"Stop": [{"hooks": [
        {"type": "command", "command": f'echo "$HOME/.claude/hooks/{name}"'}
        for name in names
    ]}]}}))
    config = write(home / ".codex/config.toml", "[features]\nhooks = false\n")
    stale = parity.check("srv_target", ["claude", "codex"], home=home, repo=repo)
    assert {"claude:hook-registrations", "codex:hook-registrations"} <= set(stale["missing"])
    claude_settings.write_text(json.dumps(claude_hooks))
    config.unlink()
    named = home / ".claude-accounts/pro"
    link(named / "CLAUDE.md", source)
    link(named / "settings.json", home / ".claude/settings.json")
    link(named / "agents", home / ".claude/agents")
    assert parity.check("srv_target", ["claude"], home=home, repo=repo, claude_dirs=[named])["ok"]
    (home / ".claude/hooks/adversary_marker_gate.py").unlink()
    report = parity.check("srv_target", ["claude"], home=home, repo=repo, claude_dirs=[named])
    assert report["missing"] == ["claude:hook-file:adversary_marker_gate.py"]
    linked = home / ".claude/hooks/archived_send_gate.py"
    linked.unlink()
    linked.write_text("# stale local hook")
    named = home / ".claude-accounts/missing"
    report = parity.check("srv_target", ["claude"], home=home, repo=repo, claude_dirs=[named])
    assert not report["ok"]
    assert "claude:hook-file:archived_send_gate.py" in report["missing"]
    assert "missing:instructions" in report["missing"]
    assert "missing:hook-registrations" in report["missing"]
    assert not any(str(home) in finding for finding in report["missing"])


def test_pi_checks_the_configured_agent_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    configured = home / "custom-pi"
    for name in parity.PI_EXTENSIONS:
        source = write(repo / "pi-extensions" / name / "index.mjs", "// extension")
        link(configured / "extensions" / name / "index.mjs", source)
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(configured))

    report = parity.check("srv_target", ["pi"], home=home, repo=repo)
    assert not any(finding.startswith("pi:") for finding in report["missing"])
    explicit = parity.check("srv_target", ["pi"], home=home, repo=repo, pi_home=home / ".pi/agent")
    assert {f"pi:extension:{name}" for name in parity.PI_EXTENSIONS} <= set(explicit["missing"])


def test_matches_bound_recent_report():
    report = {"schema": 1, "server_id": "srv_target", "observed_at": 100, "ok": True, "missing": [],
              "providers": ["claude", "codex"]}
    assert parity.validate_report(report, "srv_target", ["claude"], clock=lambda: 100) is None
    assert parity.validate_report(None, "srv_target", ["claude"], clock=lambda: 100)
    assert parity.validate_report(report, "srv_other", ["claude"], clock=lambda: 100)
    assert parity.validate_report(report, "srv_target", ["pi"], clock=lambda: 100)
    assert parity.validate_report(report, "srv_target", ["claude"], clock=lambda: 1300)
    assert parity.validate_report(report, "srv_target", ["claude"], clock=lambda: 10)
    assert parity.validate_report(report | {"ok": False}, "srv_target", ["claude"], clock=lambda: 100)


def test_destination_probe_refuses_wrong_server(monkeypatch):
    def wrong(argv, *, env, **kwargs):
        assert argv == ["paseo", "status", "--json"]
        assert "PASEO_HOST" not in env
        return subprocess.CompletedProcess(argv, 0, '{"serverId":"srv_wrong"}', "")

    monkeypatch.setenv("PASEO_HOST", "remote.example")
    monkeypatch.setattr(parity.subprocess, "run", wrong)
    with pytest.raises(ValueError, match="does not match"):
        parity.check_destination("srv_right", ["claude"])
