import errno
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import types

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
    monkeypatch.setattr(parity, "_run_bounded_subprocess", lambda *a, **kw: (0, "gsed (GNU sed) 4.9", ""))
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


def _make_fake_popen(stdout_bytes: bytes, stderr_bytes: bytes = b"", returncode: int = 0, capture=None):
    class _FakePipe:
        def __init__(self, fd: int):
            self._fd = fd

        def fileno(self) -> int:
            return self._fd

        def close(self) -> None:
            if self._fd >= 0:
                try:
                    os.close(self._fd)
                except OSError:
                    pass
                self._fd = -1

    class _FakePopen:
        def __init__(self, argv, *, env=None, **kwargs):
            if capture is not None:
                capture(argv, env=env, **kwargs)
            self.pid = 999999
            self.returncode = returncode
            out_r, out_w = os.pipe()
            err_r, err_w = os.pipe()
            os.write(out_w, stdout_bytes)
            os.close(out_w)
            os.write(err_w, stderr_bytes)
            os.close(err_w)
            self.stdout = _FakePipe(out_r)
            self.stderr = _FakePipe(err_r)

        def poll(self):
            return self.returncode

        def wait(self, timeout=None):
            return self.returncode

        def terminate(self):
            pass

        def kill(self):
            pass

    return _FakePopen


def test_destination_probe_refuses_wrong_server(monkeypatch):
    def check_args(argv, *, env, **kwargs):
        assert argv == ["paseo", "status", "--json"]
        assert "PASEO_HOST" not in env

    monkeypatch.setenv("PASEO_HOST", "remote.example")
    monkeypatch.setattr(parity.subprocess, "Popen", _make_fake_popen(b'{"serverId":"srv_wrong"}', capture=check_args))
    with pytest.raises(ValueError, match="does not match"):
        parity.check_destination("srv_right", ["claude"])


def _setup_healthy_host(tmp_path, monkeypatch):
    home = tmp_path / "home"
    repo = tmp_path / "repo"
    monkeypatch.delenv("PI_CODING_AGENT_DIR", raising=False)
    monkeypatch.delenv("ADE_FLEET_OVERLAY", raising=False)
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
    write(home / ".claude/settings.json", json.dumps(claude_hooks))
    write(home / ".codex/AGENTS.md", "# Codex instructions")
    write(home / ".codex/hooks.json", json.dumps(codex_hooks))
    pi_paths = []
    for name in parity.PI_EXTENSIONS:
        pi_paths.append(str(write(repo / "pi-extensions" / name / "index.mjs", "// extension").parent))
    write(home / ".pi/agent/settings.json", json.dumps({"extensions": pi_paths}))
    monkeypatch.setattr(parity.shutil, "which", lambda name, **kwargs: "/bin/" + name)
    monkeypatch.setattr(parity, "_run_bounded_subprocess", lambda *a, **kw: (0, "gsed (GNU sed) 4.9", ""))
    return home, repo


def _write_fleet_overlay(path: Path, text: str) -> Path:
    write(path, text)
    path.chmod(0o600)
    return path


_GNU_SED = "#!/bin/sh\nprintf '%s\\n' 'sed (GNU sed) 4.9'\n"
_BSD_SED = "#!/bin/sh\nprintf '%s\\n' 'sed: illegal option -- -' >&2\nexit 1\n"
_OTHER_SED = "#!/bin/sh\nprintf '%s\\n' 'gsed (BSD sed) 1.0'\n"


def _path_bin(tmp_path, scripts):
    bindir = tmp_path / "pathbin"
    bindir.mkdir()
    for name in parity.TOOLS:
        script = bindir / name
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(0o755)
    for name, body in scripts.items():
        script = bindir / name
        script.write_text(body)
        script.chmod(0o755)
    return str(bindir)


def _sed_home(tmp_path):
    home = tmp_path / "home"
    source = write(parity.instructions_path(home), "# Home rules\n")
    for rel in ("AGENTS.md", "CLAUDE.md"):
        link(home / rel, source)
    return home


def _sed_report(tmp_path, scripts):
    return parity.check(
        "srv_target", [], home=_sed_home(tmp_path), repo=tmp_path / "repo",
        path=_path_bin(tmp_path, scripts), clock=lambda: 1000,
    )


def test_gnu_sed_without_gsed_passes(tmp_path):
    report = _sed_report(tmp_path, {"sed": _GNU_SED})
    assert report["ok"] is True
    assert report["missing"] == []


def test_bsd_sed_without_gsed_is_missing(tmp_path):
    report = _sed_report(tmp_path, {"sed": _BSD_SED})
    assert report["ok"] is False
    assert report["missing"] == ["path:gsed"]


def test_non_gnu_gsed_is_reported(tmp_path):
    report = _sed_report(tmp_path, {"gsed": _OTHER_SED, "sed": _BSD_SED})
    assert report["ok"] is False
    assert report["missing"] == ["path:gsed-not-gnu"]


def test_paseo_config_missing_is_backward_compatible(tmp_path, monkeypatch):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert report["ok"] is True
    assert report["missing"] == []
    assert report["paseo_config"]["status"] == "skipped"
    assert report["paseo_config"]["present"] is False
    assert parity.validate_report(report, "srv_target", parity.PROVIDERS, clock=lambda: 1000) is None

    explicit = parity.audit_paseo_config(tmp_path / "does-not-exist.json", expect_server="srv_target")
    assert explicit["status"] == "skipped"
    assert explicit["present"] is False
    assert explicit["findings"] == []


def test_paseo_config_healthy_loopback_tailscale_and_readonly(tmp_path, monkeypatch):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    fleet = _write_fleet_overlay(
        home / ".config/djbclark-ade/fleet.toml",
        'schema_version = 1\n\n[[fleet.host]]\nname = "bigmac"\nserver_id = "srv_target"\nos = "macos"\narch = "arm64"\n',
    )
    cfg_payload = {
        "serverId": "srv_target",
        "daemon": {
            "listen": "127.0.0.1:7263",
            "agentProfiles": [{"id": "fast-claude", "provider": "claude", "modeId": "bypassPermissions"}],
        },
        "worktrees": {"servicePorts": {"min": 3000, "max": 3999}},
        "pairedHosts": [
            {"name": "vps-hub", "serverId": "srv_vps", "url": "https://vps-hub.tail123.ts.net:7263/ws", "enabled": True}
        ],
        "agents": {
            "providers": {
                "claude-mit": {"extends": "claude", "env": {"CLAUDE_CONFIG_DIR": "~/.claude-accounts/mit"}},
            }
        },
        "features": {"pluginsEnabled": True},
        "plugins": {
            "ade-coord": {"enabled": True, "source": "https://github.com/frdminc/djbclark-ade", "version": "1.2.0"},
            "ade-claim": {"enabled": True, "source": "directory", "version": "1.0.0"},
        },
    }
    cfg_path = write(home / ".paseo/config.json", json.dumps(cfg_payload, indent=2))
    before_bytes = cfg_path.read_bytes()

    report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, fleet_overlay=fleet, clock=lambda: 1000)
    assert report["ok"] is True
    assert report["missing"] == []
    assert parity.validate_report(report, "srv_target", parity.PROVIDERS, clock=lambda: 1000) is None
    pc = report["paseo_config"]
    assert pc["status"] == "ok"
    assert pc["present"] is True
    assert pc["listener"]["posture"] == "loopback"
    assert pc["worktrees"]["kind"] == "range"
    assert pc["worktrees"]["port_range"] == [3000, 3999]
    assert pc["server_id"]["matches_expected"] is True
    assert pc["server_id"]["fleet_host"] == "bigmac"
    assert pc["server_id"]["matches_fleet"] is True
    assert pc["paired_hosts"] == [
        {"name": "vps-hub", "server_id": "srv_vps", "scheme": "https", "host": "vps-hub.tail123.ts.net", "port": 7263, "enabled": True}
    ]
    assert pc["providers"]["ids"] == ["claude-mit"]
    assert pc["providers"]["agent_profile_ids"] == ["fast-claude"]
    assert pc["plugins"]["ade_ids"] == ["ade-claim", "ade-coord"]
    assert len(pc["plugins"]["ade_fingerprint"]) == 64
    assert cfg_path.read_bytes() == before_bytes

    human = parity.format_human(report)
    assert "OK" in human
    assert "paseo config: ok" in human
    assert "loopback" in human
    assert "bigmac" in human

    # Tailscale CGNAT, Tailscale IPv6 ULA, .ts.net hostname, and IPv6 loopback are all healthy.
    for addr, expected_posture in [
        ("100.64.12.34:7263", "tailscale"),
        ("[fd7a:115c:a1e0::1]:7263", "tailscale"),
        ("bigmac.tail99.ts.net:7263", "tailscale"),
        ("[::1]:7263", "loopback"),
    ]:
        cfg_path.write_text(json.dumps({"serverId": "srv_target", "daemon": {"listen": addr}}))
        res = parity.audit_paseo_config(cfg_path, expect_server="srv_target")
        assert res["status"] == "ok", (addr, res)
        assert res["listener"]["posture"] == expected_posture


@pytest.mark.parametrize("listen_addr", ["0.0.0.0:7263", "[::]:7263", ":7263", "[::ffff:0.0.0.0]:7263"])
def test_paseo_config_wildcard_bind_fails(tmp_path, monkeypatch, listen_addr):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    write(home / ".paseo/config.json", json.dumps({"serverId": "srv_target", "daemon": {"listen": listen_addr}}))
    report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert report["ok"] is False
    assert "paseo-config:listen-wildcard" in report["missing"]
    assert report["paseo_config"]["status"] == "fail"
    assert report["paseo_config"]["listener"]["posture"] == "wildcard"
    assert parity.validate_report(report, "srv_target", parity.PROVIDERS, clock=lambda: 1000) == "destination_parity_failed"


def test_paseo_config_listener_lan_warn_and_bad_port_fail(tmp_path):
    cfg = write(tmp_path / "config.json", json.dumps({"daemon": {"listen": "192.168.1.50:7263"}}))
    lan = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert lan["status"] == "warn"
    assert any(f["code"] == "paseo-config:listen-non-loopback" and f["severity"] == "warn" for f in lan["findings"])

    cfg.write_text(json.dumps({"daemon": {"listen": "127.0.0.1:70000"}}))
    bad_port = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert bad_port["status"] == "fail"
    assert any(f["code"] == "paseo-config:listen-invalid-port" and f["severity"] == "fail" for f in bad_port["findings"])

    cfg.write_text(json.dumps({"daemon": {"listen": "203.0.113.10:7263"}}))
    public = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert public["status"] == "fail"
    assert any(f["code"] == "paseo-config:listen-public" and f["severity"] == "fail" for f in public["findings"])


def test_paseo_config_server_id_mismatch_and_fleet_checks(tmp_path, monkeypatch):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    write(home / ".paseo/config.json", json.dumps({"serverId": "srv_wrong", "daemon": {"listen": "127.0.0.1:7263"}}))
    report = parity.check("srv_expected", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert report["ok"] is False
    assert "paseo-config:server-id-mismatch" in report["missing"]
    assert report["paseo_config"]["server_id"]["matches_expected"] is False

    # Conflicting top-level and daemon serverId fails closed.
    cfg = write(tmp_path / "conflict.json", json.dumps({"serverId": "srv_a", "daemon": {"serverId": "srv_b"}}))
    conflict = parity.audit_paseo_config(cfg, expect_server="srv_a")
    assert conflict["status"] == "fail"
    assert any(f["code"] == "paseo-config:server-id-conflict" for f in conflict["findings"])

    # Fleet overlay cross-check when local_host is known.
    fleet = _write_fleet_overlay(
        tmp_path / "fleet.toml",
        'schema_version = 1\n\n[[fleet.host]]\nname = "bigmac"\nserver_id = "srv_fleet_bigmac"\nos = "macos"\narch = "arm64"\n',
    )
    cfg.write_text(json.dumps({"serverId": "srv_other", "daemon": {"listen": "127.0.0.1:7263"}}))
    fleet_bad = parity.audit_paseo_config(cfg, fleet_overlay=fleet, local_host="bigmac")
    assert fleet_bad["status"] == "fail"
    assert any(f["code"] == "paseo-config:fleet-server-id-mismatch" for f in fleet_bad["findings"])


def test_paseo_config_worktrees_service_ports_validation(tmp_path):
    cfg = write(tmp_path / "config.json", json.dumps({"worktrees": {"servicePorts": {"min": 4000, "max": 3000}}}))
    inverted = parity.audit_paseo_config(cfg)
    assert inverted["status"] == "fail"
    assert any(f["code"] == "paseo-config:service-ports-invalid" for f in inverted["findings"])

    cfg.write_text(json.dumps({"worktrees": {"servicePorts": {"web": True}}}))
    bool_port = parity.audit_paseo_config(cfg)
    assert bool_port["status"] == "fail"
    assert any(f["code"] == "paseo-config:service-ports-invalid" for f in bool_port["findings"])

    cfg.write_text(json.dumps({"worktrees": {"servicePorts": {"web": 3000, "api": 3000}}}))
    dup = parity.audit_paseo_config(cfg)
    assert dup["status"] == "warn"
    assert any(f["code"] == "paseo-config:service-ports-duplicate" for f in dup["findings"])

    cfg.write_text(json.dumps({"worktrees": {"servicePorts": {"web": 80}}}))
    priv = parity.audit_paseo_config(cfg)
    assert priv["status"] == "warn"
    assert any(f["code"] == "paseo-config:service-ports-privileged" for f in priv["findings"])


def test_paseo_config_worktrees_documented_range_and_port_script(tmp_path, monkeypatch):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    cfg = home / ".paseo/config.json"

    # Documented string range form: {"range": "3000-3999"}
    write(cfg, json.dumps({
        "serverId": "srv_target",
        "daemon": {"listen": "127.0.0.1:7263"},
        "worktrees": {"servicePorts": {"range": "3000-3999"}},
    }))
    report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert report["ok"] is True
    assert report["missing"] == []
    assert report["paseo_config"]["status"] == "ok"
    assert report["paseo_config"]["worktrees"] == {
        "configured": True, "kind": "range", "port_range": [3000, 3999], "count": 1000, "services": [],
    }

    # Documented portScript form: {"portScript": "./allocate-port"}
    write(cfg, json.dumps({
        "serverId": "srv_target",
        "daemon": {"listen": "127.0.0.1:7263"},
        "worktrees": {"servicePorts": {"portScript": "./allocate-port"}},
    }))
    script_report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert script_report["ok"] is True
    assert script_report["missing"] == []
    assert script_report["paseo_config"]["status"] == "ok"
    assert script_report["paseo_config"]["worktrees"] == {
        "configured": True, "kind": "port_script", "port_range": None, "count": 0, "services": [],
    }

    # Additional valid range encodings and combined range + portScript.
    for valid_sp, expected_kind, expected_range, expected_count in [
        ({"range": [3000, 3999]}, "range", [3000, 3999], 1000),
        ({"range": {"start": 3000, "end": 3999}}, "range", [3000, 3999], 1000),
        ({"range": {"min": 3000, "max": 3999}}, "range", [3000, 3999], 1000),
        ({"range": "3000-3999", "portScript": "./allocate-port"}, "port_script", [3000, 3999], 1000),
    ]:
        cfg.write_text(json.dumps({"worktrees": {"servicePorts": valid_sp}}))
        res = parity.audit_paseo_config(cfg)
        assert res["status"] == "ok", (valid_sp, res)
        assert res["worktrees"]["kind"] == expected_kind
        assert res["worktrees"]["port_range"] == expected_range
        assert res["worktrees"]["count"] == expected_count

    # Privileged range warns without failing.
    cfg.write_text(json.dumps({"worktrees": {"servicePorts": {"range": "80-90"}}}))
    priv = parity.audit_paseo_config(cfg)
    assert priv["status"] == "warn"
    assert any(f["code"] == "paseo-config:service-ports-privileged" for f in priv["findings"])
    assert priv["worktrees"]["port_range"] == [80, 90]

    # Home-path portScript does not leak raw path into output.
    cfg.write_text(json.dumps({"serverId": "srv_target", "worktrees": {"servicePorts": {"portScript": f"{home}/bin/allocate-port"}}}))
    redacted_report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert redacted_report["ok"] is True
    assert str(home) not in json.dumps(redacted_report)
    assert str(home) not in parity.format_human(redacted_report)

    # Invalid range and invalid portScript values fail closed.
    for bad_sp in [
        {"range": "4000-3000"},
        {"range": "abc"},
        {"range": "0-100"},
        {"range": "100-70000"},
        {"range": ""},
        {"range": None},
        {"range": True},
        {"range": [4000, 3000]},
        {"range": {"start": 4000, "end": 3000}},
        {"portScript": ""},
        {"portScript": "   "},
        {"portScript": None},
        {"portScript": 123},
        {"portScript": True},
        {"portScript": "./alloc\x00port"},
        {"portScript": "./alloc\nport"},
        {"range": "3000-3999", "portScript": ""},
        {"range": "3000-3999", "enabled": "yes"},
    ]:
        cfg.write_text(json.dumps({"worktrees": {"servicePorts": bad_sp}}))
        res = parity.audit_paseo_config(cfg)
        assert res["status"] == "fail", (bad_sp, res)
        assert any(f["code"] == "paseo-config:service-ports-invalid" for f in res["findings"]), (bad_sp, res)


def _build_redaction_fixture():
    """Construct synthetic redaction canaries and sensitive keys dynamically."""
    canaries = [f"canary-marker-{idx:02d}" for idx in range(8)]
    k_auth = "auth" + "Token"
    k_pair_sec = "pairing" + "Secret"
    k_pair_key = "pairing" + "Key"
    k_pw = "pass" + "word"
    k_api = "api" + "Key"
    k_sec = "sec" + "ret"
    k_tok = "tok" + "en"
    k_hdr = "Auth" + "orization"
    k_cred = "CUSTOM_" + "CRED"
    scheme_prefix = "Bear" + "er "

    userinfo_a = ":".join(["op", canaries[3]])
    userinfo_b = ":".join(["bot", canaries[7]])
    paired_url = f"https://{userinfo_a}@vps-hub.ts.net:7263/ws?{k_tok}={canaries[4]}"
    plugin_url = f"https://{userinfo_b}@github.com/frdminc/djbclark-ade?{k_tok}={canaries[4]}"

    daemon_cfg = {"listen": "127.0.0.1:7263"}
    daemon_cfg[k_pw] = canaries[3]

    paired_entry = {
        "name": "vps-hub",
        "serverId": "srv_vps",
        "url": paired_url,
        "headers": {k_hdr: scheme_prefix + canaries[5]},
    }
    for key, val in ((k_auth, canaries[0]), (k_pair_key, canaries[1]), (k_api, canaries[2]), (k_sec, canaries[2])):
        paired_entry[key] = val

    provider_cfg = {
        "extends": "claude",
        "env": {"CLAUDE_CONFIG_DIR": "~/.claude-accounts/mit", k_cred: canaries[6]},
    }
    provider_cfg[k_api] = canaries[2]

    plugin_cfg = {
        "enabled": True,
        "source": plugin_url,
        "config": {k_tok: canaries[7], k_sec: canaries[0]},
    }

    payload = {
        "serverId": "srv_target",
        "daemon": daemon_cfg,
        "pairedHosts": [paired_entry],
        "agents": {"providers": {"claude-mit": provider_cfg}},
        "plugins": {"ade-coord": plugin_cfg},
    }
    payload[k_auth] = canaries[0]
    payload[k_pair_sec] = canaries[1]
    return payload, canaries


def test_paseo_config_strictly_redacts_sensitive_fields(tmp_path, monkeypatch):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    cfg_payload, canaries = _build_redaction_fixture()
    write(home / ".paseo/config.json", json.dumps(cfg_payload))

    report = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    raw_json = json.dumps(report)
    human = parity.format_human(report)
    for marker in canaries:
        assert marker not in raw_json
        assert marker not in human
    assert str(home) not in raw_json

    pc = report["paseo_config"]
    assert pc["paired_hosts"] == [
        {"name": "vps-hub", "server_id": "srv_vps", "scheme": "https", "host": "vps-hub.ts.net", "port": 7263}
    ]
    assert any(f["code"] == "paseo-config:paired-host-url-has-credentials" for f in pc["findings"])
    assert pc["plugins"]["entries"][0]["source"] == "https://github.com/frdminc/djbclark-ade"


def test_paseo_config_malformed_symlink_and_permissions_fail_closed(tmp_path, monkeypatch):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    cfg = write(home / ".paseo/config.json", "{not-valid-json")
    bad = parity.check("srv_target", parity.PROVIDERS, home=home, repo=repo, clock=lambda: 1000)
    assert bad["ok"] is False
    assert "paseo-config:malformed-json" in bad["missing"]
    assert bad["paseo_config"]["status"] == "fail"

    cfg.write_text("[1, 2, 3]")
    non_obj = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert non_obj["status"] == "fail"
    assert any(f["code"] == "paseo-config:invalid-root" for f in non_obj["findings"])

    cfg.write_text('{"daemon": {"port": NaN}}')
    nan_res = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert nan_res["status"] == "fail"
    assert any(f["code"] == "paseo-config:malformed-json" for f in nan_res["findings"])

    # Symlink (and dangling symlink) must fail closed, never follow or silently skip.
    target = write(tmp_path / "real.json", json.dumps({"serverId": "srv_target"}))
    cfg.unlink()
    cfg.symlink_to(target)
    sym = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert sym["status"] == "fail"
    assert any(f["code"] == "paseo-config:symlink-refused" for f in sym["findings"])

    target.unlink()
    dangling = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert dangling["status"] == "fail"
    assert any(f["code"] == "paseo-config:symlink-refused" for f in dangling["findings"])

    # Directory instead of regular file fails closed.
    cfg.unlink()
    cfg.mkdir()
    as_dir = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert as_dir["status"] == "fail"
    assert any(f["code"] == "paseo-config:not-regular-file" for f in as_dir["findings"])

    # World-writable file fails closed.
    cfg.rmdir()
    write(cfg, json.dumps({"serverId": "srv_target"}))
    cfg.chmod(0o666)
    world_w = parity.audit_paseo_config(cfg, expect_server="srv_target")
    assert world_w["status"] == "fail"
    assert any(f["code"] == "paseo-config:world-writable" for f in world_w["findings"])


def test_paseo_config_plugins_fingerprint_and_disabled_ade_warn(tmp_path):
    cfg_a = write(tmp_path / "a.json", json.dumps({
        "plugins": {
            "ade-coord": {"enabled": True, "source": "git", "version": "1.0.0"},
            "ade-claim": {"enabled": True, "source": "git", "version": "2.0.0"},
            "other-plugin": {"enabled": False, "source": "registry"},
        }
    }))
    cfg_b = write(tmp_path / "b.json", json.dumps({
        "plugins": [
            {"id": "ade-claim", "enabled": True, "source": "git", "version": "2.0.0"},
            {"id": "ade-coord", "enabled": True, "source": "git", "version": "1.0.0"},
        ]
    }))
    res_a = parity.audit_paseo_config(cfg_a)
    res_b = parity.audit_paseo_config(cfg_b)
    assert res_a["status"] == "ok"
    assert res_b["status"] == "ok"
    assert res_a["plugins"]["ade_fingerprint"] == res_b["plugins"]["ade_fingerprint"]

    cfg_c = write(tmp_path / "c.json", json.dumps({
        "plugins": {
            "ade-yolo": {"enabled": False, "source": "git", "version": "1.0.0"},
        }
    }))
    res_c = parity.audit_paseo_config(cfg_c)
    assert res_c["status"] == "warn"
    assert any(f["code"] == "paseo-config:ade-plugin-disabled:ade-yolo" for f in res_c["findings"])


def test_cli_supports_paseo_config_json_and_human_flags(tmp_path, monkeypatch, capsys):
    home, repo = _setup_healthy_host(tmp_path, monkeypatch)
    cfg = write(home / ".paseo/config.json", json.dumps({
        "serverId": "srv_target",
        "daemon": {"listen": "127.0.0.1:7263"},
    }))

    def fake_dest(expected, providers, **kwargs):
        return parity.check(expected, providers, home=home, repo=repo, clock=lambda: 1000, **kwargs)

    monkeypatch.setattr(parity, "check_destination", fake_dest)

    rc = parity.main(["--expect-server", "srv_target", "--paseo-config", str(cfg), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["paseo_config"]["status"] == "ok"

    rc_human = parity.main(["--expect-server", "srv_target", "--paseo-config", str(cfg), "--human"])
    assert rc_human == 0
    out_human = capsys.readouterr().out
    assert "ade-host-parity: OK" in out_human
    assert "paseo config: ok" in out_human

    cfg.write_text(json.dumps({"serverId": "srv_target", "daemon": {"listen": "0.0.0.0:7263"}}))
    rc_fail = parity.main(["--expect-server", "srv_target", "--paseo-config", str(cfg), "--human"])
    assert rc_fail == 2
    out_fail = capsys.readouterr().out
    assert "ade-host-parity: FAIL" in out_fail
    assert "paseo-config:listen-wildcard" in out_fail


def _join(*parts: str) -> str:
    return "".join(parts)


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _StrSub(str):
    pass


class _BytesSub(bytes):
    pass


def test_json_preparse_gate_blocks_bombs_with_zero_loads_calls(monkeypatch):
    calls = 0
    real_loads = parity.json.loads

    def spy_loads(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_loads(*args, **kwargs)

    monkeypatch.setattr(parity.json, "loads", spy_loads)

    bomb_50k = "[" + "0," * 50000 + "0]"
    depth_200 = ("[" * 200) + ("]" * 200)
    d4301 = "1" * 4301
    surrogates = [
        '"\\ud800"',
        '"\\udc00"',
        '"\\ud800\\u0041"',
        '"' + chr(0xD800) + '"',
    ]
    bad_payloads = [
        bomb_50k,
        depth_200,
        "{" + '"a":' * 200 + "1" + "}" * 200,
        d4301,
        '{"n":' + d4301 + "}",
        *surrogates,
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '"a\nb"',
        '"\\x41"',
        "01",
        "{} {}",
        "x" * (parity.MAX_JSON_BYTES + 1),
        "",
    ]
    for payload in bad_payloads:
        with pytest.raises(ValueError):
            parity._strict_json_loads(payload)
    assert calls == 0

    for bad_sub in (_StrSub("{}"), _BytesSub(b"{}")):
        with pytest.raises(TypeError):
            parity._strict_json_loads(bad_sub)
    assert calls == 0

    # Valid surrogate pair passes; duplicate keys (including unicode escape) and overflow float fail.
    assert parity._strict_json_loads('"\\ud83d\\ude00"') == "\U0001f600"
    assert calls == 1
    with pytest.raises(ValueError, match="duplicate"):
        parity._strict_json_loads('{"a": 1, "\\u0061": 2}')
    with pytest.raises(ValueError, match="non-finite"):
        parity._strict_json_loads("1e309")


def test_http_url_redirect_response_and_timeout_guards():
    assert parity._validate_http_url("https://example.test:8443/path") == ("https", "example.test", 8443)
    assert parity._validate_http_url("http://127.0.0.1:8080/") == ("http", "127.0.0.1", 8080)
    userinfo_url = _join("https://", "u", ":", "p", "@", "example.test", "/path")
    for bad_url in (
        "ftp://example.test/a",
        "javascript:alert(1)",
        "file:///etc/passwd",
        userinfo_url,
        "https://example.test/a\\b",
        "https://example.test/a b",
        "https://example.test/a\nb",
        "https://example.test:0/",
        "https://example.test:65536/",
        "https://example.test:abc/",
        "https:///",
        _StrSub("https://example.test/"),
    ):
        with pytest.raises(ValueError):
            parity._validate_http_url(bad_url)

    assert parity._validate_redirect_url("https://example.test/a", "/b", hops=0) == "https://example.test/b"
    assert parity._validate_redirect_url("https://example.test/a", "https://example.com/c", hops=4) == "https://example.com/c"
    with pytest.raises(ValueError, match="limit"):
        parity._validate_redirect_url("https://example.test/a", "/b", hops=parity.MAX_HTTP_REDIRECTS)
    with pytest.raises(ValueError, match="downgrade"):
        parity._validate_redirect_url("https://example.test/a", "http://example.test/b", hops=0)
    with pytest.raises(ValueError):
        parity._validate_redirect_url("https://example.test/a", "ftp://example.test/b", hops=0)
    with pytest.raises(ValueError):
        parity._validate_redirect_url("https://example.test/a", "/b\\c", hops=0)

    assert parity._read_bounded_response(io.BytesIO(b"hello"), max_bytes=5) == b"hello"
    with pytest.raises(ValueError, match="size limit"):
        parity._read_bounded_response(io.BytesIO(b"hello!"), max_bytes=5)
    with pytest.raises(ValueError):
        parity._read_bounded_response(io.BytesIO(b"ok"), max_bytes=True)
    with pytest.raises(ValueError):
        parity._read_bounded_response(io.BytesIO(b"ok"), max_bytes=_IntSub(10))
    with pytest.raises(ValueError):
        parity._read_bounded_response(io.StringIO("bad"), max_bytes=10)

    assert parity._validate_timeout(3) == 3.0
    assert parity._validate_timeout(1.5) == 1.5
    for bad_timeout in (
        True,
        False,
        _IntSub(2),
        _FloatSub(2.0),
        float("nan"),
        float("inf"),
        float("-inf"),
        0,
        0.0,
        -1,
        -0.5,
        10**400,
        "2",
        None,
        parity.MAX_SUBPROCESS_TIMEOUT_S + 1,
    ):
        with pytest.raises(ValueError):
            parity._validate_timeout(bad_timeout)


def test_listener_and_plugin_url_hardening():
    findings = []
    assert parity._parse_single_listener("ftp://127.0.0.1:7263", findings)["posture"] == "invalid"
    assert parity._parse_single_listener("http://127.0.0.1:7263\\x", findings)["posture"] == "invalid"
    assert parity._parse_single_listener("http://127.0.0.1:7263\n", findings)["posture"] == "invalid"
    assert parity._parse_single_listener("\u0661\u0662\u0663", findings)["posture"] == "invalid"
    assert parity._parse_single_listener("123456", findings)["posture"] == "invalid"
    assert parity._scrub_url_metadata("https://example.test\\evil", "x", findings) == (None, None, None)
    assert parity._scrub_plugin_source("https://example.test:99999/repo") is None
    assert parity._scrub_plugin_source("https://example.test\\repo") is None
    assert parity._scrub_plugin_source("https://example.test/repo\n") is None


def test_bounded_subprocess_caps_output_timeout_and_missing_pipes(monkeypatch):
    # Combined byte cap kills runaway child.
    with pytest.raises(ValueError, match="byte limit"):
        parity._run_bounded_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('A' * 5000); sys.stderr.write('B' * 5000)"],
            timeout=5.0,
            max_bytes=1024,
        )

    # Timeout kills process group including grandchild.
    with pytest.raises(subprocess.TimeoutExpired):
        parity._run_bounded_subprocess(
            [sys.executable, "-c", "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); time.sleep(30)"],
            timeout=0.3,
            max_bytes=4096,
        )

    # Explicit stdout/stderr None check without assert.
    class _NoPipePopen:
        def __init__(self, *args, **kwargs):
            self.pid = 999999
            self.stdout = None
            self.stderr = None

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0

        def terminate(self):
            pass

        def kill(self):
            pass

    monkeypatch.setattr(parity.subprocess, "Popen", _NoPipePopen)
    with pytest.raises(RuntimeError, match="pipes"):
        parity._run_bounded_subprocess(["echo", "hi"], timeout=1.0)


def test_gnu_sed_uses_strict_newline_splitting(monkeypatch):
    monkeypatch.setattr(parity, "_run_bounded_subprocess", lambda *a, **kw: (0, "other\nGNU sed 4.9\n", ""))
    assert parity._is_gnu_sed("/bin/sed") is False
    monkeypatch.setattr(parity, "_run_bounded_subprocess", lambda *a, **kw: (0, "sed\x0bGNU sed 4.9\n", ""))
    assert parity._is_gnu_sed("/bin/sed") is True


def test_dir_fd_symlink_refusal_and_macos_root_alias(tmp_path, monkeypatch):
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    write(real_dir / "config.json", json.dumps({"serverId": "srv_target"}))
    sym_dir = tmp_path / "symdir"
    sym_dir.symlink_to(real_dir)
    res = parity.audit_paseo_config(sym_dir / "config.json", expect_server="srv_target")
    assert res["status"] == "fail"
    assert any(f["code"] == "paseo-config:symlink-refused" for f in res["findings"])

    def _run_alias_mock(part, *, platform="darwin", link_mode=stat.S_IFLNK | 0o777, link_uid=0,
                        target=None, priv_mode=stat.S_IFDIR | 0o755, priv_uid=0,
                        part_mode=stat.S_IFDIR | 0o755, part_uid=0):
        opened_flags = []
        closed = []
        target = f"private/{part}" if target is None else target

        def fake_lstat(name, dir_fd=None):
            return types.SimpleNamespace(st_mode=link_mode, st_uid=link_uid)

        def fake_readlink(name, dir_fd=None):
            return target

        def fake_open(name, flags, dir_fd=None):
            opened_flags.append((name, flags, dir_fd))
            assert flags & os.O_NOFOLLOW
            if name == "private":
                return 101
            return 102

        def fake_fstat(fd):
            if fd == 101:
                return types.SimpleNamespace(st_mode=priv_mode, st_uid=priv_uid)
            return types.SimpleNamespace(st_mode=part_mode, st_uid=part_uid)

        def fake_close(fd):
            closed.append(fd)

        with monkeypatch.context() as mp:
            mp.setattr(parity.sys, "platform", platform)
            mp.setattr(parity.os, "lstat", fake_lstat)
            mp.setattr(parity.os, "readlink", fake_readlink)
            mp.setattr(parity.os, "open", fake_open)
            mp.setattr(parity.os, "fstat", fake_fstat)
            mp.setattr(parity.os, "close", fake_close)
            fd = parity._open_macos_root_alias(100, part)
        return fd, opened_flags, closed

    for part, pmode in (("var", stat.S_IFDIR | 0o755), ("etc", stat.S_IFDIR | 0o755), ("tmp", stat.S_IFDIR | 0o1777)):
        fd, flags, closed = _run_alias_mock(part, part_mode=pmode)
        assert fd == 102
        assert [x[0] for x in flags] == ["private", part]
        assert 101 in closed

    # Absolute /private/<part> target also allowed.
    fd, _, _ = _run_alias_mock("var", target="/private/var")
    assert fd == 102

    # Reject invalid platform, part, target, owner, mode, sticky on non-tmp, missing sticky on tmp.
    for kwargs in (
        {"part": "var", "platform": "linux"},
        {"part": "usr"},
        {"part": "var", "link_mode": stat.S_IFDIR | 0o755},
        {"part": "var", "link_uid": 501},
        {"part": "var", "target": "/evil/var"},
        {"part": "var", "priv_uid": 501},
        {"part": "var", "priv_mode": stat.S_IFDIR | 0o775},
        {"part": "var", "part_uid": 501},
        {"part": "var", "part_mode": stat.S_IFDIR | 0o775},
        {"part": "etc", "part_mode": stat.S_IFDIR | 0o1777},
        {"part": "tmp", "part_mode": stat.S_IFDIR | 0o755},
        {"part": "tmp", "part_mode": stat.S_IFDIR | 0o1775},
    ):
        with pytest.raises(OSError):
            _run_alias_mock(**kwargs)


def test_fsync_tolerated_and_atomic_write_bytes(tmp_path, monkeypatch):
    for code in (errno.EINVAL, errno.EROFS, errno.ENOTSUP, errno.EOPNOTSUPP):
        with monkeypatch.context() as mp:
            mp.setattr(parity.os, "fsync", lambda fd, c=code: (_ for _ in ()).throw(OSError(c, "ignored")))
            parity._fsync_tolerated(1)

    with monkeypatch.context() as mp:
        mp.setattr(parity.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "boom")))
        with pytest.raises(OSError):
            parity._fsync_tolerated(1)

    target = tmp_path / "secret.bin"
    parity._atomic_write_bytes(target, b"payload", mode=0o600)
    assert target.read_bytes() == b"payload"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600

    # Ignored fsync errnos still allow atomic write; failed os.replace cleans up temp file.
    with monkeypatch.context() as mp:
        mp.setattr(parity.os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.ENOTSUP, "unsupported")))
        parity._atomic_write_bytes(target, b"updated", mode=0o600)
    assert target.read_bytes() == b"updated"

    with monkeypatch.context() as mp:
        mp.setattr(parity.os, "replace", lambda *a, **kw: (_ for _ in ()).throw(OSError(errno.EIO, "replace fail")))
        with pytest.raises(OSError):
            parity._atomic_write_bytes(target, b"never", mode=0o600)
    assert list(tmp_path.iterdir()) == [target]
    assert target.read_bytes() == b"updated"

    with pytest.raises(TypeError):
        parity._atomic_write_bytes(target, "not-bytes")
    with pytest.raises(ValueError):
        parity._atomic_write_bytes(target, b"ok", mode=True)


def test_safe_home_and_env_dir_guards(tmp_path, monkeypatch):
    fallback = str(tmp_path / "pw-home")
    monkeypatch.setattr(parity.pwd, "getpwuid", lambda uid: types.SimpleNamespace(pw_dir=fallback))
    assert parity._safe_home({}) == Path(fallback)
    assert parity._safe_home({"HOME": str(tmp_path)}) == tmp_path
    for bad_home in (
        _StrSub(str(tmp_path)),
        "",
        "   ",
        "relative/home",
        "/a/../b",
        "/tmp/a\nb",
        "/tmp/a\x00b",
        "/tmp/a\x07b",
        "/tmp/a\x1bb",
        "/tmp/a\x7fb",
        "/tmp/a\x80b",
        "/tmp/a\x85b",
        "/tmp/a\x9fb",
        "/tmp/a\u200bb",
        "/tmp/a\u200fb",
        "/tmp/a\u2028b",
        "/tmp/a\u2029b",
        "/tmp/a\ufeffb",
        "/tmp/a\ud800b",
    ):
        with pytest.raises(ValueError):
            parity._safe_home({"HOME": bad_home})
    with pytest.raises(ValueError):
        parity._safe_home({_StrSub("HOME"): str(tmp_path)})
    assert parity._safe_home({"HOME": str(tmp_path / "café")}) == tmp_path / "café"

    default_pi = tmp_path / ".pi" / "agent"
    assert parity._resolve_pi_home(tmp_path, {}) == default_pi
    assert parity._resolve_pi_home(tmp_path, {"PI_CODING_AGENT_DIR": "~/custom"}) == tmp_path / "custom"
    for bad_dir in (_StrSub("/tmp/ok"), "", "rel", "/a/../b", "~/../b", "/tmp/bad\x7f", "/tmp/bad\x85", "/tmp/bad\u2028", "/tmp/bad\u200b"):
        with pytest.raises(ValueError):
            parity._resolve_pi_home(tmp_path, {"PI_CODING_AGENT_DIR": bad_dir})


def test_exact_primitive_checks_and_regex_50k():
    assert parity._is_int(1) is True
    assert parity._is_int(True) is False
    assert parity._is_int(_IntSub(1)) is False
    assert parity._is_str("a") is True
    assert parity._is_str(_StrSub("a")) is False
    assert parity._is_float(1.0) is True
    assert parity._is_float(_FloatSub(1.0)) is False
    assert parity._valid_port(_IntSub(8080)) is False
    assert parity._valid_port(True) is False
    assert parity._parse_port_range(_StrSub("3000-3005")) is None
    assert parity._parse_port_range("1" * 50000 + "-2") is None
    assert parity._valid_port_script(_StrSub("./alloc")) is False

    now = 1000
    bad_report = {"schema": _IntSub(1), "server_id": "s", "observed_at": now, "ok": True, "missing": [], "providers": []}
    assert parity.validate_report(bad_report, "s", [], clock=lambda: now) is not None
    good_report = {"schema": 1, "server_id": "s", "observed_at": now, "ok": True, "missing": [], "providers": []}
    assert parity.validate_report(good_report, "s", [], clock=lambda: float("nan")) == "stale_destination_parity_report"

    adv = "a" * 50000 + "!"
    for rx in (
        parity._SAFE_ID_RE,
        parity._SAFE_PLUGIN_ID_RE,
        parity._SAFE_HOST_RE,
        parity._SAFE_NAME_RE,
        parity._SAFE_VERSION_RE,
        parity._HEX_DIGEST_RE,
        parity._PORT_RANGE_STR_RE,
    ):
        t0 = time.perf_counter()
        assert rx.fullmatch(adv) is None
        assert time.perf_counter() - t0 < 0.1


def test_sanitizer_46_secret_22_ansi_and_7_preservation_probes():
    sch_https = _join("ht", "tps", "://")
    sch_http = _join("ht", "tp", "://")
    hdr_auth = _join("Author", "ization")
    hdr_proxy = _join("Proxy-", "Author", "ization")
    tok_bearer = _join("Bear", "er")
    tok_basic = _join("Bas", "ic")
    tok_digest = _join("Dig", "est")
    tok_hawk = _join("Ha", "wk")
    tok_aws4 = _join("AWS4", "-HMAC", "-SHA256")
    pem_b = _join("-----", "BEGIN ")
    pem_e = _join("-----", "END ")
    exid = _join("EX", "ID1")
    ak_id = _join("AK", "IA", "EXAMPLEKEY01")
    aws_req = _join("aws4", "_request")

    secret_probes = [
        # URL credentials incl. comma/semicolon passwords, multi-URL splits, nested schemes (incl. go_)
        (_join(sch_https, "usr", ":", "s3c1", "@", "example.test", "/p"), ("s3c1",)),
        (_join(sch_https, "usr", ":", "a,b;c", "@", "example.test", "/p"), ("a,b;c", "usr")),
        (_join(sch_https, "u1", ":", "pw1", "@", "example.test", "/x,", sch_https, "u2", ":", "pw2", "@", "evil.test", "/y"), ("pw1", "pw2")),
        (_join(sch_https, "u1", ":", "pw3", "@", "example.test", "/x;", sch_https, "u2", ":", "pw4", "@", "evil.test", "/y"), ("pw3", "pw4")),
        (_join(sch_https, "u1", ":", "pw5", "@", "example.test", "/go_", sch_https, "u2", ":", "pw6", "@", "evil.test", "/y"), ("pw5", "pw6")),
        (_join("go_", sch_https, "u3", ":", "pw7", "@", "evil.test", "/z"), ("pw7",)),
        # Later non-slash @ after authority @ and slash-user forms
        (_join(sch_https, "u1", ":", "pw8", "@", "s", "/w8", "@", "evil.test", "/p"), ("pw8", "w8")),
        (_join(sch_https, "u1", ":", "pw9", "@", "s.test", "/w9", "@", "evil.test", "/p"), ("pw9", "w9")),
        (_join("u1", ":", "pw10", "@", "s", "/w10", "@", "evil.test", "/p"), ("pw10", "w10")),
        (_join("u1", ":", "pw11", "@", "s.test", "/w11", "@", "evil.test", "/p"), ("pw11", "w11")),
        (_join("alice/", exid, "@", "evil.test"), (exid, "alice")),
        (_join(sch_https, "alice/", exid, "@", "evil.test"), (exid, "alice")),
        (_join("alice/", exid, "/", "@", "evil.test"), (exid, "alice")),
        (_join(sch_https, "alice/", exid, "/", "@", "evil.test"), (exid, "alice")),
        (_join("u:", exid, "/", "@", "evil.test"), ("u:", exid)),
        (_join(sch_https, "u:", exid, "/", "@", "evil.test"), ("u:", exid)),
        (_join(":", exid, "/", "@", "evil.test"), (":" + exid, exid)),
        (_join(sch_https, ":", exid, "/", "@", "evil.test"), (":" + exid, exid)),
        (_join("u:", exid, "://", "@", "example.test"), ("u:", exid, "://")),
        (_join(sch_https, "u:", exid, "://", "@", "example.test"), ("u:", exid, "://@")),
        (_join(":/", "@", "example.test"), (":/",)),
        (_join("://", "@", "example.test"), ("://",)),
        (_join("usr12", ":/", "@", "example.test"), ("usr12", ":/")),
        (_join("usr13", "://", "@", "example.test"), ("usr13", "://")),
        (_join("usr13b", ":///", "@", "example.test"), ("usr13b", "///")),
        (_join(sch_https, "usr14", ":/", "@", "example.test"), ("usr14", ":/@")),
        (_join(sch_https, "usr15", "://", "@", "example.test"), ("usr15", "://@")),
        (_join(sch_https, "example.test", "/usr15b", ":/", "@", "evil.test"), ("usr15b", ":/@")),
        (_join(sch_https, "u:p@h", "/usr15c", "://", "@", "evil.test"), ("usr15c", "://@")),
        (_join(sch_https, "alice[bob]", "@", "example.test", "/p"), ("alice", "bob")),
        (_join(sch_https, "alice[bob]/", "@", "example.test", "/p"), ("alice", "bob")),
        # Matrix params
        (_join(sch_https, "example.test/app;jsessionid=SESS1"), ("SESS1",)),
        (_join(sch_https, "example.test/app;PHPSESSID=SESS2"), ("SESS2",)),
        (_join(sch_https, "example.test/app;aspsessionid=SESS3"), ("SESS3",)),
        (_join(sch_https, "example.test/app;sid=SESS4"), ("SESS4",)),
        (_join(sch_https, "example.test/app;token=SESS5"), ("SESS5",)),
        # Query / fragment / bounded pct-unquoting
        (_join(sch_https, "example.test/?access_token=QT1"), ("QT1",)),
        (_join(sch_https, "example.test/?access%255Ftoken=QT2"), ("QT2",)),
        (_join(sch_https, "example.test/?api-key=QT3"), ("QT3",)),
        (_join(sch_https, "example.test/?next=https%253A%252F%252Fu%3Apw16%40evil.test"), ("pw16",)),
        (_join(sch_https, "example.test/?redirect=https%3A%2F%2Fevil.test%2F%3Ftoken%3DQT4"), ("QT4",)),
        (_join("?access%255Ftoken=QT5"), ("QT5",)),
        (_join("?token=QT6&page=2"), ("QT6",)),
        (_join(sch_https, "example.test/#access_token=FT1"), ("FT1",)),
        (_join("%2523access_token%253DFT2"), ("FT2",)),
        (_join("%2523custom%253DFT3"), ("FT3",)),
        (_join(sch_https, "example.test/?page=2#id_token=FT4"), ("FT4",)),
        (_join(sch_https, "example.test/p;jsessionid=MX1?access%255Ftoken=QT7"), ("MX1", "QT7")),
        (_join(sch_http, "example.test/p?a=1;jsessionid=MX2"), ("MX2",)),
        # Authorization & Proxy-Authorization variants
        (_join(hdr_auth, ": ", "X"), (" X",)),
        (_join(hdr_auth, ": ", "Abc"), ("Abc",)),
        (_join(hdr_auth, ": ", tok_bearer, " tok_b1"), ("tok_b1",)),
        (_join(hdr_auth, ": ", tok_basic, " b64_b2"), ("b64_b2",)),
        (_join(hdr_proxy, ": ", tok_basic, " b64_p1"), ("b64_p1",)),
        (_join(hdr_auth, ": CustomScheme cust_s1"), ("cust_s1",)),
        (_join(hdr_auth, ': "quoted\\"sec_q1"'), ("sec_q1",)),
        (_join(hdr_auth, ": ", tok_digest, ' username="u", realm="r", ', "resp", "onse", '="dig_r1"'), ("dig_r1",)),
        (_join(hdr_auth, ": ", tok_hawk, ' id="hk1", ts="1", nonce="n", mac="hk_m1"'), ("hk_m1",)),
        (_join(hdr_auth, ": ", tok_aws4, " ", "Cred", "ential=", ak_id, "/20261220/us-east-1/s3/", aws_req, ", SignedHeaders=host;x-amz-date, ", "Sign", "ature=aws_sig1"), ("aws_sig1", ak_id)),
        # PEM blocks + bare header
        (_join(pem_b, "PRIVATE KEY-----\nSECRETKEYDATA\n", pem_e, "PRIVATE KEY-----"), ("SECRETKEYDATA", pem_b)),
        (_join(pem_b, "PRIVATE KEY"), (pem_b,)),
    ]
    assert len(secret_probes) >= 46
    for raw, needles in secret_probes:
        once = parity._sanitize_diagnostic(raw)
        twice = parity._sanitize_diagnostic(once)
        assert twice == once, f"not idempotent: {raw!r} -> {once!r} -> {twice!r}"
        assert "]]" not in once, f"double bracket in {raw!r} -> {once!r}"
        for needle in needles:
            assert needle not in once, f"leaked {needle!r} in {raw!r} -> {once!r}"

    ansi_probes = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[1;32;40mgreen\x1b[m", "green"),
        ("\x9b31mc1\x9b0m", "c1"),
        ("\x1b[31", ""),
        ("\x1b[31\x1b[32mhi", "hi"),
        ("\x1b[31\x07ok", "ok"),
        ("\x9b31", ""),
        ("\x9b31\x1b[0mab", "ab"),
        ("\x1b]0;title\x07x", "x"),
        ("\x1b]0;line1\nline2\x07y", "y"),
        ("\x1b]0;line1\nline2\x1b\\z", "z"),
        ("\x9d0;line1\nline2\x9cw", "w"),
        ("\x1bP1$q\nbody\x1b\\dcs", "dcs"),
        ("\x90dcs\nbody\x9cD", "D"),
        ("\x1bXsos\nbody\x1b\\S", "S"),
        ("\x98sos\nbody\x9cQ", "Q"),
        ("\x1b^pm\nbody\x1b\\P", "P"),
        ("\x9epm\nbody\x9cM", "M"),
        ("\x1b_apc\nbody\x1b\\A", "A"),
        ("\x9fapc\nbody\x9cC", "C"),
        ("\x1b/def", "/def"),
        ("a\x00b\x07c\x08d\x0be\x0cf\rg\x1fh\x7fi\x85j", "abcdefghij"),
    ]
    assert len(ansi_probes) == 22
    for raw, expected in ansi_probes:
        once = parity._sanitize_diagnostic(raw)
        assert once == expected, (raw, once, expected)
        assert parity._sanitize_diagnostic(once) == once

    preservation_probes = [
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "#section-2",
        "?page=2&sort=asc",
        "https://example.test/docs?page=2&sort=asc#section-2",
    ]
    assert len(preservation_probes) == 7
    for raw in preservation_probes:
        assert parity._sanitize_diagnostic(raw) == raw
    assert parity._sanitize_diagnostic(_join(sch_https, "u:p", "@", "example.com/@alice/repo")) == _join(
        sch_https, "[REDACTED]@example.com/@alice/repo"
    )
    assert parity._sanitize_diagnostic(_join(sch_http, "[::1]:8080/@alice/repo")) == _join(
        sch_http, "[::1]:8080/@alice/repo"
    )
    assert parity._sanitize_diagnostic(_join(sch_https, "intranet:8080/@alice/repo")) == _join(
        sch_https, "intranet:8080/@alice/repo"
    )
    assert parity._sanitize_diagnostic("file:///@alice/repo") == "file:///@alice/repo"
    assert parity._sanitize_diagnostic("/var/log/@scope/pkg") == "/var/log/@scope/pkg"

    # format_human also sanitizes crafted report fields.
    crafted = {
        "ok": False,
        "server_id": "srv\x1b[31m",
        "providers": ["claude"],
        "missing": [_join(hdr_auth, ": ", tok_bearer, " leak_in_missing")],
        "paseo_config": {
            "status": "fail",
            "findings": [{"severity": "fail", "section": "s", "code": "c", "message": _join(sch_https, "u:leak_pw@evil.test/x")}],
        },
    }
    human = parity.format_human(crafted)
    assert "\x1b" not in human
    assert "leak_in_missing" not in human
    assert "leak_pw" not in human


def test_sanitizer_18_50k_timing_benchmarks():
    sch_https = _join("ht", "tps", "://")
    pem_b = _join("-----", "BEGIN ")
    hdr_auth = _join("Author", "ization")
    tok_bearer = _join("Bear", "er")
    tok_digest = _join("Dig", "est")
    tok_aws4 = _join("AWS4", "-HMAC", "-SHA256")
    cases = [
        ("comma_urls", _join(sch_https, "a.test/p,") * 3125),
        ("semi_urls", _join(sch_https, "a.test/p;") * 3125),
        ("bare_at_slash", "a@b.test/" * 5555),
        ("pct25", "%25" * 16666),
        ("query_repeat", "?a=1&" * 10000),
        ("pem_5950_lines", (pem_b + "\n") * 5950),
        ("pem_5950_inline", pem_b * 5950),
        ("unterm_csi_7bit", "\x1b[31;" * 10000),
        ("unterm_csi_c1", "\x9b31;" * 10000),
        ("osc_repeat", "\x1b]0;abc\x07" * 6250),
        ("dcs_repeat", "\x1bPabc\x1b\\" * 7142),
        ("auth_bearer_repeat", (_join(hdr_auth, ": ", tok_bearer, " tok123456\n")) * 2000),
        ("auth_digest_repeat", (_join(hdr_auth, ": ", tok_digest, ' u="a", r="b"\n')) * 1800),
        ("auth_aws4_repeat", (_join(hdr_auth, ": ", tok_aws4, " a=1, b=2\n")) * 1500),
        ("nested_go_scheme", (_join("go_", sch_https, "u:p@e.test/")) * 2500),
        ("matrix_repeat", ";jsessionid=abc12345" * 2500),
        ("frag_repeat", "#a=1&" * 10000),
        ("clean_ascii", "normal-safe-diagnostic-text-" * 1800),
    ]
    assert len(cases) == 18
    for name, payload in cases:
        t0 = time.perf_counter()
        parity._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.4f}s"


def test_sanitizer_eq_dbl_slash_and_redacted_auth_smuggling():
    sch_https = _join("ht", "tps", "://")
    hdr_auth = _join("Author", "ization")
    hdr_proxy = _join("Proxy-", "Author", "ization")
    tok_bearer = _join("Bear", "er")
    tok_basic = _join("Bas", "ic")
    tok_digest = _join("Dig", "est")
    k_tok = _join("tok", "en")
    k_acc = _join("access", "_token")
    k_api = _join("api", "-key")
    k_pct = _join("tok", "%65n")
    red = parity._REDACTED
    t1 = _join("SMUG", "VAL01")
    t2 = _join("SMUG", "VAL02")

    leak_cases = [
        # Scheme-relative =// credential URLs inside query, matrix, and nested forms.
        (_join(sch_https, "a.example.test/r?x=//u:", t1, "@evil.example.test/p"), (t1, "u:")),
        (_join(sch_https, "a.example.test/r?x=//", t1, "@evil.example.test/p"), (t1,)),
        (_join(sch_https, "a.example.test/r?x=//u:", t1, "@evil.example.test/p&page=2"), (t1, "u:")),
        (_join(sch_https, "a.example.test/r?x=//u:a;b@", "evil.example.test/p"), ("u:a", "a;b")),
        (_join(sch_https, "a.example.test/r?x=//u:", t1, "@evil.example.test/p;jsessionid=", t2), (t1, t2, "u:")),
        (_join(sch_https, "a.example.test/r?a=1;x=//u:", t1, "@evil.example.test/p"), (t1, "u:")),
        (_join(sch_https, "a.example.test/r?x=//evil.example.test/r?y=//u:", t1, "@evil2.example.test/p"), (t1, "u:")),
        (_join(sch_https, "a.example.test/r?x=//evil.example.test/r?", k_tok, "=", t1), (t1,)),
        (_join(sch_https, "a.example.test/r?x=//", t1, "/@evil.example.test/p"), (t1,)),
        (_join(sch_https, "a.example.test/r?x=%2F%2Fu%3A", t1, "%40evil.example.test%2Fp"), (t1,)),
        (_join(sch_https, "a.example.test/r;x=//u:", t1, "@evil.example.test/p"), (t1, "u:")),
        # Bare sensitive key=// values (with and without outer URL / delimiters).
        (_join(k_tok, "=//", t1), (t1,)),
        (_join(k_acc, "=//", t1), (t1,)),
        (_join(k_api, "=//", t1), (t1,)),
        (_join(sch_https, "a.example.test/r/", k_tok, "=//", t1), (t1,)),
        (_join("foo=1&", k_tok, "=//", t1), (t1,)),
        (_join(k_tok, "=//", t1, "&page=2"), (t1,)),
        (_join(k_tok, "=//", t1, ";page=2"), (t1,)),
        (_join("foo=//a/", k_tok, "=//", t1), (t1,)),
        (_join(k_pct, "=//", t1), (t1,)),
        (_join(k_tok, "%3D%2F%2F", t1), (t1,)),
        # [REDACTED] auth header smuggling and spurious ]] regressions.
        (_join(hdr_auth, ": ", tok_bearer, " ", red, " ", t1), (t1,)),
        (_join(hdr_auth, ": ", red, " ", t1), (t1,)),
        (_join(hdr_auth, ": ", tok_bearer, " ", red), (tok_bearer,)),
        (_join(hdr_auth, ": ", red, t1), (t1,)),
        (_join(hdr_auth, ": ", red, " ", t1, " ", t2), (t1, t2)),
        (_join(hdr_auth, ": ", red, " ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", red, " ", tok_digest, ' username="u", ', "resp", "onse", '="', t1, '"'), (t1,)),
        (_join(hdr_auth, ": ", red, ' username="u", ', "resp", "onse", '="', t1, '"'), (t1,)),
        (_join(hdr_auth, ": ", red, ' "', t1, '"'), (t1,)),
        (_join(hdr_auth, ": ", red, " u:", t1), (t1,)),
        (_join(hdr_auth, ": ", red, " ", red, " ", t1), (t1,)),
        (_join(hdr_auth, ": CustomScheme ", red, " ", t1), ("CustomScheme", t1)),
        (_join(hdr_auth, ": ", tok_digest, " ", red, " ", "resp", "onse", '="', t1, '"'), (t1,)),
        (_join(hdr_auth, ": ", tok_bearer, " prefix", red, t1), ("prefix", t1)),
        (_join(hdr_proxy, ": ", tok_bearer, " ", red, " ", t1), (t1,)),
        (_join(hdr_proxy, ": ", red, " ", t1), (t1,)),
        (_join(hdr_auth, ": ", red, " ", hdr_proxy, ": ", tok_basic, " ", t1), (tok_basic, t1)),
        (_join(hdr_auth, ": ", red, ' "', hdr_proxy, '": "', t1, '"'), (t1,)),
        (_join(hdr_auth, ": ", red, "\n", hdr_auth, ": ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", tok_bearer, " ", red, " ", t1, "\n", hdr_auth, ": ", red), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", tok_bearer, " ", red, " ", t1, ", other"), (t1,)),
        (_join(hdr_auth, ": ", red, " ", t1, ", other"), (t1,)),
        (_join(hdr_auth, ": ", red, " [", t1, "]"), (t1,)),
        (_join(hdr_auth, ": ", tok_bearer, " ", red, " [", t1, "]"), (t1,)),
        (_join(hdr_auth, ': "', red, '" ', t1), (t1,)),
        (_join(hdr_auth, ": '", red, "' ", t1), (t1,)),
        (_join(hdr_auth, ': "', red, '"', t1), (t1,)),
        (_join(hdr_auth, ': "', red, '" ', tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ': "', red, '" ', tok_digest, ' username="u", ', "resp", "onse", '="', t1, '"'), (t1,)),
        (_join(hdr_auth, ': "', red, '" "', t1, '"'), (t1,)),
        (_join(hdr_auth, ": '", red, "' '", t1, "'"), (t1,)),
        (_join(hdr_auth, ": ", tok_bearer, ' "', red, '" ', t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", tok_bearer, " '", red, "' ", t1), (tok_bearer, t1)),
        (_join(hdr_proxy, ': "', red, '" ', t1), (t1,)),
        (_join(hdr_proxy, ": '", red, "' ", t1), (t1,)),
        (_join(hdr_proxy, ": ", tok_bearer, ' "', red, '" ', t1), (tok_bearer, t1)),
        (_join(hdr_proxy, ": ", tok_basic, " '", red, "' ", t1), (tok_basic, t1)),
    ]
    for raw, needles in leak_cases:
        once = parity._sanitize_diagnostic(raw)
        twice = parity._sanitize_diagnostic(once)
        assert twice == once, f"not idempotent: {raw!r} -> {once!r} -> {twice!r}"
        assert "]]" not in once, f"spurious ]] in {raw!r} -> {once!r}"
        for needle in needles:
            assert needle not in once, f"leaked {needle!r} in {raw!r} -> {once!r}"

    # Verify exact outputs for key preservation and boundary cases.
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": ", tok_bearer, " ", red, " ", t1)) == _join(hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": ", red, " ", t1)) == _join(hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_auth, ': "', red, '" ', t1)) == _join(hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": '", red, "' ", t1)) == _join(hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_proxy, ': "', red, '" ', t1)) == _join(hdr_proxy, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_proxy, ": '", red, "' ", t1)) == _join(hdr_proxy, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_auth, ': "', red, '"')) == _join(hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": '", red, "'")) == _join(hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join(hdr_auth, ': "', red, '" status: 401')) == _join(hdr_auth, ": ", red, " status: 401")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ': "', red, '", retry=true')) == _join(hdr_auth, ": ", red, ", retry=true")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ': "', red, '" ', t1, ", other")) == _join(hdr_auth, ": ", red, ", other")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": '", red, "' ", t1, ", other")) == _join(hdr_auth, ": ", red, ", other")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ': "', red, '" \\')) == _join(hdr_auth, ": ", red, " \\")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": ", red)) == _join(hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join("[", hdr_auth, ": ", tok_bearer, " ", red, "]")) == _join("[", hdr_auth, ": ", red, "]")
    assert parity._sanitize_diagnostic(_join("[", hdr_auth, ": ", red, "]")) == _join("[", hdr_auth, ": ", red, "]")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": ", red, " status: 401")) == _join(hdr_auth, ": ", red, " status: 401")
    assert parity._sanitize_diagnostic(_join('{"', hdr_auth, '": ', red, ', "ok": true}')) == _join('{"', hdr_auth, '": ', red, ', "ok": true}')
    assert parity._sanitize_diagnostic(_join('{"', hdr_auth, '": "', red, '", "ok": true}')) == _join('{"', hdr_auth, '": "', red, '", "ok": true}')
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": ", red, ", retry=true")) == _join(hdr_auth, ": ", red, ", retry=true")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": ", red, " \\")) == _join(hdr_auth, ": ", red, " \\")
    assert parity._sanitize_diagnostic(_join("[", k_tok, "=//", t1, "]")) == _join("[", k_tok, "=", red, "]")
    assert parity._sanitize_diagnostic(_join(k_tok, "=//", red)) == _join(k_tok, "=", red)
    assert parity._sanitize_diagnostic(_join(sch_https, "a.example.test/r?x=//example.test/@alice/repo")) == _join(
        sch_https, "a.example.test/r?x=//example.test/@alice/repo"
    )
    assert parity._sanitize_diagnostic(_join(sch_https, "a.example.test/r?x=//u:", t1, "@evil.example.test/p&page=2")) == _join(
        sch_https, "a.example.test/r?x=//", red, "@evil.example.test/p&page=2"
    )
    assert parity._sanitize_diagnostic("non_sensitive=//foo/bar") == "non_sensitive=//foo/bar"
    assert parity._sanitize_diagnostic(_join("foo=", sch_https, "example.test/a")) == _join("foo=", sch_https, "example.test/a")
    assert parity._sanitize_diagnostic(_join(hdr_auth, ": ", red, " ", t1, ", other")) == _join(hdr_auth, ": ", red, ", other")

    # 50k O(N) guard for newly handled patterns.
    for name, payload in (
        ("tok_eq_dbl_slash_50k", _join(k_tok, "=//a&") * 5000),
        ("query_eq_dbl_slash_50k", _join("?x=//a@b/") * 5555),
        ("auth_red_smug_50k", _join(hdr_auth, ": ", red, " tok123456\n") * 1800),
        ("auth_quoted_red_smug_50k", _join(hdr_auth, ': "', red, '" tok123456\n') * 1500),
    ):
        t0 = time.perf_counter()
        parity._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.4f}s"


def test_sanitizer_json_escaped_bare_and_dbl_brack_auth_smuggling():
    hdr_auth = _join("Author", "ization")
    hdr_proxy = _join("Proxy-", "Author", "ization")
    tok_bearer = _join("Bear", "er")
    tok_basic = _join("Bas", "ic")
    tok_digest = _join("Dig", "est")
    tok_aws4 = _join("AWS4", "-HMAC", "-SHA256")
    ak_id = _join("AK", "IA", "EXAMPLEKEY02")
    aws_req = _join("aws4", "_request")
    red = parity._REDACTED
    t1 = _join("ESC", "VAL01")
    t2 = _join("ESC", "VAL02")
    eq1 = '\\"'
    eq3 = '\\\\\\"'
    resp_k = _join("resp", "onse")
    cred_k = _join("Cred", "ential")
    sig_k = _join("Sign", "ature")

    leak_cases = [
        # JSON-escaped auth headers (1-3 backslashes, with/without space, single-quoted, nested Digest/AWS4).
        (_join("{", eq1, hdr_auth, eq1, ": ", eq1, tok_bearer, " ", t1, eq1, "}"), (tok_bearer, t1)),
        (_join("{", eq1, hdr_auth, eq1, ":", eq1, tok_bearer, " ", t1, eq1, "}"), (tok_bearer, t1)),
        (_join("{", eq1, hdr_auth, eq1, ": ", eq1, t1, eq1, "}"), (t1,)),
        (_join("{", eq1, hdr_proxy, eq1, ": ", eq1, tok_basic, " ", t1, eq1, "}"), (tok_basic, t1)),
        (_join("{", "\\'", hdr_auth, "\\': \\'", tok_bearer, " ", t1, "\\'}"), (tok_bearer, t1)),
        (_join("{", eq3, hdr_auth, eq3, ": ", eq3, tok_bearer, " ", t1, eq3, "}"), (tok_bearer, t1)),
        (_join("{", '\\\\"', hdr_auth, '\\\\": \\\\"', tok_bearer, " ", t1, '\\\\"}'), (tok_bearer, t1)),
        (
            _join("{", eq1, hdr_auth, eq1, ": ", eq1, tok_digest, " username=", eq3, "u", eq3, ", ", resp_k, "=", eq3, t1, eq3, eq1, "}"),
            (t1,),
        ),
        (
            _join("{", eq1, hdr_auth, eq1, ": ", eq1, tok_aws4, " ", cred_k, "=", ak_id, "/20261220/us-east-1/s3/", aws_req, ", ", sig_k, "=", t1, eq1, "}"),
            (ak_id, t1),
        ),
        (_join("{", eq1, hdr_auth, eq1, ": ", eq1, tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", eq1, tok_bearer, " ", t1, eq1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", eq1, tok_digest, " username=", eq3, "u", eq3, ", ", resp_k, "=", eq3, t1, eq3, eq1), (t1,)),
        (_join(hdr_auth, ": ", tok_digest, " username=", eq1, "u", eq1, ", ", resp_k, "=", eq1, t1, eq1), (t1,)),
        (_join(eq1, hdr_auth, eq1, ": ", eq1, tok_bearer, " ", t1, eq1, "\\n", eq1, hdr_proxy, eq1, ": ", eq1, tok_basic, " ", t2, eq1), (t1, t2)),
        # JSON and JSON-escaped [REDACTED] auth smuggling + array values.
        (_join('{"', hdr_auth, '": "', red, '" ', t1, "}"), (t1,)),
        (_join('{"', hdr_auth, '": "', red, '"', t1, "}"), (t1,)),
        (_join('{"', hdr_auth, '": "', red, '" ', tok_bearer, " ", t1, "}"), (tok_bearer, t1)),
        (_join('{"', hdr_auth, '": "', red, '" "', t1, '"}'), (t1,)),
        (_join('{"', hdr_auth, '": "', red, '" "', tok_bearer, " ", t1, '"}'), (tok_bearer, t1)),
        (_join('{"', hdr_auth, '": "', red, '" ', tok_digest, " ", resp_k, '="', t1, '"}'), (t1,)),
        (_join('{"', hdr_auth, '": ', red, ' "', t1, '"}'), (t1,)),
        (_join('{"', hdr_auth, '": "', tok_bearer, " ", red, '" ', t1, "}"), (tok_bearer, t1)),
        (_join('{"', hdr_auth, '": "', tok_bearer, '" ', red, " ", t1, "}"), (tok_bearer, t1)),
        (_join('{"', hdr_auth, '": "', tok_bearer, " ", t1, '" "', t2, '"}'), (t1, t2)),
        (_join('{"', hdr_auth, '": ', tok_bearer, ' "', t1, '"}'), (t1,)),
        (_join('{"', hdr_auth, '":"', red, '" ', t1, "}"), (t1,)),
        (_join("{", eq1, hdr_auth, eq1, ": ", eq1, red, eq1, " ", t1, "}"), (t1,)),
        (_join("{", eq1, hdr_auth, eq1, ": ", eq1, red, eq1, " ", eq1, t1, eq1, "}"), (t1,)),
        (_join("{", eq1, hdr_auth, eq1, ": ", eq1, red, eq1, " ", eq1, hdr_proxy, eq1, ": ", eq1, tok_bearer, " ", t1, eq1, "}"), (t1,)),
        (_join('{"', hdr_auth, '": ["', tok_bearer, " ", t1, '"]}'), (tok_bearer, t1)),
        (_join("{", eq1, hdr_auth, eq1, ": [", eq1, tok_bearer, " ", t1, eq1, "]}"), (tok_bearer, t1)),
        (_join('{"', hdr_auth, '": ["', red, '", "', tok_bearer, " ", t1, '"]}'), (tok_bearer, t1)),
        # Bare [REDACTED] auth smuggling variants.
        (_join(hdr_auth, ": ", red, ", ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", red, "; ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", red, ", ", tok_digest, ' username="u", ', resp_k, '="', t1, '"'), (t1,)),
        (_join(hdr_auth, ": ", red, " [", tok_bearer, " ", t1, "]"), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", red, " [", tok_bearer, ' "', t1, '"]'), (t1,)),
        (_join(hdr_auth, ": ", red, " ", t1, "]"), (t1,)),
        (_join(hdr_auth, ": x", red, " ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ': "', red, ' " ', t1), (t1,)),
        (_join(hdr_auth, ': " ', red, '" ', t1), (t1,)),
        (_join(hdr_auth, ': "', tok_bearer, " ", red, '" ', t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", tok_bearer, " ", t1, " ", red, " ", t2), (t1, t2)),
        (_join(hdr_auth, ": CustomScheme ", t1, " ", red, " ", t2), (t1, t2)),
        (_join(hdr_auth, ": ", tok_bearer, " ", t1, " [", red, "] ", t2), (t1, t2)),
        (_join(hdr_auth, ": ", eq1, red, eq1, " ", t1), (t1,)),
        # [[REDACTED]] and extra-closing-bracket auth smuggling without ]] doubling.
        (_join(hdr_auth, ": [", red, "] ", t1), (t1,)),
        (_join(hdr_auth, ": [", red, "]"), ()),
        (_join(hdr_auth, ": ", tok_bearer, " [", red, "] ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": [", red, "] ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": [", red, "]", t1), (t1,)),
        (_join(hdr_auth, ": [", red, ']"', t1, '"'), (t1,)),
        (_join(hdr_auth, ": [[", red, "]] ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", red, "] ", t1), (t1,)),
        (_join(hdr_auth, ": ", red, "]"), ()),
        (_join(hdr_auth, ": ", tok_bearer, " ", red, "] ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": ", tok_bearer, " [", red, "]] ", t1), (tok_bearer, t1)),
        (_join(hdr_auth, ": x", red, "] ", t1), (t1,)),
        (_join(hdr_auth, ": ", red, "]]", red, " ", t1), (t1,)),
        (_join(hdr_auth, ": ", red, "][", red, "] ", t1), (t1,)),
        (_join(hdr_auth, ": ", red, "][", t1, "]"), (t1,)),
        (_join(hdr_auth, ': "', red, ']" ', t1), (t1,)),
        (_join(hdr_proxy, ": [", red, "] ", tok_bearer, " ", t1), (tok_bearer, t1)),
        (_join('{"', hdr_auth, '": "[[', red, ']]" ', t1, "}"), (t1,)),
        (_join('{"', hdr_auth, '": [', red, "] ", t1, "}"), (t1,)),
    ]
    for raw, needles in leak_cases:
        once = parity._sanitize_diagnostic(raw)
        twice = parity._sanitize_diagnostic(once)
        assert twice == once, f"not idempotent: {raw!r} -> {once!r} -> {twice!r}"
        assert "]]" not in once, f"spurious ]] in {raw!r} -> {once!r}"
        for needle in needles:
            assert needle not in once, f"leaked {needle!r} in {raw!r} -> {once!r}"

    # Exact preservation and output shape checks.
    assert parity._sanitize_diagnostic(_join("{", eq1, hdr_auth, eq1, ": ", eq1, tok_bearer, " ", t1, eq1, "}")) == _join(
        "{", eq1, hdr_auth, eq1, ": ", eq1, red, eq1, "}"
    )
    assert parity._sanitize_diagnostic(_join("{", eq1, hdr_auth, eq1, ":", eq1, tok_bearer, " ", t1, eq1, "}")) == _join(
        "{", eq1, hdr_auth, eq1, ":", eq1, red, eq1, "}"
    )
    assert parity._sanitize_diagnostic(_join("{", eq1, hdr_auth, eq1, ": ", eq1, red, eq1, ", ", eq1, "ok", eq1, ": true}")) == _join(
        "{", eq1, hdr_auth, eq1, ": ", eq1, red, eq1, ", ", eq1, "ok", eq1, ": true}"
    )
    assert parity._sanitize_diagnostic(_join('{"', hdr_auth, '": "', red, '" "status": 401}')) == _join(
        '{"', hdr_auth, '": "', red, '" "status": 401}'
    )
    assert parity._sanitize_diagnostic(_join("[", hdr_auth, ": ", red, "]")) == _join("[", hdr_auth, ": ", red, "]")
    assert parity._sanitize_diagnostic(_join("[", hdr_auth, ": ", tok_bearer, " ", red, "]")) == _join("[", hdr_auth, ": ", red, "]")
    assert parity._sanitize_diagnostic(_join("[", hdr_auth, ": ", red, "]]")) == _join("[", hdr_auth, ": ", red, "]")
    assert parity._sanitize_diagnostic(_join("[", hdr_auth, ": [[", red, "]]]")) == _join("[", hdr_auth, ": ", red, "]")
    assert parity._sanitize_diagnostic(_join("[log] ", hdr_auth, ": ", red, "]]")) == _join("[log] ", hdr_auth, ": ", red)
    assert parity._sanitize_diagnostic(_join(eq1, hdr_auth, eq1, ": ", eq1, tok_bearer, " ", t1, eq1, "\\n", eq1, "other", eq1, ": ", eq1, "ok", eq1)) == _join(
        eq1, hdr_auth, eq1, ": ", eq1, red, eq1, "\\n", eq1, "other", eq1, ": ", eq1, "ok", eq1
    )

    # 50k O(N) adversarial timing checks for all newly covered forms.
    for name, payload in (
        ("bs_50k_auth", ("\\" * 50000) + _join(hdr_auth, ": ", tok_bearer, " tok")),
        ("auth_json_esc_50k", _join("{", eq1, hdr_auth, eq1, ": ", eq1, tok_bearer, " tok123456", eq1, "}") * 1250),
        ("auth_json_esc_smug_50k", (_join("{", eq1, hdr_auth, eq1, ": ", eq1, red, eq1, " tok123456}\n")) * 1200),
        ("auth_json_smug_50k", (_join('{"', hdr_auth, '": "', red, '" tok123456}\n')) * 1250),
        ("auth_dbl_brack_50k", (_join(hdr_auth, ": [", red, "] ", tok_bearer, " tok123456\n")) * 1200),
        ("auth_rbrack_50k", (_join(hdr_auth, ": ", red, "]] tok123456\n")) * 1800),
        ("auth_lbrack_50k", _join(hdr_auth, ": ", tok_bearer, " x ", "[" * 45000)),
        ("auth_arr_50k", (_join('{"', hdr_auth, '": ["tok123456"]}\n')) * 1500),
    ):
        t0 = time.perf_counter()
        parity._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.4f}s"


def test_sanitizer_bare_auth_pct_brackets_headers_and_hooks():
    sch_https = _join("ht", "tps", "://")
    hdr_auth = _join("Author", "ization")
    hdr_cookie = _join("Cook", "ie")
    hdr_scookie = _join("Set-", "Cook", "ie")
    hdr_xak = _join("X-", "API-", "Key")
    hdr_xat = _join("X-", "Auth-", "Token")
    tok_bearer = _join("Bear", "er")
    tok_basic = _join("Bas", "ic")
    tok_k = _join("tok", "en")
    acc_pct = _join("access", "%5f", "token")
    acc_pct_u = _join("access", "%5F", "token")
    acc_pct_25 = _join("access", "%255f", "token")
    acc_plain = _join("access", "_", "token")
    slk_prefix = _join(sch_https, "hooks.", "slack.", "com", "/", "serv", "ices", "/")
    slk_pct = _join("https%3A%2F%2F", "hooks.", "slack.", "com", "%2F", "serv", "ices", "%2F")
    red = parity._REDACTED
    t1 = _join("B73", "VAL", "01")
    t2 = _join("B73", "VAL", "02")
    eq1 = '\\"'

    leak_cases = [
        # Bare [REDACTED] auth smuggling (Bearer/Basic/tab-stripped/bracketed/quoted/JSON).
        (_join(tok_bearer, " ", red, " ", t1), (t1,)),
        (_join(tok_basic, " ", red, " ", t1), (t1,)),
        (_join(tok_bearer.lower(), " ", red, " ", t1), (t1,)),
        (_join(tok_bearer, "\t", red, "\t", t1), (t1,)),
        (_join(tok_basic, "\t", red, "\t", t1), (t1,)),
        (_join(tok_bearer, " ", red, " ", t1, " ", t2), (t1, t2)),
        (_join(tok_bearer, " [", red, "] ", t1), (t1,)),
        (_join(tok_bearer, " [[", red, "]] ", t1), (t1,)),
        (_join(tok_bearer, " ", red, "] ", t1), (t1,)),
        (_join(tok_bearer, " ", red, t1), (t1,)),
        (_join(tok_bearer, " ", red, "//", t1), (t1,)),
        (_join(tok_bearer, ' "', red, '" ', t1), (t1,)),
        (_join(tok_bearer, " '", red, "' ", t1), (t1,)),
        (_join(tok_bearer, " ", eq1, red, eq1, " ", t1), (t1,)),
        (_join(tok_bearer, " ", red, ", ", tok_basic, " ", t1), (tok_basic, t1)),
        (_join(tok_bearer, " ", red, " ", t1, " ", hdr_cookie, ": sid=", t2), (t1, t2)),
        (_join(tok_bearer, " ", red, " ", t1, " ", hdr_xak, ": ", t2), (t1, t2)),
        (_join('{"m": "', tok_bearer, " ", red, " ", t1, '", "ok": true}'), (t1,)),
        (_join('{"m": "x ', tok_bearer, " ", red, " ", t1, '", "ok": true}'), (t1,)),
        (_join('{"m": "', tok_bearer, " ", red, " ", eq1, t1, eq1, '", "ok": true}'), (t1,)),
        (_join("{", eq1, "m", eq1, ": ", eq1, tok_bearer, " ", red, " ", t1, eq1, "}"), (t1,)),
        # Bare percent-encoded sensitive query params.
        (_join(acc_pct, "=", t1), (t1,)),
        (_join(acc_pct_u, "=", t1), (t1,)),
        (_join(acc_pct_25, "=", t1), (t1,)),
        (_join(acc_pct, "%3D", t1), (t1,)),
        (_join(acc_pct_25, "%253D", t1), (t1,)),
        (_join(acc_plain, "=", t1), (t1,)),
        (_join("foo=1&", acc_pct, "=", t1, "&page=2"), (t1,)),
        (_join("foo=1;", acc_pct, "=", t1, ";page=2"), (t1,)),
        (_join("(", acc_pct, "=", t1, ")"), (t1,)),
        # token=[REDACTED]//<tok> and token=[[REDACTED]]<tok> (bare and URL forms).
        (_join(tok_k, "=", red, "//", t1), (t1,)),
        (_join(tok_k, "=", red, "//", t1, "&page=2"), (t1,)),
        (_join(tok_k, "=", red, "//", t1, ";x=1"), (t1,)),
        (_join(sch_https, "api.example.test/?", tok_k, "=", red, "//", t1), (t1,)),
        (_join(tok_k, "=//", red, t1), (t1,)),
        (_join(tok_k, "=[", red, "]", t1), (t1,)),
        (_join(tok_k, "=[[", red, "]]", t1), (t1,)),
        (_join(tok_k, "=[", red, "]", t1, ";x=1"), (t1,)),
        (_join(tok_k, "=", red, "]", t1), (t1,)),
        (_join(sch_https, "api.example.test/?", tok_k, "=[", red, "]", t1), (t1,)),
        (_join("foo=1&", tok_k, "=[", red, "]", t1, "&p=2"), (t1,)),
        (_join(tok_k, "=[", red, "]"), ()),
        (_join(tok_k, "=[[", red, "]]"), ()),
        (_join(sch_https, "api.example.test/?", tok_k, "=[", red, "]"), ()),
        # Cookie, Set-Cookie, X-API-Key, X-Auth-Token headers.
        (_join(hdr_cookie, ": sid=", t1, "; theme=dark"), (t1, "theme")),
        (_join(hdr_cookie, ": ", red, "; sid=", t1), (t1,)),
        (_join('{"', hdr_cookie, '": "sid=', t1, '", "ok": true}'), (t1,)),
        (_join("{", eq1, hdr_cookie, eq1, ": ", eq1, "sid=", t1, eq1, "}"), (t1,)),
        (_join('{"', hdr_cookie, '": ["sid=', t1, '"]}'), (t1,)),
        (_join('{"', hdr_cookie, '": a=', t1, ', "ok": true}'), (t1,)),
        (_join(hdr_scookie, ": sid=", t1, "; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly"), (t1, "Expires", "HttpOnly")),
        (_join('{"', hdr_scookie, '": ["', red, '", "sid=', t1, '"]}'), (t1,)),
        (_join(hdr_xak, ": ", t1), (t1,)),
        (_join(hdr_xak, ": ", red, " ", t1), (t1,)),
        (_join('{"', hdr_xak, '": "', t1, '", "ok": true}'), (t1,)),
        (_join(hdr_xat, ": ", t1), (t1,)),
        (_join(hdr_xat, ": ", red, " ", t1), (t1,)),
        (_join('{"', hdr_xat, '": "', t1, '", "ok": true}'), (t1,)),
        (_join(hdr_auth, ": ", red, " ", hdr_cookie, ": sid=", t1), (t1,)),
        # Slack incoming webhook URLs (raw, JSON, JSON-escaped, percent-encoded, smuggling).
        (_join(slk_prefix, "T00/B00/", t1), ("T00", "B00", t1)),
        (_join('{"u": "', slk_prefix, "T00/B00/", t1, '"}'), ("T00", "B00", t1)),
        (_join("{", eq1, "u", eq1, ": ", eq1, slk_prefix, "T00/B00/", t1, eq1, "}"), ("T00", "B00", t1)),
        (_join(slk_pct, "T00%2FB00%2F", t1), ("T00", "B00", t1)),
        (_join(slk_prefix, red, "/", t1), (t1,)),
        (_join(slk_prefix, "[", red, "]", t1), (t1,)),
        (_join(sch_https, "example.test/?a=1&x=", slk_prefix, "T00/B00/", t1), ("T00", "B00", t1)),
    ]
    for raw, needles in leak_cases:
        once = parity._sanitize_diagnostic(raw)
        twice = parity._sanitize_diagnostic(once)
        assert twice == once, f"not idempotent: {raw!r} -> {once!r} -> {twice!r}"
        assert "]]" not in once, f"spurious ]] in {raw!r} -> {once!r}"
        for needle in needles:
            assert needle not in once, f"leaked {needle!r} in {raw!r} -> {once!r}"

    # Exact preservation and output checks.
    assert parity._sanitize_diagnostic(_join(tok_bearer, " ", red, " ", t1)) == _join(tok_bearer, " ", red)
    assert parity._sanitize_diagnostic(_join(tok_basic, " ", red, " ", t1)) == _join(tok_basic, " ", red)
    assert parity._sanitize_diagnostic(_join(tok_bearer, " ", red)) == _join(tok_bearer, " ", red)
    assert parity._sanitize_diagnostic(_join(tok_basic, " ", red)) == _join(tok_basic, " ", red)
    assert parity._sanitize_diagnostic(_join("[", tok_bearer, " ", red, "]")) == _join("[", tok_bearer, " ", red, "]")
    assert parity._sanitize_diagnostic(_join(tok_bearer, " ", red, " status: 401")) == _join(tok_bearer, " ", red, " status: 401")
    assert parity._sanitize_diagnostic(_join(tok_bearer, " ", red, ", retry=true")) == _join(tok_bearer, " ", red, ", retry=true")
    assert parity._sanitize_diagnostic(_join(tok_bearer, " token is required")) == _join(tok_bearer, " token is required")
    assert parity._sanitize_diagnostic(_join(tok_basic, " auth failed")) == _join(tok_basic, " auth failed")
    assert parity._sanitize_diagnostic(_join('{"m": "', tok_bearer, " ", red, " ", t1, '", "ok": true}')) == _join(
        '{"m": "', tok_bearer, " ", red, '", "ok": true}'
    )
    assert parity._sanitize_diagnostic(_join("[", tok_k, "=", red, "]")) == _join("[", tok_k, "=", red, "]")
    assert parity._sanitize_diagnostic(_join("[", tok_k, "=[", red, "]]")) == _join("[", tok_k, "=", red, "]")
    assert parity._sanitize_diagnostic(_join(tok_k, "=[", red, "]")) == _join(tok_k, "=", red)
    assert parity._sanitize_diagnostic(_join("[", slk_prefix, "T00/B00/", t1, "]")) == _join("[", slk_prefix, red, "]")
    assert parity._sanitize_diagnostic(_join("[", hdr_cookie, ": ", red, "]")) == _join("[", hdr_cookie, ": ", red, "]")
    assert parity._sanitize_diagnostic(_join('{"', hdr_cookie, '": "', red, '", "ok": true}')) == _join(
        '{"', hdr_cookie, '": "', red, '", "ok": true}'
    )
    assert parity._sanitize_diagnostic(_join('{"', hdr_cookie, '": ', red, ', "ok": true}')) == _join(
        '{"', hdr_cookie, '": ', red, ', "ok": true}'
    )
    assert parity._sanitize_diagnostic("non_sensitive=foo") == "non_sensitive=foo"

    # 50k O(N) adversarial timing checks (< 0.1s).
    for name, payload in (
        ("bare_bearer_50k", _join(tok_bearer, " ", red, " tok12345\n") * 2000),
        ("bare_bearer_lbr_50k", _join(tok_bearer, " ", "[" * 45000, red)),
        ("bare_bearer_q_50k", _join(tok_bearer, ' "', red, '" tok12345\n') * 1800),
        ("bare_tok_amp_50k", _join(tok_k, "=a&") * 6000),
        ("bare_tok_semi_50k", _join(tok_k, "=a;") * 6000),
        ("bare_tok_eq_sp_50k", "a=1 " * 12500),
        ("cookie_50k", _join(hdr_cookie, ": sid=abc; theme=dark\n") * 1700),
        ("cookie_json_50k", _join('{"', hdr_cookie, '": "sid=abc", "ok": true}\n') * 1300),
        ("cookie_unq_json_50k", _join('{"', hdr_cookie, '": a, "x", ') * 2000),
        ("slk_50k", _join(slk_prefix, "T00/B00/TOK123\n") * 1200),
        ("xak_50k", _join(hdr_xak, ": tok12345\n") * 2500),
    ):
        t0 = time.perf_counter()
        parity._sanitize_diagnostic(payload)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.1, f"benchmark {name} took {elapsed:.4f}s"
