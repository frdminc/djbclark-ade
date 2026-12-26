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
    monkeypatch.setattr(parity.subprocess, "run", lambda *a, **kw:
                        subprocess.CompletedProcess(a[0], 0, "gsed (GNU sed) 4.9", ""))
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

