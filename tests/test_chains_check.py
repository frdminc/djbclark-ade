"""Tests for skills/model-routing/scripts/chains-check.py (issue #1285).

Covers HERMES_HOME / --hermes-home overrides, --litellm-config, missing-local guidance
on non-Hermes hosts, and argv-only SSH fallback via --hermes-host / HERMES_HOST.
All fixtures live in tmp_path with no dependency on the live $HOME or remote hosts.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "skills" / "model-routing" / "scripts" / "chains-check.py"


def _load_mod():
    spec = importlib.util.spec_from_file_location("chains_check_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_clean_tree(
    hermes_home: Path,
    litellm_cfg: Path,
    *,
    fallbacks: list[dict[str, str]] | None = None,
    switch_refuses: bool = True,
) -> None:
    (hermes_home / "cron").mkdir(parents=True, exist_ok=True)
    (hermes_home / "scripts").mkdir(parents=True, exist_ok=True)
    litellm_cfg.parent.mkdir(parents=True, exist_ok=True)
    fb = (
        fallbacks
        if fallbacks is not None
        else [
            {"provider": "cline2", "model": "cline-pass/glm-5.3-flash"},
            {"provider": "claude-api", "model": "claude-sonnet-5-5"},
        ]
    )
    fb_lines = "\n".join(f"  - provider: {item['provider']}\n    model: {item['model']}" for item in fb)
    (hermes_home / "config.yaml").write_text(
        f"model:\n  provider: xai-oauth\n  default: grok-4.7\nfallback_providers:\n{fb_lines}\n"
        "moa:\n  enabled: false\n  presets: {}\n",
        encoding="utf-8",
    )
    (hermes_home / "cron" / "jobs.json").write_text(
        json.dumps({"jobs": [{"name": "ok-script", "no_agent": True, "model": None, "provider": None}]}),
        encoding="utf-8",
    )
    litellm_cfg.write_text(
        "model_list:\n"
        "  - model_name: a\n    litellm_params:\n      model: gemini/flash\n"
        "  - model_name: b\n    litellm_params:\n      model: clinepass/glm\n"
        "router_settings:\n  fallbacks:\n    - a: [b]\n",
        encoding="utf-8",
    )
    if switch_refuses:
        (hermes_home / "scripts" / "ai-model-switch.py").write_text(
            'def write_config():\n    raise RuntimeError("refuses to write")\n\ndef main():\n    pass\n',
            encoding="utf-8",
        )
    else:
        (hermes_home / "scripts" / "ai-model-switch.py").write_text(
            "def write_config():\n    os.replace('a', 'b')\n\ndef main():\n    pass\n",
            encoding="utf-8",
        )


def test_hermes_home_env_and_cli_override(tmp_path, monkeypatch, capsys):
    mod = _load_mod()
    hermes_home = tmp_path / "custom-hermes"
    litellm_cfg = tmp_path / "litellm" / "config.yaml"
    _write_clean_tree(hermes_home, litellm_cfg)

    def fail_launchctl(*_a, **_kw):
        raise AssertionError("local launchctl must not be queried for --hermes-home / HERMES_HOME override")

    monkeypatch.setattr(mod.subprocess, "run", fail_launchctl)
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    monkeypatch.setenv("LITELLM_CONFIG", str(litellm_cfg))
    monkeypatch.delenv("HERMES_HOST", raising=False)

    rc = mod.main([])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "primary: xai-oauth / grok-4.7" in out
    assert "ai-model-switch loaded: unknown" in out
    assert "ai-model-switch loaded: False" not in out
    assert "--hermes-host" in out
    assert "none" in out

    # Explicit --hermes-home overrides HERMES_HOME env var.
    bad_home = tmp_path / "bad-hermes"
    _write_clean_tree(
        bad_home,
        litellm_cfg,
        fallbacks=[{"provider": "xai-oauth", "model": "grok-4.8"}],
    )
    rc_bad = mod.main(["--hermes-home", str(bad_home), "--litellm-config", str(litellm_cfg)])
    out_bad = capsys.readouterr().out
    assert rc_bad == 1
    assert "hermes same-vendor pair" in out_bad
    assert "ai-model-switch loaded: unknown" in out_bad



def test_missing_local_hermes_prints_remote_host_guidance(tmp_path):
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("HERMES_HOME", "HERMES_HOST", "LITELLM_CONFIG")
    }
    env["HOME"] = str(tmp_path)
    cp = subprocess.run(
        [sys.executable, str(SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        timeout=30,
    )
    assert cp.returncode == 1
    assert "HERMES_HOME" in cp.stderr
    assert "--hermes-host" in cp.stderr


def test_ssh_fallback_reads_remote_hermes_host_with_argv_only(tmp_path, monkeypatch, capsys):
    mod = _load_mod()
    hermes_home = tmp_path / "remote-hermes"
    litellm_cfg = tmp_path / "remote-litellm" / "config.yaml"
    _write_clean_tree(hermes_home, litellm_cfg)

    files = {
        ".hermes/config.yaml": (hermes_home / "config.yaml").read_text(encoding="utf-8"),
        ".hermes/cron/jobs.json": (hermes_home / "cron" / "jobs.json").read_text(encoding="utf-8"),
        ".litellm/config.yaml": litellm_cfg.read_text(encoding="utf-8"),
        ".hermes/scripts/ai-model-switch.py": (hermes_home / "scripts" / "ai-model-switch.py").read_text(encoding="utf-8"),
    }
    seen_argvs: list[list[str]] = []

    def fake_run(argv, **kwargs):
        assert isinstance(argv, list)
        assert not kwargs.get("shell")
        seen_argvs.append(argv)
        assert argv[0] == "ssh"
        assert "--" in argv
        host_idx = argv.index("--") + 1
        assert argv[host_idx] == "bigmac"
        tail = argv[host_idx + 1:]
        if tail == ["launchctl", "list"]:
            return subprocess.CompletedProcess(argv, 0, "1\t0\tcom.other.job\n", "")
        if tail[0] == "cat" and len(tail) == 3 and tail[1] == "--":
            rel = tail[2]
            if rel in files:
                return subprocess.CompletedProcess(argv, 0, files[rel], "")
            return subprocess.CompletedProcess(argv, 1, "", "No such file")
        raise AssertionError(f"unexpected ssh command: {argv!r}")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    rc = mod.main(["--hermes-host", "bigmac"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "primary: xai-oauth / grok-4.7" in out
    assert any(a[-2:] == ["launchctl", "list"] for a in seen_argvs)
    assert len(seen_argvs) == 5


@pytest.mark.parametrize("bad_host", ["-oProxyCommand=id", "bigmac;id", "big mac", "$(whoami)", ""])
def test_ssh_fallback_rejects_unsafe_host(bad_host, monkeypatch):
    mod = _load_mod()
    called = False

    def fail_run(*_a, **_kw):
        nonlocal called
        called = True
        raise AssertionError("subprocess must not run on invalid host")

    monkeypatch.setattr(mod.subprocess, "run", fail_run)
    with pytest.raises(SystemExit) as exc:
        mod.main(["--hermes-host", bad_host])
    assert exc.value.code == 2
    assert not called
