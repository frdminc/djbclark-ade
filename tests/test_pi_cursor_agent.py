"""Tests for bin/pi-cursor-agent credential stripping guard (no live cursor-agent)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "bin" / "pi-cursor-agent"

FAKE_TARGET = """#!{python}
import json, os, sys
out = os.environ["FAKE_CURSOR_OUT"]
interesting = {{
    k: v
    for k, v in os.environ.items()
    if k == "KEEP_ME"
    or k.upper().startswith(("CURSOR_", "GROK_BUILD_"))
}}
payload = {{
    "argv": sys.argv[1:],
    "env": interesting,
}}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(payload, fh)
"""


def _load_launcher_module():
    loader = importlib.machinery.SourceFileLoader("pi_cursor_agent_mod", str(LAUNCHER))
    spec = importlib.util.spec_from_loader("pi_cursor_agent_mod", loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _make_fake_target(tmp_path: Path, rel_path: str = "fake-cursor-agent") -> tuple[Path, Path]:
    fake = tmp_path / rel_path
    fake.parent.mkdir(parents=True, exist_ok=True)
    fake.write_text(FAKE_TARGET.format(python=sys.executable), encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    out = tmp_path / "recorded.json"
    return fake, out


def _run_launcher(
    tmp_path: Path,
    args: list[str],
    *,
    extra_env: dict[str, str] | None = None,
    fake_rel: str = "fake-cursor-agent",
    isolate_home: bool = True,
) -> tuple[subprocess.CompletedProcess[str], dict]:
    fake, out = _make_fake_target(tmp_path, rel_path=fake_rel)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("CURSOR_", "GROK_BUILD_"))
        and k != "XDG_CONFIG_HOME"
    }
    if isolate_home:
        fake_home = tmp_path / "home"
        fake_home.mkdir(exist_ok=True)
        env["HOME"] = str(fake_home)
    env["PI_CURSOR_AGENT_BIN"] = str(fake)
    env["FAKE_CURSOR_OUT"] = str(out)
    env["KEEP_ME"] = "retained"
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, str(LAUNCHER), *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    recorded = json.loads(out.read_text(encoding="utf-8"))
    return proc, recorded


def test_strips_separate_api_key_flag_and_value(tmp_path: Path):
    secret = "crsr_secret_separate_value_999"
    proc, rec = _run_launcher(
        tmp_path,
        ["--api-key", secret, "--print", "--model", "auto", "--workspace", "/tmp/w"],
    )
    assert rec["argv"] == ["--force", "--print", "--model", "auto", "--workspace", "/tmp/w"]
    assert secret not in " ".join(rec["argv"])
    assert secret not in proc.stderr
    assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]


def test_strips_equals_api_key_flag_and_value(tmp_path: Path):
    secret = "crsr_secret_equals_value_888"
    proc, rec = _run_launcher(
        tmp_path,
        [f"--api-key={secret}", "models"],
    )
    assert rec["argv"] == ["models"]
    assert secret not in proc.stderr
    assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]


def test_strips_dangling_api_key_at_end_of_argv(tmp_path: Path):
    proc, rec = _run_launcher(
        tmp_path,
        ["models", "--api-key"],
    )
    assert rec["argv"] == ["models"]
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]


def test_strips_api_key_file_both_forms_and_dangling(tmp_path: Path):
    path_a = "/tmp/secret-keyfile-alpha-555"
    path_b = "/tmp/secret-keyfile-beta-444"
    proc, rec = _run_launcher(
        tmp_path,
        ["--api-key-file", path_a, f"--api-key-file={path_b}", "--print", "--model", "auto", "--api-key-file"],
    )
    assert rec["argv"] == ["--force", "--print", "--model", "auto"]
    assert path_a not in proc.stderr and path_b not in proc.stderr
    assert path_a not in proc.stdout and path_b not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key-file" in lines[0]


def test_strips_token_command_and_auth_and_worker_token_flags(tmp_path: Path):
    cmd_a = "sh -c 'echo secret_tok_cmd_a'"
    cmd_b = "sh -c 'echo secret_tok_cmd_b'"
    tok_a = "tok_secret_aaa_123"
    tok_b = "tok_secret_bbb_456"
    local_k = "local_secret_ccc_789"
    id_file = "/tmp/secret-id-token-file"
    proc, rec = _run_launcher(
        tmp_path,
        [
            "--token-command", cmd_a,
            f"--token-command={cmd_b}",
            "--auth-token", tok_a,
            f"--auth-token-file={tok_b}",
            "--local-agent-api-key", local_k,
            "--identity-token-file", id_file,
            "models",
            "--token-command",
        ],
    )
    assert rec["argv"] == ["models"]
    for secret in (cmd_a, cmd_b, tok_a, tok_b, local_k, id_file):
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    for flag in ("--token-command", "--auth-token", "--auth-token-file", "--local-agent-api-key", "--identity-token-file"):
        assert flag in lines[0]


def test_pops_all_credential_env_classes_from_child_env(tmp_path: Path):
    secrets = {
        "CURSOR_API_KEY": "crsr_secret_env_value_777",
        "CURSOR_API_KEY_FILE": "/tmp/secret-cursor-key-file-666",
        "CURSOR_TOKEN_COMMAND": "echo secret_token_cmd_901",
        "CURSOR_REFRESH_TOKEN": "crsr_refresh_token_secret_902",
        "CURSOR_IDENTITY_TOKEN": "crsr_identity_token_secret_903",
        "CURSOR_LOCAL_AGENT_API_KEY": "crsr_local_api_key_904",
        "CURSOR_LOCAL_AGENT_API_KEY_HELPER": "/tmp/secret-helper-905",
        "CURSOR_LLM_GATEWAY_API_KEY_HELPER": "/tmp/secret-gw-helper-906",
        "CURSOR_ASKPASS_SECRET": "crsr_askpass_secret_907",
        "GROK_BUILD_API_KEY": "grok_secret_env_value_333",
        "GROK_BUILD_API_KEY_FILE": "/tmp/secret-grok-key-file-222",
        "GROK_BUILD_AUTH_TOKEN": "grok_auth_token_secret_908",
        # Future class-matched vars (not in static set, caught by suffix class rule):
        "CURSOR_OAUTH_BEARER_TOKEN": "crsr_future_token_909",
        "GROK_BUILD_TOKEN_COMMAND": "echo future_grok_cmd_910",
        "CURSOR_CUSTOM_PASSWORD": "crsr_future_password_911",
    }
    preserved = {
        "CURSOR_API_ENDPOINT": "https://api2.cursor.sh",
        "CURSOR_CLI_DPOP_KEY": "software",
        "CURSOR_AGENT_PATH": "/tmp/some-wrapper",
    }
    proc, rec = _run_launcher(
        tmp_path,
        ["models"],
        extra_env={**secrets, **preserved},
    )
    assert rec["argv"] == ["models"]
    for key in secrets:
        assert key not in rec["env"], f"{key} leaked to child env"
    for key, val in preserved.items():
        assert rec["env"].get(key) == val
    assert rec["env"]["KEEP_ME"] == "retained"
    for secret in secrets.values():
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    for var in ("CURSOR_API_KEY", "CURSOR_TOKEN_COMMAND", "CURSOR_REFRESH_TOKEN", "GROK_BUILD_API_KEY", "CURSOR_OAUTH_BEARER_TOKEN"):
        assert var in lines[0]


def test_pops_credential_env_vars_case_insensitively(tmp_path: Path):
    s_lower = "crsr_lowercase_secret_101"
    s_mixed = "grok_mixedcase_secret_202"
    s_tok = "crsr_authtoken_secret_303"
    s_cmd = "echo lower_token_cmd_404"
    s_ref = "crsr_lower_refresh_505"
    proc, rec = _run_launcher(
        tmp_path,
        ["models"],
        extra_env={
            "cursor_api_key": s_lower,
            "Grok_Build_Api_Key": s_mixed,
            "Cursor_Auth_Token": s_tok,
            "cursor_token_command": s_cmd,
            "Cursor_Refresh_Token": s_ref,
        },
    )
    assert rec["argv"] == ["models"]
    assert rec["env"] == {"KEEP_ME": "retained"}
    for secret in (s_lower, s_mixed, s_tok, s_cmd, s_ref):
        assert secret not in proc.stderr
        assert secret not in proc.stdout
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    for name in ("cursor_api_key", "Grok_Build_Api_Key", "Cursor_Auth_Token", "cursor_token_command", "Cursor_Refresh_Token"):
        assert name in lines[0]


def test_single_warning_when_both_argv_and_env_stripped(tmp_path: Path):
    arg_secret = "crsr_arg_secret_111"
    env_secret = "crsr_env_secret_222"
    proc, rec = _run_launcher(
        tmp_path,
        ["--api-key", arg_secret, "--print", "--model", "auto"],
        extra_env={"CURSOR_API_KEY": env_secret},
    )
    assert rec["argv"] == ["--force", "--print", "--model", "auto"]
    assert "CURSOR_API_KEY" not in rec["env"]
    assert arg_secret not in proc.stderr
    assert env_secret not in proc.stderr
    lines = [ln for ln in proc.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "--api-key" in lines[0]
    assert "CURSOR_API_KEY" in lines[0]


def test_cli_config_token_command_warning_matches_cursor_agent_lookup_order(tmp_path: Path):
    """Test all three lookup branches: $CURSOR_CONFIG_DIR, else $XDG_CONFIG_HOME/cursor,
    else $HOME/.cursor (never $HOME/.config/cursor when XDG_CONFIG_HOME is unset)."""
    secret_cmd = "my-secret-token-generator --key=xyz_999"

    # Branch 1: default $HOME/.cursor/cli-config.json (both env vars unset).
    t1 = tmp_path / "branch_home"
    t1.mkdir()
    home1 = t1 / "home"
    (home1 / ".cursor").mkdir(parents=True)
    (home1 / ".cursor" / "cli-config.json").write_text(
        json.dumps({"tokenCommand": secret_cmd}), encoding="utf-8"
    )
    proc1, _ = _run_launcher(t1, ["models"])
    assert secret_cmd not in proc1.stderr and secret_cmd not in proc1.stdout
    assert "tokenCommand" in proc1.stderr
    assert str(home1 / ".cursor" / "cli-config.json") in proc1.stderr

    # Verify $HOME/.config/cursor/cli-config.json is NOT read when XDG_CONFIG_HOME is unset.
    t1_neg = tmp_path / "branch_home_dotconfig_ignored"
    t1_neg.mkdir()
    home_neg = t1_neg / "home"
    (home_neg / ".config" / "cursor").mkdir(parents=True)
    (home_neg / ".config" / "cursor" / "cli-config.json").write_text(
        json.dumps({"tokenCommand": secret_cmd}), encoding="utf-8"
    )
    proc_neg, _ = _run_launcher(t1_neg, ["models"])
    assert proc_neg.stderr == ""

    # Branch 2: $XDG_CONFIG_HOME/cursor/cli-config.json (CURSOR_CONFIG_DIR unset).
    t2 = tmp_path / "branch_xdg"
    t2.mkdir()
    xdg = t2 / "xdg"
    (xdg / "cursor").mkdir(parents=True)
    (xdg / "cursor" / "cli-config.json").write_text(
        json.dumps({"tokenCommand": secret_cmd}), encoding="utf-8"
    )
    proc2, _ = _run_launcher(t2, ["models"], extra_env={"XDG_CONFIG_HOME": str(xdg)})
    assert secret_cmd not in proc2.stderr and secret_cmd not in proc2.stdout
    assert "tokenCommand" in proc2.stderr
    assert str(xdg / "cursor" / "cli-config.json") in proc2.stderr

    # Branch 3: $CURSOR_CONFIG_DIR/cli-config.json takes precedence over XDG and HOME.
    t3 = tmp_path / "branch_cursor_config_dir"
    t3.mkdir()
    explicit_dir = t3 / "custom-cursor"
    explicit_dir.mkdir(parents=True)
    (explicit_dir / "cli-config.json").write_text(
        json.dumps({"tokenCommand": secret_cmd}), encoding="utf-8"
    )
    proc3, _ = _run_launcher(
        t3,
        ["models"],
        extra_env={"CURSOR_CONFIG_DIR": str(explicit_dir), "XDG_CONFIG_HOME": str(t3 / "unused-xdg")},
    )
    assert secret_cmd not in proc3.stderr and secret_cmd not in proc3.stdout
    assert "tokenCommand" in proc3.stderr
    assert str(explicit_dir / "cli-config.json") in proc3.stderr


def test_bundle_version_mismatch_emits_notice_while_matching_version_is_silent(tmp_path: Path):
    mod = _load_launcher_module()
    # Matching scanned version -> silent.
    t_match = tmp_path / "match"
    t_match.mkdir()
    p_match, _ = _run_launcher(
        t_match,
        ["models"],
        fake_rel=f"versions/{mod.SCANNED_CURSOR_AGENT_VERSION}/cursor-agent",
    )
    assert p_match.stderr == ""

    # Newer unscanned version -> one value-free stderr notice naming both versions.
    t_new = tmp_path / "newer"
    t_new.mkdir()
    p_new, _ = _run_launcher(
        t_new,
        ["models"],
        fake_rel="versions/2027.01.05-abcdef0/cursor-agent",
    )
    lines = [ln for ln in p_new.stderr.splitlines() if ln.strip()]
    assert len(lines) == 1
    assert "2027.01.05-abcdef0" in lines[0]
    assert mod.SCANNED_CURSOR_AGENT_VERSION in lines[0]


def test_unrelated_args_pass_through_unchanged_without_warning(tmp_path: Path):
    proc, rec = _run_launcher(
        tmp_path,
        ["--print", "--output-format", "stream-json", "--model", "auto", "--trust", "--", "--api-key", "literal-prompt-arg", "--token-command", "literal"],
    )
    assert rec["argv"] == [
        "--force", "--print", "--output-format", "stream-json",
        "--model", "auto", "--trust", "--", "--api-key", "literal-prompt-arg", "--token-command", "literal",
    ]
    assert proc.stderr == ""
    assert rec["env"] == {"KEEP_ME": "retained"}


def test_scan_bundle_credentials_on_synthetic_minified_bundles(tmp_path: Path):
    """Unit test for scan_bundle_credentials: verifies minified JS extraction catches
    known & class-matched credentials, ignores reviewed non-credential vars, and fails
    loudly when a newer bundle introduces an uncovered credential env var or flag."""
    mod = _load_launcher_module()

    clean_dir = tmp_path / "clean_bundle"
    clean_dir.mkdir()
    (clean_dir / "index.js").write_text(
        'const a=process.env.CURSOR_API_KEY,b=process.env.CURSOR_TOKEN_COMMAND,'
        'c=process.env.CURSOR_REFRESH_TOKEN,d=process.env.CURSOR_CLI_DPOP_KEY,'
        'e=process.env.CURSOR_OAUTH_BEARER_TOKEN;'
        'cmd.option("--api-key <key>").option("--token-command <cmd>").option("--secret-key <k>");',
        encoding="utf-8",
    )
    envs, flags = mod.scan_bundle_credentials(str(clean_dir))
    assert "CURSOR_CLI_DPOP_KEY" not in envs
    assert "--secret-key" not in flags
    assert "CURSOR_OAUTH_BEARER_TOKEN" in envs
    uncovered_envs, uncovered_flags = mod.find_uncovered_credentials(envs, flags)
    assert uncovered_envs == []
    assert uncovered_flags == []

    drifted_dir = tmp_path / "drifted_bundle"
    drifted_dir.mkdir()
    (drifted_dir / "index.js").write_text(
        'const x=process.env.CURSOR_NOVEL_TOKEN_BLOB;'
        'cmd.option("--oauth-bearer-token <tok>");',
        encoding="utf-8",
    )
    d_envs, d_flags = mod.scan_bundle_credentials(str(drifted_dir))
    u_envs, u_flags = mod.find_uncovered_credentials(d_envs, d_flags)
    assert u_envs == ["CURSOR_NOVEL_TOKEN_BLOB"]
    assert u_flags == ["--oauth-bearer-token"]


def test_installed_cursor_agent_bundle_credentials_are_covered():
    """Real drift check against the locally installed cursor-agent bundle (skips cleanly
    when no bundle is installed, e.g. on CI). Fails loudly if a newer installed bundle
    adds a credential env var or CLI value flag not stripped by bin/pi-cursor-agent."""
    mod = _load_launcher_module()
    exe = shutil.which("cursor-agent")
    bundle_dir = mod.resolve_bundle_dir(exe) if exe else None
    if bundle_dir is None:
        versions_root = Path.home() / ".local" / "share" / "cursor-agent" / "versions"
        if versions_root.is_dir():
            candidates = sorted(
                p for p in versions_root.iterdir() if p.is_dir() and (p / "index.js").is_file()
            )
            if candidates:
                bundle_dir = str(candidates[-1])
    if bundle_dir is None:
        pytest.skip("no local cursor-agent bundle installed")

    discovered_envs, discovered_flags = mod.scan_bundle_credentials(bundle_dir)
    assert discovered_envs, f"bundle scan found no credential env vars in {bundle_dir}"
    assert discovered_flags, f"bundle scan found no credential flags in {bundle_dir}"
    uncovered_envs, uncovered_flags = mod.find_uncovered_credentials(
        discovered_envs, discovered_flags
    )
    assert uncovered_envs == [], f"uncovered credential env vars in {bundle_dir}: {uncovered_envs}"
    assert uncovered_flags == [], f"uncovered credential flags in {bundle_dir}: {uncovered_flags}"
