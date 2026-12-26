"""ade-worker-run --mcp (docs/mcp-on-demand.md 11.2 part 1): registry, generated config, profile rewrite, conflict rule."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bin"))
import ade_mcp_on_demand as m  # noqa: E402

REG = {"chrome-devtools": {"command": "npx", "args": ["-y", "chrome-devtools-mcp@latest"]}}


def ready(*ids: str) -> Any:
    return lambda: [{"provider": i, "enabled": True, "status": "ready"} for i in ids]


def apply(rest: list[str], names: list[str], cat: Any, tmp: Path, has: bool = False) -> list[str]:
    return m.apply(rest, names, cat, reg=REG, user_has=lambda _p, _n: has, directory=tmp, note=lambda _s: None)


def test_registry_ships_chrome_devtools_without_env() -> None:
    reg = m.load_registry()
    assert reg["chrome-devtools"]["command"] == "npx" and "--autoConnect" in reg["chrome-devtools"]["args"]
    assert "env" not in json.dumps(m.claude_config(reg, ["chrome-devtools"]))


def test_registry_ships_extrabar_on_demand_and_codex_template_omits_it() -> None:
    reg = m.load_registry()
    assert reg["extrabar"] == {"command": "/Applications/ExtraBar.app/Contents/Helpers/extrabar-mcp", "args": []}
    assert "extrabar" not in (ROOT / "agents" / "codex" / "config.toml.tmpl").read_text()


def test_registry_rejects_env_and_bad_entries(tmp_path: Path) -> None:
    bad = tmp_path / "r.toml"
    _ = bad.write_text('[servers.x]\ncommand = "c"\nenv = { K = "v" }\n')
    with pytest.raises(m.McpError):
        m.load_registry(bad)
    _ = bad.write_text("[servers.x]\nargs = []\n")
    with pytest.raises(m.McpError):
        m.load_registry(bad)


def test_generated_claude_config_is_mode_600_and_atomic(tmp_path: Path) -> None:
    path = m.write_claude_config(REG, ["chrome-devtools"], tmp_path / "mcp")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    data = json.loads(path.read_text())
    assert data == {"mcpServers": {"chrome-devtools": {"type": "stdio", "command": "npx", "args": REG["chrome-devtools"]["args"]}}}
    assert [p.name for p in path.parent.iterdir()] == ["chrome-devtools.json"]  # no temp file left


def test_provider_is_rewritten_to_the_profile_keeping_the_model(tmp_path: Path) -> None:
    rest = ["--provider", "claude/claude-sonnet-5-5", "--thinking", "high", "brief"]
    out = apply(rest, ["chrome-devtools"], ready("claude-mcp-chrome-devtools"), tmp_path)
    assert out == ["--provider", "claude-mcp-chrome-devtools/claude-sonnet-5-5", "--thinking", "high", "brief"]
    out = apply(["--provider=codex", "brief"], ["chrome-devtools"], ready("codex-mcp-chrome-devtools"), tmp_path)
    assert out == ["--provider=codex-mcp-chrome-devtools", "brief"]


def test_missing_profile_refuses_with_a_snippet_and_writes_the_config(tmp_path: Path) -> None:
    with pytest.raises(m.McpError) as e:
        apply(["--provider", "claude", "brief"], ["chrome-devtools"], ready(), tmp_path)
    msg = str(e.value)
    assert "claude-mcp-chrome-devtools" in msg and "--mcp-config" in msg and "agents.providers" in msg
    assert (tmp_path / "chrome-devtools.json").is_file()
    for row in ({"status": "error"}, {"status": "ready", "error": "x"}, {"status": "ready", "enabled": False}):  # listed but not usable
        with pytest.raises(m.McpError):
            apply(["--provider", "claude", "b"], ["chrome-devtools"],
                  lambda row=row: [{"provider": "claude-mcp-chrome-devtools", "enabled": True, **row}], tmp_path)


def test_codex_profile_carries_the_whole_server() -> None:
    """898 LOW 3: with no [mcp_servers.NAME] table the profile still defines command and args, not just enabled."""
    entry = m.profile_entry("codex", ["chrome-devtools"], Path("-"), REG)
    cmd = entry["command"]
    assert entry["extends"] == "codex" and cmd[0] == "codex"
    assert 'mcp_servers.chrome-devtools.command="npx"' in cmd and "mcp_servers.chrome-devtools.enabled=true" in cmd
    assert 'mcp_servers.chrome-devtools.args=["-y", "chrome-devtools-mcp@latest"]' in cmd


def test_server_already_in_user_scope_adds_nothing(tmp_path: Path) -> None:
    seen: list[str] = []
    rest = ["--provider", "claude", "brief"]
    out = m.apply(rest, ["chrome-devtools"], ready(), reg=REG, user_has=lambda _p, _n: True, directory=tmp_path, note=seen.append)
    assert out == rest and "user scope" in seen[0]


def test_usage_errors(tmp_path: Path) -> None:
    with pytest.raises(m.McpError):
        apply(["--provider", "claude", "b"], ["nope"], ready(), tmp_path)  # unknown name
    with pytest.raises(m.McpError):
        apply(["b"], ["chrome-devtools"], ready(), tmp_path)  # no --provider
    with pytest.raises(m.McpError):
        apply(["--provider", "hermes", "b"], ["chrome-devtools"], ready(), tmp_path)  # unsupported provider
    assert apply(["--provider", "claude", "b"], [], ready(), tmp_path) == ["--provider", "claude", "b"]  # no --mcp: untouched


def test_user_scope_reads_key_names_only(tmp_path: Path) -> None:
    cj, tj = tmp_path / "c.json", tmp_path / "c.toml"
    _ = cj.write_text(json.dumps({"mcpServers": {"chrome-devtools": {"command": "npx", "env": {"K": "secret"}}}}))
    _ = tj.write_text('[mcp_servers.chrome-devtools]\ncommand = "npx"\nenabled = false\n[mcp_servers.other]\ncommand = "x"\n')
    assert m.user_scope_has("claude", "chrome-devtools", cj, tj) and not m.user_scope_has("claude", "nope", cj, tj)
    assert not m.user_scope_has("codex", "chrome-devtools", cj, tj)  # enabled = false is on demand, not present
    assert m.user_scope_has("codex", "other", cj, tj)
    assert not m.user_scope_has("claude", "x", tmp_path / "missing.json", tj)


def test_worker_run_rejects_an_unknown_mcp_name_with_exit_2() -> None:
    r = subprocess.run([sys.executable, str(ROOT / "bin" / "ade-worker-run"), "--lead", "00000000-0000-4000-8000-000000000000",
                        "--slice", "s", "--mcp", "no-such-server", "--", "--provider", "claude", "brief"],
                       capture_output=True, text=True, env=dict(os.environ))
    assert r.returncode == 2 and "unknown --mcp name" in r.stderr


def test_registry_names_are_kebab_and_a_set_never_collides_with_one_name(tmp_path: Path) -> None:
    """898 LOW 2: {"chrome", "devtools"} used to share the id and file of "chrome-devtools"; odd keys escaped the state dir."""
    for key in ("../x", "a/b", "A", "a=b", "a_b", "a--b"):
        bad = tmp_path / "r.toml"
        _ = bad.write_text(f'[servers."{key}"]\ncommand = "c"\n')
        with pytest.raises(m.McpError):
            m.load_registry(bad)
    assert m.profile_id("claude", ["chrome", "devtools"]) != m.profile_id("claude", ["chrome-devtools"])
    assert m.config_path(["chrome", "devtools"], tmp_path) != m.config_path(["chrome-devtools"], tmp_path)


def test_a_refused_launch_never_overwrites_the_live_config(tmp_path: Path) -> None:
    """898 LOW 4: workers read the generated file; only `snippet --write` replaces it."""
    live = tmp_path / "chrome-devtools.json"
    _ = live.write_text('{"mcpServers": {"chrome-devtools": {"command": "other"}}}\n')
    with pytest.raises(m.McpError) as e:
        apply(["--provider", "claude", "b"], ["chrome-devtools"], ready(), tmp_path)
    assert "other" in live.read_text() and "differs" in str(e.value)
    ok = tmp_path / "ok"
    with pytest.raises(m.McpError):
        apply(["--provider", "claude", "b"], ["chrome-devtools"], ready(), ok)
    assert (ok / "chrome-devtools.json").is_file()  # an absent file is created, so the printed profile points at something


def test_registry_rejects_non_dict_servers_recursion_and_nul_bytes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bad = tmp_path / "r.toml"
    _ = bad.write_text('servers = ["x"]\n', encoding="utf-8")
    with pytest.raises(m.McpError, match="`servers` must be a table"):
        m.load_registry(bad)

    _ = bad.write_text('[servers.x]\ncommand = "cmd\\u0000bad"\n', encoding="utf-8")
    with pytest.raises(m.McpError, match="NUL byte"):
        m.load_registry(bad)

    _ = bad.write_text('[servers.x]\ncommand = "cmd"\nargs = ["ok", "a\\u0000b"]\n', encoding="utf-8")
    with pytest.raises(m.McpError, match="NUL byte"):
        m.load_registry(bad)

    _ = bad.write_text('[servers.x]\ncommand = "cmd"\n', encoding="utf-8")

    def boom(_s: str) -> Any:
        raise RecursionError("too deep")

    monkeypatch.setattr(m.tomllib, "loads", boom)
    with pytest.raises(m.McpError, match="too deep"):
        m.load_registry(bad)

    monkeypatch.setattr(m.tomllib, "loads", lambda _s: ["not-a-dict"])
    with pytest.raises(m.McpError, match="TOML table"):
        m.load_registry(bad)


def test_write_claude_config_fchmod_fsync_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []
    real_fchmod = os.fchmod
    real_fdopen = os.fdopen
    real_fsync = os.fsync
    real_replace = os.replace
    real_chmod = os.chmod

    def spy_fchmod(fd: int, mode: int) -> None:
        assert mode == 0o600
        events.append("fchmod")
        real_fchmod(fd, mode)

    def spy_fdopen(*args: Any, **kwargs: Any) -> Any:
        events.append("fdopen")
        return real_fdopen(*args, **kwargs)

    def spy_fsync(fd: int) -> None:
        events.append("fsync")
        real_fsync(fd)

    def spy_replace(src: Any, dst: Any) -> None:
        events.append("replace")
        real_replace(src, dst)

    def fail_chmod(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("post-close os.chmod must not be called")

    monkeypatch.setattr(os, "fchmod", spy_fchmod)
    monkeypatch.setattr(os, "fdopen", spy_fdopen)
    monkeypatch.setattr(os, "fsync", spy_fsync)
    monkeypatch.setattr(os, "replace", spy_replace)
    monkeypatch.setattr(os, "chmod", fail_chmod)

    d = tmp_path / "mcp"
    path = m.write_claude_config(REG, ["chrome-devtools"], d)
    assert events == ["fchmod", "fdopen", "fsync", "replace"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    monkeypatch.setattr(os, "chmod", real_chmod)

    for fail_step in ("fchmod", "fdopen", "replace"):
        monkeypatch.setattr(os, "fchmod", real_fchmod)
        monkeypatch.setattr(os, "fdopen", real_fdopen)
        monkeypatch.setattr(os, "fsync", real_fsync)
        monkeypatch.setattr(os, "replace", real_replace)
        closed_fds: list[int] = []
        created_fds: list[int] = []
        real_mkstemp = m.tempfile.mkstemp
        real_close = os.close

        def spy_mkstemp(*args: Any, _mk: Any = real_mkstemp, _fds: list[int] = created_fds, **kwargs: Any) -> tuple[int, str]:
            fd, name = _mk(*args, **kwargs)
            _fds.append(fd)
            return fd, name

        def spy_close(fd: int, _cl: Any = real_close, _closed: list[int] = closed_fds) -> None:
            _closed.append(fd)
            _cl(fd)

        def boom(*_args: Any, _step: str = fail_step, **_kwargs: Any) -> Any:
            raise OSError(f"{_step} failed")

        monkeypatch.setattr(m.tempfile, "mkstemp", spy_mkstemp)
        monkeypatch.setattr(os, "close", spy_close)
        monkeypatch.setattr(os, fail_step, boom)

        target_dir = tmp_path / f"fail-{fail_step}"
        with pytest.raises(OSError, match=f"{fail_step} failed"):
            m.write_claude_config(REG, ["chrome-devtools"], target_dir)
        assert list(target_dir.iterdir()) == []
        if fail_step in ("fchmod", "fdopen"):
            assert closed_fds == created_fds
        else:
            assert closed_fds == []


def test_user_scope_has_handles_malformed_recursion_and_bad_utf8(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cj, tj = tmp_path / "c.json", tmp_path / "c.toml"

    _ = cj.write_text("[]", encoding="utf-8")
    assert not m.user_scope_has("claude", "chrome-devtools", cj, tj)

    _ = cj.write_text('{"mcpServers": ["chrome-devtools"]}', encoding="utf-8")
    assert not m.user_scope_has("claude", "chrome-devtools", cj, tj)

    _ = tj.write_text('mcp_servers = ["chrome-devtools"]\n', encoding="utf-8")
    assert not m.user_scope_has("codex", "chrome-devtools", cj, tj)

    _ = cj.write_bytes(b'{"mcpServers": {"chrome-devtools": {"note": "\xff"}}}')
    assert m.user_scope_has("claude", "chrome-devtools", cj, tj)

    _ = tj.write_bytes(b'[mcp_servers.chrome-devtools]\ncommand = "\xff"\n')
    assert m.user_scope_has("codex", "chrome-devtools", cj, tj)

    def boom(_s: str) -> Any:
        raise RecursionError("nested")

    monkeypatch.setattr(m.json, "loads", boom)
    assert not m.user_scope_has("claude", "chrome-devtools", cj, tj)

    monkeypatch.setattr(m.tomllib, "loads", boom)
    assert not m.user_scope_has("codex", "chrome-devtools", cj, tj)

    monkeypatch.setattr(m.tomllib, "loads", lambda _s: ["not-a-dict"])
    assert not m.user_scope_has("codex", "chrome-devtools", cj, tj)


def test_apply_rejects_bad_names_and_handles_unreadable_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(m.McpError, match="sequence of strings"):
        apply(["--provider", "claude", "b"], "chrome-devtools", ready(), tmp_path)  # type: ignore[arg-type]
    with pytest.raises(m.McpError, match="sequence of strings"):
        apply(["--provider", "claude", "b"], "", ready(), tmp_path)  # type: ignore[arg-type]
    with pytest.raises(m.McpError, match="sequence of strings"):
        apply(["--provider", "claude", "b"], [123], ready(), tmp_path)  # type: ignore[list-item]

    live = tmp_path / "chrome-devtools.json"
    _ = live.write_text('{"mcpServers": {}}\n', encoding="utf-8")
    real_read_text = Path.read_text

    def spy_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == live:
            raise PermissionError("unreadable")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", spy_read_text)
    with pytest.raises(m.McpError) as e:
        apply(["--provider", "claude", "b"], ["chrome-devtools"], ready(), tmp_path)
    assert f"NOTE: {live} exists and could not be read; `snippet NAME claude --write` replaces it." in str(e.value)


def test_main_handles_oserror_and_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(m, "load_registry", lambda: REG)

    def fail_os(*_args: Any, **_kwargs: Any) -> Path:
        raise OSError("disk full")

    monkeypatch.setattr(m, "write_claude_config", fail_os)
    assert m.main(["snippet", "chrome-devtools", "claude", "--write"]) == 2
    assert "disk full" in capsys.readouterr().err

    def fail_kb(*_args: Any, **_kwargs: Any) -> Path:
        raise KeyboardInterrupt()

    monkeypatch.setattr(m, "write_claude_config", fail_kb)
    assert m.main(["snippet", "chrome-devtools", "claude", "--write"]) == 130
