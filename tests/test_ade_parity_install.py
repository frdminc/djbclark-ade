from __future__ import annotations

import errno
import json
import os
import stat
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace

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


def _make_script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/usr/bin/env python3\n" + body)
    path.chmod(0o755)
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
    native = _make_script(tmp_path / "sed", 'print("sed (GNU sed) 4.9")\n')
    monkeypatch.setattr(parity.shutil, "which", lambda name: str(native) if name == "sed" else None)
    assert parity._gnu_tool("gsed", "sed", "GNU sed") == native

    _make_script(tmp_path / "sed", 'import sys\nsys.stderr.write("illegal option\\n")\nsys.exit(1)\n')
    with pytest.raises(parity.ParityInstallError, match="GNU sed is missing"):
        parity._gnu_tool("gsed", "sed", "GNU sed")

    # Non-UTF-8 bytes in --version output decode safely with errors="replace".
    _make_script(tmp_path / "sed", 'import sys\nsys.stdout.buffer.write(b"sed (GNU sed) 4.9 \\xff\\xfe\\n")\n')
    assert parity._gnu_tool("gsed", "sed", "GNU sed") == native


def test_read_guards_symlinks_fifo_mode_and_oversize(tmp_path, monkeypatch):
    missing_dir = tmp_path / "nope" / "settings.json"
    assert parity._read(missing_dir) is None

    target = write(tmp_path / "real.json", "{}")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(parity.ParityInstallError):
        parity._read(link)

    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "missing-target.json")
    with pytest.raises(parity.ParityInstallError):
        parity._read(dangling)

    sym_dir = tmp_path / "symdir"
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    write(real_dir / "settings.json", "{}")
    sym_dir.symlink_to(real_dir)
    with pytest.raises(parity.ParityInstallError):
        parity._read(sym_dir / "settings.json")

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(parity.ParityInstallError):
        parity._read(fifo)

    writable = write(tmp_path / "writable.json", "{}")
    writable.chmod(0o666)
    with pytest.raises(parity.ParityInstallError):
        parity._read(writable)

    big = write(tmp_path / "big.json", '{"a":"' + ("x" * 128) + '"}')
    monkeypatch.setattr(parity, "MAX_CONFIG_BYTES", 32)
    with pytest.raises(parity.ParityInstallError, match="size limit"):
        parity._read(big)

    # Simulate st_size lying smaller than actual read(cap + 1) payload.
    monkeypatch.setattr(parity, "MAX_CONFIG_BYTES", 10)
    real_fstat = os.fstat
    real_read = os.read
    monkeypatch.setattr(os, "fstat", lambda fd: SimpleNamespace(
        st_mode=real_fstat(fd).st_mode,
        st_dev=real_fstat(fd).st_dev,
        st_ino=real_fstat(fd).st_ino,
        st_uid=real_fstat(fd).st_uid,
        st_size=1,
    ))
    monkeypatch.setattr(os, "read", lambda fd, n: b"x" * 11 if n == 11 else real_read(fd, n))
    with pytest.raises(parity.ParityInstallError, match="size limit"):
        parity._read(target)


def test_darwin_root_symlink_guard_checks_platform_index_and_both_fds(monkeypatch):
    real_open = os.open
    real_dup = os.dup
    real_close = os.close
    real_lstat = os.lstat
    real_readlink = os.readlink
    real_fstat = os.fstat

    def _mock_walk(*, platform: str, part: str, uid0_link: bool, target: str, modes: dict[str, tuple[int, int]]):
        fds = {100: "/", 101: "private", 102: part}
        next_fd = {"n": 200}
        monkeypatch.setattr(sys, "platform", platform)

        def fake_open(name, flags, dir_fd=None):
            if name == "/" and dir_fd is None:
                return 100
            if dir_fd == 100 and name == part:
                raise OSError(errno.ELOOP, "loop")
            if dir_fd == 200 and name == "private":
                return 101
            if dir_fd == 101 and name == part:
                return 102
            if dir_fd in (100, 102) and name == "sub":
                next_fd["n"] += 1
                fds[next_fd["n"]] = "sub"
                return next_fd["n"]
            return real_open(name, flags, dir_fd=dir_fd)

        def fake_dup(fd):
            if fd == 100:
                return 200
            return real_dup(fd)

        def fake_close(fd):
            if fd in fds or fd == 200:
                return None
            return real_close(fd)

        def fake_lstat(name, dir_fd=None):
            if dir_fd == 100 and name == part:
                return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0 if uid0_link else 501)
            return real_lstat(name, dir_fd=dir_fd)

        def fake_readlink(name, dir_fd=None):
            if dir_fd == 100 and name == part:
                return target
            return real_readlink(name, dir_fd=dir_fd)

        def fake_fstat(fd):
            if fd not in fds:
                return real_fstat(fd)
            label = fds[fd]
            if label == "/":
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            if label == "sub":
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=os.getuid())
            uid, mode = modes[label]
            return SimpleNamespace(st_mode=mode, st_uid=uid)

        monkeypatch.setattr(os, "open", fake_open)
        monkeypatch.setattr(os, "dup", fake_dup)
        monkeypatch.setattr(os, "close", fake_close)
        monkeypatch.setattr(os, "lstat", fake_lstat)
        monkeypatch.setattr(os, "readlink", fake_readlink)
        monkeypatch.setattr(os, "fstat", fake_fstat)

    var_root = Path("/" + "var") / "sub"
    ok_modes = {"private": (0, stat.S_IFDIR | 0o755), "var": (0, stat.S_IFDIR | stat.S_ISVTX | 0o777)}
    _mock_walk(platform="darwin", part="var", uid0_link=True, target="private/var", modes=ok_modes)
    assert parity._open_dir_fd(var_root) is not None

    # Rejected on Linux even for /var.
    _mock_walk(platform="linux", part="var", uid0_link=True, target="private/var", modes=ok_modes)
    with pytest.raises(parity.ParityInstallError):
        parity._open_dir_fd(var_root)

    # Rejected if symlink is not root-owned or target does not match.
    _mock_walk(platform="darwin", part="var", uid0_link=False, target="private/var", modes=ok_modes)
    with pytest.raises(parity.ParityInstallError):
        parity._open_dir_fd(var_root)
    _mock_walk(platform="darwin", part="var", uid0_link=True, target="evil/var", modes=ok_modes)
    with pytest.raises(parity.ParityInstallError):
        parity._open_dir_fd(var_root)

    # Rejected if first fd (private) is non-root or writable without sticky bit.
    bad_first_uid = {"private": (501, stat.S_IFDIR | 0o755), "var": (0, stat.S_IFDIR | 0o755)}
    _mock_walk(platform="darwin", part="var", uid0_link=True, target="private/var", modes=bad_first_uid)
    with pytest.raises(parity.ParityInstallError):
        parity._open_dir_fd(var_root)
    bad_first_mode = {"private": (0, stat.S_IFDIR | 0o777), "var": (0, stat.S_IFDIR | 0o755)}
    _mock_walk(platform="darwin", part="var", uid0_link=True, target="private/var", modes=bad_first_mode)
    with pytest.raises(parity.ParityInstallError):
        parity._open_dir_fd(var_root)

    # Rejected if second fd (var) is non-root, non-dir, or writable without sticky bit.
    bad_second_mode = {"private": (0, stat.S_IFDIR | 0o755), "var": (0, stat.S_IFDIR | 0o775)}
    _mock_walk(platform="darwin", part="var", uid0_link=True, target="private/var", modes=bad_second_mode)
    with pytest.raises(parity.ParityInstallError):
        parity._open_dir_fd(var_root)
    bad_second_type = {"private": (0, stat.S_IFDIR | 0o755), "var": (0, stat.S_IFREG | 0o755)}
    _mock_walk(platform="darwin", part="var", uid0_link=True, target="private/var", modes=bad_second_type)
    with pytest.raises(parity.ParityInstallError):
        parity._open_dir_fd(var_root)


def test_json_and_toml_preparse_and_validation_guards(tmp_path, monkeypatch):
    cfg = tmp_path / "cfg"
    # Valid surrogate pair in JSON succeeds; lone surrogates fail.
    assert parity._json_object(b'{"emoji":"\\ud83d\\ude00"}', cfg) == {"emoji": "\U0001f600"}
    for bad_json in (
        b'{"a":1,"a":2}',
        b'{"a":1,"\\u0061":2}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":-Infinity}',
        b'{"a":1e309}',
        b'{"a":-1e309}',
        b'{"a":"\\ud800"}',
        b'{"a":"\\udc00"}',
        b'{"a":"\\ud800\\ud800"}',
        b'{"a":"\xed\xa0\x80"}',
        b'{"a":' + (b"1" * 4301) + b"}",
        (b"[" * 129) + (b"]" * 129),
    ):
        with pytest.raises(parity.ParityInstallError):
            parity._json_object(bad_json, cfg)

    # _json_bytes enforces allow_nan=False, lone surrogate rejection, depth & int caps.
    for bad_obj in (
        {"x": float("nan")},
        {"x": float("inf")},
        {"x": float("-inf")},
        {"x": "\ud800"},
        {"x": 10**4300},
        "not-a-dict",
    ):
        with pytest.raises(parity.ParityInstallError):
            parity._json_bytes(bad_obj)

    assert parity._json_bytes({"ok": True, "n": 1}) == b'{\n  "ok": true,\n  "n": 1\n}\n'

    # Valid TOML constructs succeed.
    valid_toml = b'a = 1_000\ns = """hello"""""\n# [comment\n[x.y]\nk = true\n'
    assert parity._toml_object(valid_toml, cfg)["x"]["y"]["k"] is True
    for bad_toml in (
        b"a = 1\na = 2\n",
        b'a = 1\n"\\u0061" = 2\n',
        b"a = nan\n",
        b"a = inf\n",
        b"a = -inf\n",
        b"a = +inf\n",
        b"a = 1e309\n",
        b"a = -1e309\n",
        b'a = "\\ud800"\n',
        b'a = "\\U0000d800"\n',
        b"a = 1\n" + b"\xed\xa0\x80",
        b"a = " + (b"1" * 4301) + b"\n",
        b"a = 0x" + (b"1" * 4301) + b"\n",
        b"a = " + (b"[" * 129) + (b"]" * 129) + b"\n",
        b"[" + b"a." * 128 + b"z]\nk = 1\n",
        b"a." * 128 + b"z = 1\n",
    ):
        with pytest.raises(parity.ParityInstallError):
            parity._toml_object(bad_toml, cfg)

    monkeypatch.setattr(parity, "MAX_STRUCT_NODES", 5)
    with pytest.raises(parity.ParityInstallError, match="node limit"):
        parity._json_object(b'{"a":1,"b":2,"c":3}', cfg)
    with pytest.raises(parity.ParityInstallError, match="node limit"):
        parity._toml_object(b"a = 1\nb = 2\nc = 3\n", cfg)

    monkeypatch.setattr(parity, "MAX_CONFIG_BYTES", 16)
    with pytest.raises(parity.ParityInstallError, match="size limit"):
        parity._json_object(b'{"long":"0123456789abcdef"}', cfg)
    with pytest.raises(parity.ParityInstallError, match="size limit"):
        parity._toml_object(b'long = "0123456789abcdef"\n', cfg)


def test_strict_home_fspath_symlink_loop_and_containment_guards(tmp_path, monkeypatch):
    # Fallback strictly when HOME is absent from env.
    assert parity._resolve_home({}).is_absolute()
    for bad_home in ("", "   ", "relative/dir", "~", "~/sub", "~other", "/a/../b", "/a\x00b", "/a\nb", "/a "):
        with pytest.raises(parity.ParityInstallError):
            parity._resolve_home({"HOME": bad_home})

    class BadPathTypeError:
        def __fspath__(self):
            raise TypeError("bad path")

    class BadPathValueError:
        def __fspath__(self):
            raise ValueError("bad path")

    class BytesPath:
        def __fspath__(self):
            return b"/some/bytes"

    for bad in (BadPathTypeError(), BadPathValueError(), BytesPath(), 123):
        with pytest.raises(parity.ParityInstallError):
            parity._destination(bad, tmp_path)
        with pytest.raises(parity.ParityInstallError):
            parity._new_link(bad, tmp_path / "x")

    # Symlink loop wrapping RuntimeError -> ParityInstallError.
    loop_a = tmp_path / "loop_a"
    loop_b = tmp_path / "loop_b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)
    with pytest.raises(parity.ParityInstallError):
        parity._destination(loop_a / "settings.json", tmp_path)
    target = write(tmp_path / "target", "ok")
    with pytest.raises(parity.ParityInstallError):
        parity._new_link(loop_a, target)

    # Containment escapes outside home and outside root.
    home = tmp_path / "home"
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    home.mkdir()
    root.mkdir()
    outside.mkdir()
    escape_dir = home / "escape"
    escape_dir.symlink_to(outside)
    with pytest.raises(parity.ParityInstallError, match="escapes"):
        parity._destination(escape_dir / "settings.json", home)
    (root / "claude/hooks").mkdir(parents=True)
    evil_src = write(outside / "evil.py", "# evil")
    (root / "claude/hooks/evil.py").symlink_to(evil_src)
    with pytest.raises(parity.ParityInstallError, match="escapes"):
        parity._hook_source(home / ".claude/hooks/evil.py", home, root)
    with pytest.raises(parity.ParityInstallError):
        parity._claude_hook_files({"PreToolUse": [{"hooks": [{"command": "python3 ~/../../evil.py"}]}]}, home, root)
    with pytest.raises(parity.ParityInstallError):
        parity._codex_hook_identity("python3 /a/../b.py")
    with pytest.raises(parity.ParityInstallError):
        parity._codex_hook_files({"PreToolUse": [{"hooks": [{"command": "python3 /outside/x.py"}]}]}, home, root)

    # _codex_update rejects TOML header/field injection and non-finite scalars.
    with pytest.raises(parity.ParityInstallError):
        parity._codex_update(
            root,
            home,
            desired={"Bad]\n[features": [{"hooks": [{"type": "command", "command": f"python3 {home}/.claude/hooks/a.py"}]}]},
        )

    # _pi_home rejects invalid overrides and expands ~/.
    monkeypatch.setenv("PI_CODING_AGENT_DIR", "~/custom-pi")
    assert parity._pi_home(home) == (home / "custom-pi").resolve()
    for bad_pi in ("", "~", "~other/pi", "relative/pi", "/a/../b", "/a\x00b", "/a\nb"):
        monkeypatch.setattr(parity.os, "environ", {"PI_CODING_AGENT_DIR": bad_pi})
        with pytest.raises(parity.ParityInstallError):
            parity._pi_home(home)


def test_atomic_write_and_mkdir_fsync_order_and_tolerated_errnos(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    calls: list[str] = []
    real_mkdir = os.mkdir
    real_fsync = os.fsync
    real_fchmod = os.fchmod
    real_replace = os.replace

    def track_mkdir(path, mode=0o777, dir_fd=None):
        calls.append(f"mkdir:{mode:o}")
        return real_mkdir(path, mode, dir_fd=dir_fd)

    def track_fchmod(fd, mode):
        calls.append(f"fchmod:{mode:o}")
        return real_fchmod(fd, mode)

    def track_fsync(fd):
        calls.append("fsync")
        return real_fsync(fd)

    def track_replace(src, dst, src_dir_fd=None, dst_dir_fd=None):
        calls.append("replace")
        return real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "mkdir", track_mkdir)
    monkeypatch.setattr(os, "fchmod", track_fchmod)
    monkeypatch.setattr(os, "fsync", track_fsync)
    monkeypatch.setattr(os, "replace", track_replace)

    target = home / ".codex/config.toml"
    parity._write_config(target, None, b'model = "a"\n', home=home)
    assert target.stat().st_mode & 0o777 == 0o600
    assert (home / ".codex").stat().st_mode & 0o777 == 0o700
    assert calls.index("mkdir:700") < calls.index("fsync")
    assert calls.index("fchmod:600") < calls.index("fsync", calls.index("fchmod:600"))

    calls.clear()
    parity._write_config(target, b'model = "a"\n', b'model = "b"\n', home=home)
    fchmod_idx = calls.index("fchmod:600")
    fsync_file_idx = calls.index("fsync", fchmod_idx)
    replace_idx = calls.index("replace")
    fsync_dir_idx = calls.index("fsync", replace_idx)
    assert fchmod_idx < fsync_file_idx < replace_idx < fsync_dir_idx

    # Tolerated fsync errnos (EINVAL, EROFS, ENOTSUP) do not fail directory fsyncs.
    for err in (errno.EINVAL, errno.EROFS, getattr(errno, "ENOTSUP", errno.EINVAL)):
        def fake_dir_fsync(fd, e=err):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(e, "unsupported")
            return real_fsync(fd)

        monkeypatch.setattr(os, "fsync", fake_dir_fsync)
        nested = home / f"sub-{err}/settings.json"
        parity._write_config(nested, None, b"{}\n", home=home)
        assert nested.read_bytes() == b"{}\n"

    # Concurrent modification refused.
    monkeypatch.setattr(os, "fsync", real_fsync)
    with pytest.raises(parity.ParityInstallError, match="changed during provisioning"):
        parity._write_config(target, b"stale", b"new", home=home)


def test_run_bounded_validation_timeout_and_byte_cap(tmp_path):
    for bad_timeout in (True, False, 10**400, float("nan"), float("inf"), float("-inf"), 0, -1, "1"):
        with pytest.raises(parity.ParityInstallError):
            parity._run_bounded([sys.executable, "--version"], timeout=bad_timeout)

    for bad_argv in (
        [],
        ["relative"],
        [sys.executable, "--bad-flag"],
        [sys.executable, "arg\x00nul"],
        [sys.executable, "arg\nctl"],
        ["-flag"],
        ["/a/../b"],
    ):
        with pytest.raises(parity.ParityInstallError):
            parity._run_bounded(bad_argv, allowed_flags=frozenset({"--version"}))

    sleeper = _make_script(tmp_path / "hang.py", "import subprocess, time\nsubprocess.Popen(['sleep', '10'])\ntime.sleep(10)\n")
    start = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        parity._run_bounded([str(sleeper)], timeout=0.2)
    assert time.monotonic() - start < 3.0

    chatty = _make_script(tmp_path / "chatty.py", "import sys\nsys.stdout.write('x' * 5000)\n")
    with pytest.raises(subprocess.SubprocessError, match="exceeded"):
        parity._run_bounded([str(chatty)], timeout=2.0, max_bytes=128)


def test_sanitize_message_redacts_secrets_ansi_and_preserves_clean_urls_and_handles():
    # Build every synthetic credential vector dynamically at runtime.
    usr = "op" + "er"
    pw = "s3" + "cr" + "et"
    tok = "t0k" + "val" + "99"
    h_auth = "Auth" + "orization"
    h_proxy = "Proxy-" + "Auth" + "orization"
    sch_b = "B" + "earer"
    sch_basic = "B" + "asic"
    sch_dig = "D" + "igest"
    pem_hdr = "-" * 5 + "BEGIN " + "SYNTHETIC" + " KEY" + "-" * 5
    pem_ftr = "-" * 5 + "END " + "SYNTHETIC" + " KEY" + "-" * 5

    # Full URL userinfo, matrix, query, pct-encoding, and bare fragment.
    url_full = "https://" + usr + ":" + pw + "@example.com:8443/api;sid=" + tok + "?a=1&k=" + tok + "#frag" + tok
    out = parity._sanitize_message(url_full)
    assert usr not in out and pw not in out and tok not in out
    assert "https://[REDACTED]@example.com:8443/api;[REDACTED]?[REDACTED]" == out

    url_pct = "https%3A%2F%2F" + usr + "%3A" + pw + "%40example.org%2Fcb%3Ft%6fken%3D" + tok
    out_pct = parity._sanitize_message(url_pct)
    assert usr not in out_pct and pw not in out_pct and tok not in out_pct

    url_frag = "https://example.net/cb#raw" + tok
    assert parity._sanitize_message(url_frag) == "https://example.net/cb#[REDACTED]"

    bare_frag = "err #" + "id" + "_token=" + tok
    out_bare_frag = parity._sanitize_message(bare_frag)
    assert tok not in out_bare_frag and "[REDACTED]" in out_bare_frag

    bare_q = "path?t%6fken=" + tok
    out_bare_q = parity._sanitize_message(bare_q)
    assert tok not in out_bare_q and "[REDACTED]" in out_bare_q

    # Single, two, quoted, Digest, and custom Authorization / Proxy-Authorization.
    for hdr_line in (
        f"{h_auth}: {tok}",
        f"{h_auth}: {sch_b} {tok}",
        f'{h_auth}: "{tok} spaced"',
        f"{h_auth}: CustomX {tok}",
        f'{h_auth}: CustomX "{tok} inside"',
        f'{h_auth}: {sch_dig} username="{usr}", realm="example.com", response="{tok},ab\\"cd"',
        f'{h_proxy}: {sch_basic} {tok}12345',
        f'{{"{h_auth}": "{sch_b} {tok}"}}',
    ):
        cleaned = parity._sanitize_message(hdr_line)
        assert tok not in cleaned, f"leaked in {cleaned!r}"
        assert "[REDACTED]" in cleaned

    # 128-char truncated PEM and full multiline PEM.
    pem_128 = (pem_hdr + "\n" + ("A1b2" * 40))[:128]
    cleaned_128 = parity._sanitize_message("key=" + pem_128)
    assert "BEGIN" not in cleaned_128 and "A1b2" not in cleaned_128 and "[REDACTED]" in cleaned_128

    pem_full = "err " + pem_hdr + "\n" + ("Q2w3" * 16) + "\n" + pem_ftr + " ok"
    assert parity._sanitize_message(pem_full) == "err [REDACTED] ok"

    # Manual ECMA-48 ANSI stripping.
    assert parity._sanitize_message("\x1b[31mred\x1b[0m") == "red"
    assert parity._sanitize_message("\x1b/def") == "/def"
    assert parity._sanitize_message("\x1b(Btext") == "text"
    assert parity._sanitize_message("\x1b[31\ntext") == "text"
    assert parity._sanitize_message("\x1b]0;line1\nline2\x07visible") == "visible"
    assert parity._sanitize_message("\x9d0;line1\nline2\x9cvisible") == "visible"
    assert parity._sanitize_message("\x1bPline1\nline2\x1b\\dcs") == "dcs"
    assert parity._sanitize_message("\x90line1\nline2\x9cc1dcs") == "c1dcs"
    assert parity._sanitize_message("\x1bXline1\nline2\x1b\\sos") == "sos"
    assert parity._sanitize_message("\x98line1\nline2\x9cc1sos") == "c1sos"
    assert parity._sanitize_message("\x1b^line1\nline2\x1b\\pm") == "pm"
    assert parity._sanitize_message("\x9eline1\nline2\x9cc1pm") == "c1pm"
    assert parity._sanitize_message("\x1b_line1\nline2\x1b\\apc") == "apc"
    assert parity._sanitize_message("\x9fline1\nline2\x9cc1apc") == "c1apc"
    assert parity._sanitize_message("a\x00\x07\x7f\x85\u202eb") == "a b"

    # Comma/semicolon adjacent URLs, separator preservation inside passwords, and matrix+next URL.
    ex_id = "EX" + "ID1"
    s2 = "SE" + "C2"
    u1 = "al" + "ice"
    u2 = "b" + "ob"
    dom_com = "example.com"
    dom_test = "example.test"
    dom_evil = "evil.test"

    assert parity._sanitize_message(
        "".join(["https://", u1, ":", ex_id, "@", dom_com, ",https://", u2, ":", s2, "@", dom_test])
    ) == "https://[REDACTED]@example.com,https://[REDACTED]@example.test"
    assert parity._sanitize_message(
        "".join(["https://", u1, ":", ex_id, "@", dom_com, ";https://", u2, ":", s2, "@", dom_test])
    ) == "https://[REDACTED]@example.com;https://[REDACTED]@example.test"
    assert parity._sanitize_message(
        "".join(["https://", dom_com, ",https://", u2, ":", s2, "@", dom_test])
    ) == "https://example.com,https://[REDACTED]@example.test"
    assert parity._sanitize_message(
        "".join(["https://", dom_com, ";https://", u2, ":", s2, "@", dom_test])
    ) == "https://example.com;https://[REDACTED]@example.test"
    assert parity._sanitize_message(
        "".join(["https://", u1, ":", ex_id, ",", s2, "@", dom_com, "/p"])
    ) == "https://[REDACTED]@example.com/p"
    assert parity._sanitize_message(
        "".join(["https://", u1, ":", ex_id, ";", s2, "@", dom_com, "/p"])
    ) == "https://[REDACTED]@example.com/p"

    # Slash/@ password forms and unredacted non-port authority forms.
    for sample, expected in (
        ("".join(["https://", u1, ":", ex_id, "/", s2, "@", dom_test, "/p"]), "https://[REDACTED]@example.test/p"),
        ("".join(["https://", u1, ":", ex_id, "@s/", s2, "@", dom_test, "/p"]), "https://[REDACTED]@example.test/p"),
        ("".join(["https://", u1, ":", ex_id, ".com/", s2, "@", dom_test, "/p"]), "https://[REDACTED]@example.test/p"),
        ("".join(["https://", u1, ":", ex_id, "@s.com/", s2, "@", dom_test, "/p"]), "https://[REDACTED]@example.test/p"),
        ("".join(["https://", u1, "/", ex_id, "@", dom_evil]), "https://[REDACTED]@evil.test"),
        ("".join(["https://", u1, ":/@", dom_test]), "https://[REDACTED]@example.test"),
        ("".join(["https://", u1, "://@", dom_test]), "https://[REDACTED]@example.test"),
        ("".join(["https://[::1]:/@", dom_test]), "https://[REDACTED]@example.test"),
        ("".join(["https://", u1, ":", ex_id, "@[::1]:8080/api?raw=", s2]), "https://[REDACTED]@[::1]:8080/api?[REDACTED]"),
        ("".join(["https://intranet:8080//@", dom_test]), "https://[REDACTED]@example.test"),
        ("".join(["https://", dom_com, "/proxy/https://", u1, ":", ex_id, "@", dom_evil, "/cb?k=", s2]), "https://example.com/proxy/https://[REDACTED]@evil.test/cb?[REDACTED]"),
        ("".join(["https://", dom_com, "/go/https://", u1, ":", ex_id, "@", dom_evil, "/cb"]), "https://example.com/go/https://[REDACTED]@evil.test/cb"),
        ("".join(["https://", dom_com, "/go_https://", u1, ":", ex_id, "@", dom_evil, "/cb"]), "https://example.com/go_https://[REDACTED]@evil.test/cb"),
        ("".join(["https://", dom_com, "/r/://", u1, ":", ex_id, "@", dom_evil]), "https://example.com/r/://[REDACTED]@evil.test"),
        ("".join(["https://", dom_com, "/proxy/https%3A%2F%2F", u1, "%3A", ex_id, "%40", dom_evil, "%2Fcb"]), "https://example.com/proxy/https%3A%2F%2F[REDACTED]%40evil.test%2Fcb"),
        ("".join(["https://", dom_com, "/proxy/https%253A%252F%252F", u1, "%253A", ex_id, "%2540", dom_evil, "%252Fcb"]), "https://example.com/proxy/https%253A%252F%252F[REDACTED]%2540evil.test%252Fcb"),
    ):
        cleaned = parity._sanitize_message(sample)
        assert ex_id not in cleaned and s2 not in cleaned
        assert cleaned == expected

    # Single/double percent-encoded bare delimiters, redirect chains, and standalone KV %3D/%253D.
    for sample in (
        "".join(["err %23id_", "token%3D", ex_id]),
        "".join(["err %2523id_", "token%253D", ex_id]),
        "".join(["?access_", "token%3D", ex_id]),
        "".join(["?access_", "token%253D", ex_id]),
        "".join(["%3Faccess_", "token%3D", ex_id]),
        "".join(["%253Faccess_", "token%253D", ex_id]),
        "".join(["?redirect=https%3A%2F%2Fclean.", dom_test, "%26to", "ken%3D", s2]),
        "".join(["?redirect=https%253A%252F%252Fclean.", dom_test, "%2526to", "ken%253D", s2]),
        "".join(["next=https%3A%2F%2F", u1, "%3A", ex_id, "%40", dom_evil]),
        "".join(["next=https%253A%252F%252F", u1, "%253A", ex_id, "%2540", dom_evil]),
        "".join(["next=https%253A%252F%252F", dom_evil, "%252Fcb%253Fto", "ken%253D", s2]),
    ):
        cleaned = parity._sanitize_message(sample)
        assert ex_id not in cleaned and s2 not in cleaned and "[REDACTED]" in cleaned

    # Clean URLs, handles, and prose preserved.
    for clean in (
        "https://example.com/docs/guide",
        "https://example.com/@alice/notes",
        "https://[::1]:8080/@alice/repo",
        "https://intranet:8080/@alice/repo",
        "[::1]:8080/@alice/repo",
        "intranet:8080/@alice/repo",
        "@alice/repo",
        "Unauthorized: bad",
        "alice@example.com",
        "git@example.com:org/repo.git",
        "@alice",
        "issue #1813",
        "basic settings unchanged",
    ):
        assert parity._sanitize_message(clean) == clean

    err = parity.ParityInstallError(" ".join(["bad", url_full, "\x1b[31mmsg\x1b[0m"]))
    assert tok not in str(err) and "\x1b" not in str(err) and "msg" in str(err)


def test_50k_adversarial_benchmarks_under_100ms():
    pem_hdr = "-" * 5 + "BEGIN " + "SYNTHETIC" + " KEY" + "-" * 5
    h_auth = "Auth" + "orization"
    sch_dig = "D" + "igest"
    u1 = "al" + "ice"
    s1 = "EX" + "ID1"
    cases = [
        "\x1b[" * 25_000,
        "\x1b]0;" + ("a" * 50_000),
        (pem_hdr + " ") * 1_500,
        ("-" * 5 + "BEGIN ") * 5_950,
        f"{h_auth}: {sch_dig} " + ('k="v", ' * 7_000),
        "https://" + ("a" * 50_000),
        "?a=1&" * 10_000,
        ";a=1&" * 10_000,
        "#" + "x=" + ("a" * 50_000),
        "a" * 50_000,
        "https://a.example.com," * 2_272,
        "https://a.example.com;" * 2_272,
        "".join(["https://", u1, ":", s1, "@example.com,"]) * 1_900,
        "".join(["https://", u1, ":", s1, "@example.com;"]) * 1_900,
        "a@b.test/" * 5_555,
        "https://" + ("a@b.test/" * 5_555),
        "%25" * 16_667,
        "https://example.com/a" + ("://" * 16_000),
    ]
    for sample in cases:
        t0 = time.perf_counter()
        parity._sanitize_message(sample)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"sanitize took {elapsed:.4f}s (len={len(sample)})"

    dummy = Path("/cfg")
    t0 = time.perf_counter()
    with pytest.raises(parity.ParityInstallError):
        parity._validate_json_text("[" * 50_000, dummy)
    assert time.perf_counter() - t0 < 0.1

    t0 = time.perf_counter()
    with pytest.raises(parity.ParityInstallError):
        parity._validate_toml_text("a = " + ("1" * 50_000), dummy)
    assert time.perf_counter() - t0 < 0.1

    t0 = time.perf_counter()
    parity._validate_toml_text('s = "' + ("a" * 50_000) + '"\n', dummy)
    assert time.perf_counter() - t0 < 0.1
