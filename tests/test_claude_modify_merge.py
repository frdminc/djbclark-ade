#!/usr/bin/env python3
"""Security and compatibility tests for agents/claude/modify_merge.py.

All synthetic credential probes are assembled dynamically via multi-arg `_join(...)`.
Fixture-only: never touches the real operator home directory.
"""
from __future__ import annotations

import errno
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parent.parent
CLAUDE_CLI = REPO / "agents" / "claude" / "modify_merge.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_mod() -> Any:
    spec = importlib.util.spec_from_file_location("claude_modify_merge_under_test", CLAUDE_CLI)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(
    *args: str,
    stdin_text: str | None = "",
    stdin_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[Any]:
    cmd = [sys.executable, str(CLAUDE_CLI), *args]
    if stdin_bytes is not None:
        return subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            env=env,
            cwd=cwd,
        )
    return subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        env=env,
        cwd=cwd,
    )


class _StrSub(str):
    pass


class _IntSub(int):
    pass


class _FloatSub(float):
    pass


class _DictSub(dict):
    pass


class _ListSub(list):
    pass


class _PathSub(type(Path("."))):
    pass


# ---------------------------------------------------------------------------
# 1. CLI contract, exit codes, and modify_merge_lib compatibility
# ---------------------------------------------------------------------------


def test_cli_merge_stdin_live_and_write_preserves_contract(tmp_path: Path) -> None:
    desired = tmp_path / "desired.json"
    live = tmp_path / "live.json"
    out = tmp_path / "nested" / "merged.json"
    desired.write_text(
        json.dumps(
            {
                "model": "opus",
                "env": {"A": "2", "B": "3"},
                "permissions": {"allow": ["Bash(git:*)"]},
                "mcp_servers": {"svc": {"args": ["--flag", "--flag"]}},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    live.write_text(
        json.dumps(
            {
                "model": "old",
                "pluginOnly": True,
                "env": {"A": "1", "KEEP": "yes"},
                "permissions": {"allow": ["Bash(local:*)"]},
                "mcp_servers": {"svc": {"args": ["--stale"]}},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # Stdin -> stdout
    cp_stdin = _run_cli("--desired", str(desired), stdin_text=live.read_text(encoding="utf-8"))
    assert cp_stdin.returncode == 0, cp_stdin.stderr
    assert cp_stdin.stderr == ""
    data = json.loads(cp_stdin.stdout)
    assert data["model"] == "opus"
    assert data["pluginOnly"] is True
    assert data["env"] == {"A": "2", "KEEP": "yes", "B": "3"}
    assert data["permissions"]["allow"] == ["Bash(git:*)", "Bash(local:*)"]
    assert data["mcp_servers"]["svc"]["args"] == ["--flag", "--flag"]

    # Empty / RFC 8259 whitespace stdin -> treated as {}
    cp_empty = _run_cli("--desired", str(desired), stdin_text=" \t\r\n")
    assert cp_empty.returncode == 0, cp_empty.stderr
    assert json.loads(cp_empty.stdout)["model"] == "opus"

    # --live + --write creates parent dir and writes atomically with 0o600
    env = dict(os.environ)
    env["HOME"] = str(tmp_path / "safe_home")
    cp_write = _run_cli(
        "--desired",
        str(desired),
        "--live",
        str(live),
        "--write",
        str(out),
        env=env,
    )
    assert cp_write.returncode == 0, cp_write.stderr
    assert cp_write.stdout == ""
    assert json.loads(out.read_text(encoding="utf-8")) == data
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_cli_usage_exit_2_and_argv_exact_types() -> None:
    mod = _load_mod()
    cp_missing = _run_cli()
    assert cp_missing.returncode == 2
    assert "modify_merge:" in cp_missing.stderr

    cp_unknown = _run_cli("--no-such-flag")
    assert cp_unknown.returncode == 2
    assert "modify_merge:" in cp_unknown.stderr

    with pytest.raises(TypeError):
        mod.main("--desired x.json")
    with pytest.raises(TypeError):
        mod.main(["--desired", _StrSub("x.json")])
    with pytest.raises(TypeError):
        mod.main(["--desired", 123])


# ---------------------------------------------------------------------------
# 2. Safe file/dir I/O, bounded stdin, atomic write, and live-home refusal
# ---------------------------------------------------------------------------


def test_accepts_double_dot_inside_names_and_rejects_traversal(tmp_path: Path) -> None:
    mod = _load_mod()
    dd_dir = tmp_path / "a..b"
    dd_dir.mkdir()
    desired = dd_dir / "des..ired.json"
    out = dd_dir / "out..file.json"
    desired.write_text('{"ok": true}\n', encoding="utf-8")

    env = dict(os.environ)
    env["HOME"] = str(dd_dir)
    cp = _run_cli("--desired", str(desired), "--write", str(out), stdin_text="{}", env=env)
    assert cp.returncode == 0, cp.stderr
    assert json.loads(out.read_text(encoding="utf-8")) == {"ok": True}
    assert stat.S_IMODE(out.stat().st_mode) == 0o600

    for bad_path in (
        str(tmp_path / ".." / "escape.json"),
        "a/../b.json",
        "a\\..\\b.json",
        "..",
        "",
        "   ",
        str(dd_dir) + "/",
        "~otheruser/settings.json",
    ):
        with pytest.raises(ValueError):
            mod._validate_and_expand_path(bad_path, "desired")


def test_read_bounded_file_rejects_symlink_hardlink_fifo_dir_oversize_nul_bad_utf8(
    tmp_path: Path,
) -> None:
    mod = _load_mod()
    real_file = tmp_path / "real.json"
    real_file.write_text('{"a": 1}\n', encoding="utf-8")

    # Symlink leaf
    sym_leaf = tmp_path / "sym.json"
    sym_leaf.symlink_to(real_file)
    with pytest.raises(OSError):
        mod._read_bounded_file(sym_leaf, "desired")

    # Dangling symlink
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "missing.json")
    with pytest.raises(OSError):
        mod._read_bounded_file(dangling, "desired")

    # Symlinked parent directory
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "f.json").write_text('{"a": 1}\n', encoding="utf-8")
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        mod._read_bounded_file(sym_dir / "f.json", "desired")

    # Hardlinked file (st_nlink > 1)
    hl_orig = tmp_path / "hl_orig.json"
    hl_orig.write_text('{"a": 1}\n', encoding="utf-8")
    hl_link = tmp_path / "hl_link.json"
    os.link(hl_orig, hl_link)
    with pytest.raises(OSError) as hl_exc:
        mod._read_bounded_file(hl_link, "desired")
    assert hl_exc.value.errno == errno.EMLINK

    # FIFO (must not block due to O_NONBLOCK)
    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        mod._read_bounded_file(fifo, "desired")

    # Directory target
    with pytest.raises(OSError):
        mod._read_bounded_file(real_dir, "desired")

    # Oversized file
    big = tmp_path / "big.json"
    big.write_bytes(b"a" * 2048)
    with pytest.raises(OSError) as big_exc:
        mod._read_bounded_file(big, "desired", limit=1024)
    assert big_exc.value.errno == errno.EFBIG

    # NUL byte in file
    nul = tmp_path / "nul.json"
    nul.write_bytes(b'{"a": "\x00"}\n')
    with pytest.raises(OSError):
        mod._read_bounded_file(nul, "desired")

    # Invalid UTF-8 bytes
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b'{"a": "\xff\xfe"}\n')
    with pytest.raises(ValueError):
        mod._read_bounded_file(bad_utf8, "desired")


def test_read_bounded_stdin_rejects_oversize_nul_bad_utf8_and_surrogate(
    tmp_path: Path,
) -> None:
    mod = _load_mod()
    desired = tmp_path / "desired.json"
    desired.write_text('{"a": 1}\n', encoding="utf-8")

    # Binary stdin NUL byte via subprocess
    cp_nul = _run_cli("--desired", str(desired), stdin_bytes=b'{"a": "\x00"}')
    assert cp_nul.returncode == 1
    assert b"NUL" in cp_nul.stderr

    # Binary stdin invalid UTF-8 via subprocess
    cp_utf8 = _run_cli("--desired", str(desired), stdin_bytes=b"\xff\xfe")
    assert cp_utf8.returncode == 1
    assert b"UTF-8" in cp_utf8.stderr

    # Non-RFC8259 whitespace (\x0b) must NOT be treated as empty {}
    cp_vt = _run_cli("--desired", str(desired), stdin_text="\x0b")
    assert cp_vt.returncode == 1

    # Oversized binary stdin
    with mock.patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"x" * 2048), encoding="utf-8")):
        with pytest.raises(ValueError):
            mod._read_bounded_stdin(limit=512)

    # Text-only StringIO stdin with lone surrogate and oversize
    with mock.patch.object(sys, "stdin", io.StringIO('{"a": "\ud800"}')):
        with pytest.raises(ValueError):
            mod._read_bounded_stdin(limit=512)
    with mock.patch.object(sys, "stdin", io.StringIO("x" * 1024)):
        with pytest.raises(ValueError):
            mod._read_bounded_stdin(limit=256)


def test_atomic_write_rejects_symlink_fifo_dir_hardlink_and_cleans_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_mod()
    real = tmp_path / "real.json"
    real.write_text('{"orig": 1}\n', encoding="utf-8")

    # Symlink leaf
    sym = tmp_path / "sym.json"
    sym.symlink_to(real)
    with pytest.raises(OSError):
        mod._atomic_write_text(sym, '{"new": 2}\n')
    assert real.read_text(encoding="utf-8") == '{"orig": 1}\n'

    # Dangling symlink leaf
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "nowhere.json")
    with pytest.raises(OSError):
        mod._atomic_write_text(dangling, '{"new": 2}\n')
    assert not (tmp_path / "nowhere.json").exists()

    # Symlink parent directory
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(OSError):
        mod._atomic_write_text(sym_dir / "out.json", '{"new": 2}\n')

    # FIFO target
    fifo = tmp_path / "out.fifo"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        mod._atomic_write_text(fifo, '{"new": 2}\n')

    # Directory target
    with pytest.raises(OSError):
        mod._atomic_write_text(real_dir, '{"new": 2}\n')

    # Hardlinked target
    hl_a = tmp_path / "hl_a.json"
    hl_a.write_text('{"orig": 1}\n', encoding="utf-8")
    hl_b = tmp_path / "hl_b.json"
    os.link(hl_a, hl_b)
    with pytest.raises(OSError) as hl_exc:
        mod._atomic_write_text(hl_b, '{"new": 2}\n')
    assert hl_exc.value.errno == errno.EMLINK
    assert hl_a.read_text(encoding="utf-8") == '{"orig": 1}\n'

    # Cleanup temp file on write failure
    out = tmp_path / "fail_write.json"
    before_names = set(os.listdir(tmp_path))

    def _boom_write(_fd: int, _data: Any) -> int:
        raise OSError(errno.ENOSPC, "no space left on device")

    monkeypatch.setattr(os, "write", _boom_write)
    with pytest.raises(OSError) as wr_exc:
        mod._atomic_write_text(out, '{"a": 1}\n')
    assert wr_exc.value.errno == errno.ENOSPC
    assert set(os.listdir(tmp_path)) == before_names


def test_atomic_write_dir_fsync_errno_policy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_mod()
    real_fsync = os.fsync

    # Ignored dir fsync errnos succeed
    for ignorable in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
        target = tmp_path / f"ign_{ignorable}.json"
        call_count = 0

        def _fake_fsync(fd: int, _err: int = ignorable) -> None:
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise OSError(_err, os.strerror(_err))
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fake_fsync)
        mod._atomic_write_text(target, '{"ok": true}\n')
        assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}

    # Fatal dir fsync errnos (EIO, ENOSPC) MUST propagate
    for fatal in (errno.EIO, errno.ENOSPC):
        target = tmp_path / f"fatal_{fatal}.json"
        call_count = 0

        def _fake_fatal_fsync(fd: int, _err: int = fatal) -> None:
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise OSError(_err, os.strerror(_err))
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fake_fatal_fsync)
        with pytest.raises(OSError) as exc_info:
            mod._atomic_write_text(target, '{"ok": true}\n')
        assert exc_info.value.errno == fatal


def test_home_validation_and_live_home_refusal(tmp_path: Path) -> None:
    mod = _load_mod()
    # Valid HOME including `a..b` and exact 4096 char / UTF-8 byte boundary
    dd_home = tmp_path / "a..b"
    dd_home.mkdir()
    assert mod._validate_home_str(str(dd_home)) == dd_home
    assert mod._MAX_HOME_LEN == 4096
    max_ascii_home = "/" + "a" * (mod._MAX_HOME_LEN - 1)
    assert mod._validate_home_str(max_ascii_home) == Path(max_ascii_home)
    max_utf8_home = "/" + "\u00e9" * ((mod._MAX_HOME_LEN - 2) // 2) + "a"
    assert len(max_utf8_home.encode("utf-8")) == mod._MAX_HOME_LEN
    assert mod._validate_home_str(max_utf8_home) == Path(max_utf8_home)

    # Reject non-str, subclass, relative, untrimmed, traversal, controls, oversize
    for bad_home in (
        123,
        None,
        _StrSub(str(dd_home)),
        "",
        "relative/path",
        f" {dd_home}",
        f"{dd_home} ",
        f"{dd_home}/../other",
        f"{dd_home}/x\\..\\y",
        f"{dd_home}\x00",
        f"{dd_home}\t",
        f"{dd_home}\n",
        f"{dd_home}\r",
        f"{dd_home}\x1b[31m",
        f"{dd_home}\x85",
        f"{dd_home}\u200b",
        f"{dd_home}\u2028",
        "/" + "a" * mod._MAX_HOME_LEN,
        "/" + "a" * 5000,
        "/" + "\u00e9" * (mod._MAX_HOME_LEN // 2),
    ):
        with pytest.raises(ValueError):
            mod._validate_home_str(bad_home)

    # Live home refusal via direct, symlinked .claude, and hardlink
    fake_home = tmp_path / "fake_home"
    (fake_home / ".claude").mkdir(parents=True)
    live_claude = fake_home / ".claude" / "settings.json"
    live_claude.write_text('{"live": true}\n', encoding="utf-8")

    assert mod._refuse_live_home(live_claude, home=fake_home) is not None
    assert mod._refuse_live_home(fake_home / ".codex" / "config.toml", home=fake_home) is not None
    assert mod._refuse_live_home(fake_home / "fixture.json", home=fake_home) is None

    # Hardlink to live settings refused
    hl_live = tmp_path / "hl_settings.json"
    os.link(live_claude, hl_live)
    assert mod._refuse_live_home(hl_live, home=fake_home) is not None

    # Symlinked .claude directory alias refused
    sym_home = tmp_path / "sym_home"
    sym_home.mkdir()
    real_target_dir = tmp_path / "real_claude_dir"
    real_target_dir.mkdir()
    (sym_home / ".claude").symlink_to(real_target_dir)
    assert mod._refuse_live_home(real_target_dir / "settings.json", home=sym_home) is not None

    # CLI fails closed on unset / invalid HOME for --write, succeeds for stdout-only
    desired = tmp_path / "desired.json"
    desired.write_text('{"model": "opus"}\n', encoding="utf-8")
    no_home_env = {k: v for k, v in os.environ.items() if k != "HOME"}
    cp_stdout = _run_cli("--desired", str(desired), stdin_text="{}", env=no_home_env)
    assert cp_stdout.returncode == 0, cp_stdout.stderr

    cp_write_no_home = _run_cli(
        "--desired",
        str(desired),
        "--write",
        str(tmp_path / "out.json"),
        stdin_text="{}",
        env=no_home_env,
    )
    assert cp_write_no_home.returncode == 1
    assert "refusing to write" in cp_write_no_home.stderr

    bad_home_env = dict(no_home_env)
    bad_home_env["HOME"] = "relative/bad/home"
    cp_write_bad_home = _run_cli(
        "--desired",
        str(desired),
        "--write",
        str(tmp_path / "out.json"),
        stdin_text="{}",
        env=bad_home_env,
    )
    assert cp_write_bad_home.returncode == 1
    assert "refusing to write" in cp_write_bad_home.stderr

    # Relative --write inside ~/.claude is refused
    rel_env = dict(no_home_env)
    rel_env["HOME"] = str(fake_home)
    cp_rel_live = _run_cli(
        "--desired",
        str(desired),
        "--write",
        "settings.json",
        stdin_text="{}",
        env=rel_env,
        cwd=fake_home / ".claude",
    )
    assert cp_rel_live.returncode == 1
    assert "refusing to write live" in cp_rel_live.stderr
    assert live_claude.read_text(encoding="utf-8") == '{"live": true}\n'


# ---------------------------------------------------------------------------
# 3. Strict iterative O(N) JSON pre-parse and exact-type / control guards
# ---------------------------------------------------------------------------


def test_json_strict_accepts_valid_surrogate_pair_and_escaped_backslash() -> None:
    mod = _load_mod()
    parsed = mod._parse_json_strict(
        '{"emoji": "\\uD83D\\uDE00", "lit": "\\\\uD800", "n": 12345678901234567890, "f": 0.007, "ok": true, "z": null}'
    )
    assert parsed["emoji"] == "\U0001f600"
    assert parsed["lit"] == "\\uD800"
    assert parsed["n"] == 12345678901234567890
    assert parsed["f"] == 0.007


@pytest.mark.parametrize(
    "payload",
    [
        '{"a": 1, "a": 2}',
        '{"a": 1, "\\u0061": 2}',
        '{"\\uD83D\\uDE00": 1, "\U0001f600": 2}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e999}',
        '{"x": -1e999}',
        '{"x": 1e309}',
        '{"x": ' + "9" * 65 + "}",
        '{"x": ' + "9" * 101 + "}",
        '{"x": 01}',
        '{"x": 1.}',
        '{"x": 1e}',
        '{"x": "\\uD800"}',
        '{"x": "\\uDC00"}',
        '{"x": "\\uD800\\u0041"}',
        '{"x": "\ud800"}',
        '{"x": "\udfff"}',
        '{"x": "\x00"}',
        '{"x": "bad\nline"}',
        '{"x": 1,}',
        '{"x": 1} trailing',
        "[1, 2, 3]",
        '"scalar"',
        "123",
        "true",
        "null",
    ],
)
def test_json_strict_rejects_hostile_payloads(payload: str) -> None:
    mod = _load_mod()
    with pytest.raises(ValueError):
        mod._parse_json_strict(payload)


def test_json_strict_rejects_depth_node_and_byte_bombs_iteratively() -> None:
    mod = _load_mod()
    # 2000-deep bomb must fail with ValueError, never RecursionError
    deep = '{"a":' * 2000 + "1" + "}" * 2000
    with pytest.raises(ValueError):
        mod._parse_json_strict(deep)

    # Node bomb (> 100_000 nodes)
    node_bomb = '{"a":[' + ",".join(["1"] * 100_010) + "]}"
    with pytest.raises(ValueError):
        mod._parse_json_strict(node_bomb)

    # Byte bomb (> 2 MiB)
    byte_bomb = '{"a":"' + "x" * (mod.MAX_JSON_BYTES + 10) + '"}'
    with pytest.raises(ValueError):
        mod._parse_json_strict(byte_bomb)


def test_exact_types_reject_bool_and_subclasses(tmp_path: Path) -> None:
    mod = _load_mod()
    f = tmp_path / "ok.json"
    f.write_text('{"a": 1}\n', encoding="utf-8")

    with pytest.raises(ValueError):
        mod._read_bounded_stdin(limit=True)
    with pytest.raises(ValueError):
        mod._read_bounded_file(f, "desired", limit=True)
    with pytest.raises(ValueError):
        mod._read_bounded_file(f, "desired", limit=_IntSub(100))
    with pytest.raises(TypeError):
        mod._validate_and_expand_path(_StrSub(str(f)), "desired")
    with pytest.raises(TypeError):
        mod._validate_and_expand_path(_PathSub(str(f)), "desired")
    with pytest.raises(TypeError):
        mod._validate_label(_StrSub("desired"))
    with pytest.raises(TypeError):
        mod._preparse_json(_StrSub('{"a": 1}'))
    with pytest.raises(ValueError):
        mod._validate_json_tree(_DictSub({"a": 1}))
    with pytest.raises(TypeError):
        mod._validate_json_tree({"a": _StrSub("x")})
    with pytest.raises(TypeError):
        mod._validate_json_tree({"a": _IntSub(1)})
    with pytest.raises(TypeError):
        mod._validate_json_tree({"a": _FloatSub(1.5)})
    with pytest.raises(TypeError):
        mod._validate_json_tree({"a": _ListSub([1])})
    with pytest.raises(ValueError):
        mod._validate_json_tree({"a": float("nan")})
    with pytest.raises(ValueError):
        mod._validate_json_tree({"a": float("inf")})

    # Cycle detection
    cyc: dict[str, Any] = {}
    cyc["self"] = cyc
    with pytest.raises(ValueError):
        mod._validate_json_tree(cyc)


@pytest.mark.parametrize(
    "bad_char",
    [
        "\x00",
        "\x07",
        "\t",
        "\n",
        "\r",
        "\x1b",
        "\x1f",
        "\x7f",
        "\x80",
        "\x85",
        "\x9b",
        "\x9d",
        "\u200b",
        "\u202e",
        "\ufeff",
        "\ud800",
        "\u2028",
        "\u2029",
    ],
)
def test_control_characters_rejected_including_tab_lf_cr(bad_char: str) -> None:
    mod = _load_mod()
    assert mod._has_forbidden_control(f"a{bad_char}b") is True
    with pytest.raises(ValueError):
        mod._validate_and_expand_path(f"/tmp/a{bad_char}b.json", "desired")
    with pytest.raises(ValueError):
        mod._validate_home_str(f"/tmp/h{bad_char}m")
    with pytest.raises(ValueError):
        mod._validate_label(f"lbl{bad_char}x")


# ---------------------------------------------------------------------------
# 4. Day-1 O(N) idempotent diagnostic sanitizer
# ---------------------------------------------------------------------------


def _assert_sanitized_idempotent(san: Any, raw: str, secret: str) -> str:
    out1 = san(raw)
    out2 = san(out1)
    assert out1 == out2, f"not idempotent:\n  1: {out1!r}\n  2: {out2!r}"
    assert secret not in out1, f"leaked {secret!r} in {out1!r}"
    assert "[REDACTED]" in out1, f"missing [REDACTED] in {out1!r}"
    return out1


def test_sanitizer_ansi_c1_and_controls_22_of_22() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    vectors = [
        ("\x1b[31mred\x1b[0m", "red"),
        ("\x1b[2J\x1b[Hclear", "clear"),
        ("\x9b31mcsi8\x9b0m", "csi8"),
        ("\x1b]0;title\x07ok", "ok"),
        ("\x1b]8;;https://evil.test\x1b\\link", "link"),
        ("\x1b]0;title\x9cok", "ok"),
        ("pre\x1b]0;unterm", "pre"),
        ("\x9d0;osc8\x07ok", "ok"),
        ("\x9d0;osc8st\x9cok", "ok"),
        ("\x1bPdcs7\x1b\\ok", "ok"),
        ("\x90dcs8\x9cok", "ok"),
        ("\x1bXsos7\x1b\\ok", "ok"),
        ("\x98sos8\x9cok", "ok"),
        ("\x1b^pm7\x1b\\ok", "ok"),
        ("\x9epm8\x9cok", "ok"),
        ("\x1b_apc7\x1b\\ok", "ok"),
        ("\x9fapc8\x9cok", "ok"),
        ("\x1bc\x1b7\x1b8\x1b=\x1b>ok", "ok"),
        ("\x1b(B\x1b)0\x1b#8ok", "ok"),
        ("a\x1bb", "ab"),
        ("a\x00b\x07c\x08d\x0be\x0cf\rg\x1fh\x7fi\x80j\x85k", "abcdefghijk"),
        ("a\u200bb\u202ec\ufeffd\ud800e\u2028f\u2029g", "abcdefg"),
    ]
    assert len(vectors) == 22
    for raw, expected in vectors:
        got = san(raw)
        assert got == expected, f"raw={raw!r} got={got!r}"
        assert san(got) == got
    assert san("line1\r\nline2\tindented") == "line1\nline2\tindented"


def test_sanitizer_pem_ppk_and_der() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    b64_line = _join("MI", "IEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7")

    # PKCS#8 ({0,64} label width)
    pem_pkcs8 = _join(
        "-----BEG", "IN PRI", "VATE KEY-----\n",
        b64_line, "\n",
        "-----E", "ND PRI", "VATE KEY-----",
    )
    assert _assert_sanitized_idempotent(san, f"err: {pem_pkcs8} done", b64_line) == "err: [REDACTED] done"

    # JSON-escaped PEM
    pem_esc = _join(
        '{"k":"-----BEG', 'IN PRI', 'VATE KEY-----\\n',
        b64_line, '\\n',
        '-----E', 'ND PRI', 'VATE KEY-----"}',
    )
    _assert_sanitized_idempotent(san, pem_esc, b64_line)

    # Truncated PEM preserves trailing prose
    pem_trunc = _join(
        "-----BEG", "IN RSA PRI", "VATE KEY-----\n",
        "Proc-Type: 4,ENCRYPTED\n",
        "DEK-Info: AES-128-CBC,00112233\n",
        b64_line, "\n",
        "trailing status ok",
    )
    out_trunc = _assert_sanitized_idempotent(san, pem_trunc, b64_line)
    assert "trailing status ok" in out_trunc

    # PGP private key block
    pgp_body = _join("lQOY", "BF8xYZABCAD0123456789abcdefghijklmnopqrstuvwxyz")
    pem_pgp = _join(
        "-----BEG", "IN PGP PRI", "VATE KEY BLOCK-----\n",
        "Version: GnuPG v2\n\n",
        pgp_body, "\n=abcd\n",
        "-----E", "ND PGP PRI", "VATE KEY BLOCK-----",
    )
    _assert_sanitized_idempotent(san, pem_pgp, pgp_body)

    # PuTTY PPK
    ppk_priv = _join("AAAA", "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI=")
    ppk = _join(
        "PuTTY-", "User-Key-", "File-3: ssh-ed25519\n",
        "Encryption: none\n",
        "Public-Lines: 1\n",
        "AAAAC3NzaC1lZDI1NTE5AAAA\n",
        "Private-Lines: 1\n",
        ppk_priv, "\n",
        "Private-MAC: 0123456789abcdef0123456789abcdef\n",
        "after ppk",
    )
    out_ppk = _assert_sanitized_idempotent(san, ppk, ppk_priv)
    assert "after ppk" in out_ppk

    # DER PKCS#8 / EC / Ed25519 standalone and right after '='
    der_blob = _join("MI", "IEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC")
    _assert_sanitized_idempotent(san, f"blob={der_blob} ok", der_blob)
    der_ec = _join("MHc", "CAQEEI", "1234567890abcdefghijklmnopqrstuvwxyzABCD")
    _assert_sanitized_idempotent(san, f"ec={der_ec}", der_ec)
    der_ed = _join("MC4", "CAQAwBQYDK2VwBCIEI", "1234567890abcdefghijklmnopqr")
    _assert_sanitized_idempotent(san, f"ed={der_ed}", der_ed)


def test_sanitizer_http_headers_and_standalone_auth() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("tok_", "s3cr3t_", "xyz987")

    for hdr in (
        f"Authorization: {_join('Bear', 'er')} {sec}",
        f"X-Goog-Api-Key: {sec}",
        f"X-Goog-Signature: {sec}",
        f"X-Goog-Iap-Jwt-Assertion: {sec}",
        f"X-Amz-Signature: {sec}",
        f"X-Amz-Security-Token: {sec}",
        f"X-Amz-Credential: {sec}",
        f"Private-Token: {sec}",
        f"Api-Key: {sec}",
        f"API  Key: {sec}",
    ):
        _assert_sanitized_idempotent(san, hdr, sec)

    cmd_dq = _join("cu", 'rl -H "X-Goog-Api-Key: ', sec, '" https://example.com/v1')
    out_dq = _assert_sanitized_idempotent(san, cmd_dq, sec)
    assert "https://example.com/v1" in out_dq

    cmd_sq = _join("cu", "rl -H 'Private-Token: ", sec, "' https://example.com/v2")
    out_sq = _assert_sanitized_idempotent(san, cmd_sq, sec)
    assert "https://example.com/v2" in out_sq

    # Obs-fold + CRLF
    folded = f"Authorization: {_join('Bear', 'er')} part1\r\n  {sec}\r\n\tpart3\r\nHost: example.com"
    out_fold = _assert_sanitized_idempotent(san, folded, sec)
    assert "Host: example.com" in out_fold
    assert "part3" not in out_fold

    # JSON-escaped headers
    jesc = '{"h":"Authorization: ' + _join("Bear", "er ") + sec + '\\r\\nHost: example.com"}'
    out_jesc = _assert_sanitized_idempotent(san, jesc, sec)
    assert "Host: example.com" in out_jesc

    # Standalone auth schemes preserve trailing prose idempotently
    out_b = _assert_sanitized_idempotent(
        san,
        f"error using {_join('Bear', 'er')} {sec} for call",
        sec,
    )
    assert out_b == f"error using {_join('Bear', 'er')} [REDACTED] for call"

    b64_cred = _join("dXNlcjp", "wYXNz", "d29yZDEyMw==")
    out_bs = _assert_sanitized_idempotent(
        san,
        f"got {_join('Bas', 'ic')} {b64_cred} failure",
        b64_cred,
    )
    assert out_bs == f"got {_join('Bas', 'ic')} [REDACTED] failure"

    _assert_sanitized_idempotent(
        san,
        f'Digest username="alice", realm="app", response="{sec}" ok',
        sec,
    )
    _assert_sanitized_idempotent(
        san,
        f'Hawk id="dh37fgj492je", ts="1353832234", mac="{sec}" ok',
        sec,
    )
    aws_hdr = _join(
        "AWS4", "-HMAC-", "SHA256 Credential=AK", "IAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/",
        "aws4_", "request, SignedHeaders=host, Signature=", sec, " err",
    )
    out_aws = _assert_sanitized_idempotent(san, aws_hdr, sec)
    assert out_aws.endswith(" err")


def test_sanitizer_yaml_json_and_params() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("val_", "hidden_", "9911")

    _assert_sanitized_idempotent(san, f'{{"api_token": "{sec}", "ok": true}}', sec)
    _assert_sanitized_idempotent(san, f'{{\\"api_token\\": \\"{sec}\\", \\"ok\\": true}}', sec)

    yaml_block = f"api_token: |-\n  {sec}\n  second-line-secret\nstatus: ok\n"
    out_yaml = _assert_sanitized_idempotent(san, yaml_block, sec)
    assert "second-line-secret" not in out_yaml
    assert "status: ok" in out_yaml

    for sample in (
        f"https://example.com/a?key={sec}&page=1",
        f"https://example.com/app;jsessionid={sec}?ok=1",
        f"https://example.com/cb#access_token={sec}&state=1",
        f"otp={sec} ok",
        f"totp={sec} ok",
        f"auth_code={sec} ok",
        f"hmac={sec} ok",
        f"x_goog_sig={sec} ok",
        f"https://example.com/login?next={sec}",
        f"https://example.com/cb?code={sec}&ok=1",
        f"authorization={_join('Bear', 'er')} {sec}",
        f"foo=//{_join('alice', ':', sec, '@')}example.com/cb",
        f"url=https://example.com/auth?otp={sec}",
        f"url=https%3A%2F%2Fexample.com%2Fauth%3Fotp%3D{sec}",
        f"token=//{sec}",
        f"token=//[REDACTED] {sec}",
        f"token=[[REDACTED]]{sec}",
        f"[token={sec}]",
    ):
        _assert_sanitized_idempotent(san, sample, sec)

    assert san(f"url=https://example.com/auth?otp={sec}") == "url=https://example.com/auth?otp=[REDACTED]"
    assert san(f"[token={sec}]") == "[token=[REDACTED]]"


def test_sanitizer_uri_userinfo_smuggling_cli_and_tokens() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("pw_", "s3cr3t_", "7722")

    # URI userinfo: raw, user-only, slash-only-pw, at-slash-bare, backslash, 1x/2x pct, bare
    for sample in (
        f"https://{_join('alice', ':', sec, '@')}example.com/p",
        f"https://{sec}@example.com/p",
        f"https://{_join('alice', ':', sec, '@/')}path",
        f"https://{sec}@/path",
        f"{_join('alice', ':', sec, '@/')}",
        f"{_join('alice', ':', sec, '@/')}path",
        f"https:\\/\\/{_join('alice', ':', sec, '@')}example.com/p",
        f"https%3A%2F%2Falice%3A{sec}%40example.com",
        f"https%253A%252F%252Falice%253A{sec}%2540example.com",
        f"{_join('alice', ':', sec, '@')}example.com",
    ):
        _assert_sanitized_idempotent(san, sample, sec)

    assert san("https://alice:/@example.com") == "https://[REDACTED]@example.com"
    assert san("https://alice:///@example.com") == "https://[REDACTED]@example.com"
    assert san("https%3A%2F%2Falice%3A%2F%40example.com") == "https%3A%2F%2F[REDACTED]%40example.com"

    # [REDACTED] / [[REDACTED]] smuggling & idempotence
    assert san("[[REDACTED]]") == "[REDACTED]"
    assert san("token=[[REDACTED]]") == "token=[REDACTED]"
    assert san(san("token=[[REDACTED]]")) == "token=[REDACTED]"
    for smug in (
        f"token=//[REDACTED] {sec}",
        f"token=[[REDACTED]]{sec}",
        f"https://[REDACTED]/@{sec}@example.com",
        f"https://[REDACTED]/{sec}@example.com",
        f"https://[REDACTED]@/{sec}@example.com",
        f"https://[REDACTED]%40{sec}@example.com",
        f"https://{sec}@[REDACTED]",
        f"https://{sec}:[REDACTED]@example.com",
        f"alice:{sec}@[REDACTED]",
        f"Authorization: {_join('Bear', 'er')} [REDACTED] {sec}",
        f"{_join('Bear', 'er')} [REDACTED]{sec}",
        f"{_join('Bas', 'ic')} [REDACTED]{sec}",
    ):
        _assert_sanitized_idempotent(san, smug, sec)

    # CLI flags with monotonic O(N) command-head tracking
    multi = f"python -u script.py && {_join('cu', 'rl')} {_join('-', 'u')} {_join('alice', ':', sec)} https://example.com"
    out_multi = _assert_sanitized_idempotent(san, multi, sec)
    assert "python -u script.py" in out_multi

    for sample in (
        f"tool {_join('--tok', 'en')} {sec}",
        f"tool {_join('--bear', 'er')} {sec}",
        f"tool {_join('--oauth2-', 'bearer')} {sec}",
        f"tool {_join('--api-', 'key')}={sec}",
        f"tool {_join('--pass', 'word')} {sec}",
        f"{_join('cu', 'rl')} {_join('--us', 'er')} {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} {_join('--proxy-', 'user')} {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} {_join('-', 'u')} {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} {_join('-', 'U')} {_join('alice', ':', sec)} https://example.com",
        f"{_join('cu', 'rl')} {_join('-', 'u')}{_join('alice', ':', sec)} https://example.com",
        f'tool {_join("--tok", "en")} "[REDACTED] {sec}"',
    ):
        _assert_sanitized_idempotent(san, sample, sec)

    # Token prefixes (including github_pat_, pypi-, SG., Discord 4/4 {17,32}, webhooks, JWTs)
    tokens = [
        _join("github", "_pat_", "11ABCDEFG0123456789abcdef_0123456789abcdefghijklmnopqrstuvwxyz"),
        _join("gh", "p_", "1234567890abcdefghijklmno"),
        _join("py", "pi-", "AgEIcHlwaS5vcmcCJD1234567890abcdef"),
        _join("S", "G.", "1234567890abcdefghij", ".", "klmnopqrstuvwxyz1234567890"),
        # Discord 4/4: M, N, O ({17,32}) + mfa.
        _join("M", "TIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "1234567890abcdefghijklmnopqr"),
        _join("N", "zAxMjM0NTY3ODkwMTIzNDU2", ".", "GhIjKl", ".", "1234567890abcdefghijklmnopqr"),
        _join("O", "DEyMzQ1Njc4OTAxMjM0NTY3", ".", "MnOpQr", ".", "1234567890abcdefghijklmnopqr"),
        _join("mfa.", "1234567890abcdefghijklmnopqrstuvwxyz"),
        _join("https://hooks", ".slack.com/services/", "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXX"),
        _join("https://discord", ".com/api/web", "hooks/123456789012345678/abcdefghijklmnopqrstuvwxyz012345"),
        _join("ey", "JhbGciOiJIUzI1NiJ9", ".", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0", ".", "signaturepart12345"),
        _join("A", "KIA", "IOSFODNN7EXAMPLE"),
        _join("s", "k-ant-", "api03-1234567890abcdefghijkl"),
    ]
    for tok in tokens:
        out = san(f"leak {tok} end")
        assert san(out) == out
        assert tok not in out
        assert "[REDACTED]" in out


def test_sanitizer_preserves_benign_strings() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    benign = [
        "git@github.com:org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "https://example.com/path?page=1&sort=asc",
        "https://example.com/@alice/post",
        "https://example.com:8443/@alice/post",
        "https://[REDACTED]@example.com/@alice/post",
        "mailto:alice@example.com",
        "exit code=0 status=ok",
        "python -u script.py",
        "python3.12 -u script.py",
        "git push -u origin main",
        "adb --user 0",
        _join("cu", "rl -url=https://example.com"),
        f"error using {_join('Bear', 'er')} [REDACTED] for call",
        f"got {_join('Bas', 'ic')} [REDACTED] failure",
        "Digest [REDACTED] ok",
        "token=[REDACTED] ok",
        "[token=[REDACTED]]",
        "the api key is missing",
        "set your api-key in env",
        "invalid x-api-key header",
        "API key required",
        _join("cu", "rl -u [REDACTED] https://example.com/api"),
        _join("cu", "rl -U [REDACTED] https://example.com/api"),
        _join("cu", "rl --oauth2-bearer [REDACTED] https://example.com/api"),
        _join("cu", "rl -u [REDACTED] -X POST https://example.com/api"),
        f"{_join('Bear', 'er')} [REDACTED] HTTP/1.1",
        f"{_join('Bear', 'er')} [REDACTED] 401",
        "see https://[REDACTED] or mail alice@example.com",
        "//example.com/@alice/post",
        "Host: example.com",
        "Content-Type: application/json",
        "[REDACTED]",
    ]
    for text in benign:
        assert san(text) == text, f"benign altered: {text!r} -> {san(text)!r}"
        assert san(san(text)) == text
    assert san("[token=[[REDACTED]]]") == "[token=[REDACTED]]"
    expired = san(f"{_join('Bear', 'er')} token expired")
    assert expired == f"{_join('Bear', 'er')} [REDACTED] expired"
    assert san(expired) == expired


def test_sanitizer_extra_smuggling_uri_nocolon_and_cli_bearer_vectors() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    sec = _join("S3cr3t", "Tok_", "987654", "3210")
    bearer = _join("Bear", "er")
    basic = _join("Bas", "ic")
    curl_cmd = _join("cu", "rl")
    tok_eq = _join("tok", "en", "=")
    vectors = [
        # red_smug_tok_sp / red_smug_tok_sp_uri
        f"{tok_eq}[REDACTED] {sec}",
        f"[REDACTED] {sec}",
        f"https://[REDACTED] {sec}@example.com/a",
        f"https://[REDACTED]@ {sec}@example.com/a",
        f"https://[[REDACTED]] {sec}@example.com/a",
        # dbl_bracket_red_sp / dbl_bracket_bearer / dbl_bracket3_bearer
        f"{tok_eq}[[REDACTED]] {sec}",
        f"[[REDACTED]] {sec}",
        f"{bearer} [[REDACTED]] {sec}",
        f"{bearer} [[REDACTED]] mysecret",
        f"{bearer} [[[REDACTED]]] {sec}",
        # bearer_red_smug_tok / bearer_red_red_smug / bearer_chain_3
        f"{bearer} [REDACTED] {sec}",
        f"{bearer} [REDACTED] [REDACTED] {sec}",
        f"{bearer} [REDACTED] [REDACTED] mysecret",
        f"{bearer} [REDACTED] [REDACTED] [REDACTED] {sec}",
        # dbl_bracket_basic / dbl_bracket_digest
        f"{basic} [[REDACTED]] {sec}",
        f"Digest [[REDACTED]] {sec}",
        f"Hawk [[REDACTED]] {sec}",
        f"{_join('AWS4', '-HMAC-', 'SHA256')} [[REDACTED]] {sec}",
        # dbl_slash_red_sp / dbl_slash_red_sp2
        f"// [REDACTED] {sec}",
        f"//[REDACTED] {sec}",
        # eq_dbl_slash_red_sp / eq_dbl_slash_red_red_sp / eq_dbl_slash_red_sp_red
        f"{tok_eq}// [REDACTED] {sec}",
        f"{tok_eq}// [REDACTED] [REDACTED] {sec}",
        f"{tok_eq}// [REDACTED] {sec} [REDACTED]",
        f"{tok_eq}//[REDACTED] [REDACTED] {sec}",
        # eq_dbl_bracket_red_red
        f"{tok_eq}[[REDACTED]] [REDACTED] {sec}",
        f"{tok_eq}[[REDACTED]] [[REDACTED]] {sec}",
        f"{tok_eq}[[REDACTED]][REDACTED] {sec}",
        # dbl_slash_eq_red_sp
        f"//{tok_eq}[REDACTED] {sec}",
        f"// {tok_eq}[REDACTED] {sec}",
        f"{tok_eq} // [REDACTED] {sec}",
        f"//=[REDACTED] {sec}",
        # slash_only_pw_bare
        _join("alice:/", sec, "@example.com"),
        _join("alice:///", sec, "@example.com"),
        _join("alice:/@", sec, "@example.com"),
        _join("alice:", sec, "/@example.com"),
        # at_slash_bare_uri / at_slash_bare_pct_uri / at_slash_bare_raw
        _join("https://alice@/", sec, "@example.com/a"),
        _join("https://alice%40/", sec, "@example.com/a"),
        _join("https://alice@%2f", sec, "@example.com/a"),
        _join("https://alice@%2F", sec, "%40example.com/a"),
        _join("https%3A%2F%2Falice%40%2F", sec, "%40example.com%2Fa"),
        _join("https%253A%252F%252Falice%2540%252F", sec, "%2540example.com%252Fa"),
        _join("alice@/", sec, "@example.com"),
        _join("alice@/", sec, "@example.com/a"),
        _join("alice@/", sec),
        # hdr_api_key_nocolon / hdr_x_api_key_nocolon
        f"{_join('API', ' Key')} {sec}",
        f"{_join('api', '-key')} {sec}",
        f"{_join('X-API', '-Key')} {sec}",
        # cli_bearer_dbl_brack / eq_dbl_brack / dbl_slash_red / dbl_slash_red_red
        f"{curl_cmd} {_join('--bear', 'er')} [[REDACTED]] {sec}",
        f"tool {_join('--oauth2-', 'bearer')} [[REDACTED]] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')}=[[REDACTED]] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')} // [REDACTED] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')}=// [REDACTED] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')} //[REDACTED] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')}=//[REDACTED] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')} // [REDACTED] [REDACTED] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')}=// [REDACTED] [REDACTED] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')} //[REDACTED] [REDACTED] {sec}",
        f"{curl_cmd} {_join('--bear', 'er')}=//[REDACTED] [REDACTED] {sec}",
        f"api_token: [[REDACTED]] {sec}",
    ]
    for sample in vectors:
        expected_sec = "mysecret" if "mysecret" in sample else sec
        _assert_sanitized_idempotent(san, sample, expected_sec)

    # Preserve /@alice/post path on at-slash and space-smuggled URIs
    out_at_post = _assert_sanitized_idempotent(
        san, _join("https://alice@/", sec, "@example.com/@alice/post"), sec
    )
    assert out_at_post == "https://[REDACTED]@example.com/@alice/post"
    out_sp_post = _assert_sanitized_idempotent(
        san, f"https://[REDACTED] {sec}@example.com/@alice/post", sec
    )
    assert out_sp_post == "https://[REDACTED]@example.com/@alice/post"
    out_cli_url = _assert_sanitized_idempotent(
        san, f"{curl_cmd} {_join('--bear', 'er')} // [REDACTED] {sec} https://example.com/api", sec
    )
    assert out_cli_url == f"{curl_cmd} {_join('--bear', 'er')} [REDACTED] https://example.com/api"


def test_sanitizer_linear_time_probes_under_60ms() -> None:
    mod = _load_mod()
    san = mod._sanitize_diag
    up_pair = _join("u", ":", "p", "@")
    probes = {
        "50k_cli_u": _join("cu", "rl ") + _join("-", "u a:b ") * 7200,
        "100k_cli_u": _join("cu", "rl ") + _join("-", "u a:b ") * 14500,
        "50k_cli_u_bare": _join("-", "u ") * 16_700,
        "50k_basic": _join("Bas", "ic ") + "A" * 50_000,
        "100k_basic": _join("Bas", "ic ") + "A" * 100_000,
        "Basic*8k": _join("Bas", "ic ") * 8_000,
        "50k_json_esc": '{"api_token": "' + '\\"' * 25_000 + '"}',
        "50k_query": "?" + "&".join(["k=v"] * 12_500),
        "enc_https_bare_at_50k": "https%3A%2F%2F" + "a" * 50_000 + "@host",
        "enc_https_bare_at_100k": "https%3A%2F%2F" + "a" * 100_000 + "@host",
        "enc_https_bare_at_red_50k": "https%3A%2F%2F" + "[REDACTED]" * 5_000 + "@host",
        "enc_https_rep_50k": "https%3A%2F%2F" * 3_570 + "@host",
        "enc2_https_bare_at_50k": "https%253A%252F%252F" + "a" * 50_000 + "@host",
        "https_ats_up_4k": "https://" + up_pair * 4_000 + "example.com",
        "https_ats_up_8k": "https://" + up_pair * 8_000 + "example.com",
        "https_ats_sp_4k": "https://" + "a@ " * 4_000 + "example.com",
        "https_ats_sp_8k": "https://" + "a@ " * 8_000 + "example.com",
        "http_ats_up_4k": "http://" + up_pair * 4_000 + "example.com",
        "http_ats_up_8k": "http://" + up_pair * 8_000 + "example.com",
        "dbl_bracket_red": "[[REDACTED]] token=[[REDACTED]] [[[REDACTED]]]",
        "eq_dbl_open_50k": "token=" + "[[" * 25_000,
        "eq_dbl_open_50k_at": "x=//" * 12_500 + "@",
        "nested_uri_bomb": "https://" * 4_000 + up_pair + "example.com",
    }
    san("warmup")
    for name, payload in probes.items():
        t0 = time.perf_counter()
        out1 = san(payload)
        dt1 = time.perf_counter() - t0
        t1 = time.perf_counter()
        out2 = san(out1)
        dt2 = time.perf_counter() - t1
        assert out1 == out2, f"{name} not idempotent"
        assert dt1 < 0.06, f"{name} pass 1 exceeded 0.06s: {dt1:.4f}s"
        assert dt2 < 0.06, f"{name} pass 2 exceeded 0.06s: {dt2:.4f}s"

    # Also verify 16k https_ats_sp stays well below 0.12s (was ~0.43s quadratic)
    p16 = "https://" + "a@ " * 16_000 + "example.com"
    t0 = time.perf_counter()
    o16 = san(p16)
    dt16 = time.perf_counter() - t0
    assert san(o16) == o16
    assert dt16 < 0.12, f"https_ats_sp_16k exceeded 0.12s: {dt16:.4f}s"


def test_cli_diagnostics_sanitize_secrets_and_ansi_in_stderr(tmp_path: Path) -> None:
    sec = _join("github", "_pat_", "11ABCDEFG0123456789abcdef_0123456789abcdefghijklmnopqrstuvwxyz")
    bad_path = f"/nonexistent/\x1b[31m{sec}/desired.json"
    cp = _run_cli("--desired", bad_path)
    assert cp.returncode == 1
    assert "modify_merge:" in cp.stderr
    assert sec not in cp.stderr
    assert "\x1b[" not in cp.stderr
    assert "[REDACTED]" in cp.stderr

    # Argparse unknown flag containing secret + ANSI is sanitized
    cp_arg = _run_cli("--desired", str(tmp_path / "x.json"), f"--bad-\x1b[31m{sec}")
    assert cp_arg.returncode == 2
    assert "modify_merge:" in cp_arg.stderr
    assert sec not in cp_arg.stderr
    assert "\x1b[" not in cp_arg.stderr
    assert "[REDACTED]" in cp_arg.stderr

    # Invalid JSON containing secret must not leak secret in stderr
    bad_json = tmp_path / "bad.json"
    bad_json.write_text(f'{{"api_token": "{sec}", bad}}', encoding="utf-8")
    cp_json = _run_cli("--desired", str(bad_json))
    assert cp_json.returncode == 1
    assert sec not in cp_json.stderr
    assert "Traceback" not in cp_json.stderr
