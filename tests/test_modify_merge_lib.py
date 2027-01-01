#!/usr/bin/env python3
"""Security hardening tests for agents/modify_merge_lib.py.

Covers safe dir-fd/O_NOFOLLOW I/O, atomic writes + dir fsync error handling,
iterative O(N) JSON/TOML pre-parsers, exact-type/path/HOME validation, and the
linear-time idempotent diagnostic sanitizer (including adversarial timing probes).
All synthetic credential probes are constructed via multi-arg _join(...).
"""
from __future__ import annotations

import errno
import importlib.util
import io
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

REPO = Path(__file__).resolve().parent.parent
LIB_PATH = REPO / "agents" / "modify_merge_lib.py"
CLAUDE_CLI = REPO / "agents" / "claude" / "modify_merge.py"
CODEX_CLI = REPO / "agents" / "codex" / "modify_merge.py"


def _load_lib():
    spec = importlib.util.spec_from_file_location("agents_modify_merge_lib_hardened", LIB_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load agents/modify_merge_lib.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lib = _load_lib()


def _join(*parts: str) -> str:
    return "".join(parts)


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


# ---- 1. Safe file I/O (read_text, atomic_write, refuse_live_home) -------------------------


class TestSafeIO:
    def test_read_text_regular_utf8_and_double_dot_component(self, tmp_path: Path) -> None:
        d = tmp_path / "a..b"
        d.mkdir()
        p = d / "desired.json"
        p.write_text('{"ok": true}\n', encoding="utf-8")
        assert lib.read_text(p, "desired") == '{"ok": true}\n'

    def test_read_text_rejects_symlink_and_symlink_parent(self, tmp_path: Path) -> None:
        real = tmp_path / "real.json"
        real.write_text("{}\n", encoding="utf-8")
        link = tmp_path / "link.json"
        link.symlink_to(real)
        with pytest.raises(SystemExit) as exc:
            lib.read_text(link, "desired")
        assert "cannot read desired" in str(exc.value)

        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        (real_dir / "f.json").write_text("{}\n", encoding="utf-8")
        link_dir = tmp_path / "link_dir"
        link_dir.symlink_to(real_dir)
        with pytest.raises(SystemExit) as exc2:
            lib.read_text(link_dir / "f.json", "desired")
        assert "cannot read desired" in str(exc2.value)

    def test_read_text_rejects_fifo_dir_and_hardlink(self, tmp_path: Path) -> None:
        fifo = tmp_path / "pipe.json"
        os.mkfifo(fifo)
        # Must fail immediately via O_NONBLOCK without hanging.
        t0 = time.perf_counter()
        with pytest.raises(SystemExit):
            lib.read_text(fifo, "live")
        assert time.perf_counter() - t0 < 1.0

        subdir = tmp_path / "adir"
        subdir.mkdir()
        with pytest.raises(SystemExit):
            lib.read_text(subdir, "live")

        orig = tmp_path / "orig.json"
        orig.write_text("{}\n", encoding="utf-8")
        hard = tmp_path / "hard.json"
        os.link(orig, hard)
        with pytest.raises(SystemExit) as exc_hl:
            lib.read_text(hard, "live")
        assert "hardlink" in str(exc_hl.value).lower()

    def test_read_text_rejects_oversized_nul_and_bad_utf8(self, tmp_path: Path) -> None:
        p_nul = tmp_path / "nul.json"
        p_nul.write_bytes(b'{"a": "\x00"}\n')
        with pytest.raises(SystemExit) as exc_nul:
            lib.read_text(p_nul, "desired")
        assert "NUL" in str(exc_nul.value)

        p_bad = tmp_path / "bad.json"
        p_bad.write_bytes(b"\xff\xfe\xfd")
        with pytest.raises(SystemExit) as exc_bad:
            lib.read_text(p_bad, "desired")
        assert "UTF-8" in str(exc_bad.value)

        p_big = tmp_path / "big.json"
        p_big.write_text("a" * 2048, encoding="utf-8")
        with mock.patch.object(lib, "MAX_TEXT_BYTES", 1024):
            with pytest.raises(SystemExit) as exc_big:
                lib.read_text(p_big, "desired")
            assert "limit" in str(exc_big.value)

    def test_read_text_bounded_stdin_and_validation(self) -> None:
        with mock.patch.object(sys, "stdin", io.StringIO('{"a": 1}\n')):
            assert lib.read_text(None, "live") == '{"a": 1}\n'
        with mock.patch.object(sys, "stdin", io.StringIO("x" * 2048)):
            with mock.patch.object(lib, "MAX_TEXT_BYTES", 512):
                with pytest.raises(SystemExit):
                    lib.read_text(None, "live")
        with mock.patch.object(sys, "stdin", io.StringIO("abc\x00def")):
            with pytest.raises(SystemExit):
                lib.read_text(None, "live")
        with pytest.raises(TypeError):
            lib.read_text(None, _StrSub("live"))
        with pytest.raises(ValueError):
            lib.read_text(None, "bad\tlabel")
        with pytest.raises(ValueError):
            lib.read_text(None, "bad\nlabel")

    def test_read_text_rejects_dotdot_controls_and_sanitizes_secret_in_path(self, tmp_path: Path) -> None:
        for bad in (
            tmp_path / ".." / "etc" / "passwd",
            Path("foo\tbar.json"),
            Path("foo\nbar.json"),
            Path("foo\rbar.json"),
            Path("foo\x1b[31mbar.json"),
            Path("foo\x85bar.json"),
            Path("foo\u202ebar.json"),
            Path("~otheruser/file.json"),
        ):
            with pytest.raises(SystemExit):
                lib.read_text(bad, "desired")

        secret_tok = _join("ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
        missing = tmp_path / _join("tok_", secret_tok, ".json")
        with pytest.raises(SystemExit) as exc:
            lib.read_text(missing, "desired")
        msg = str(exc.value)
        assert secret_tok not in msg
        assert "[REDACTED]" in msg

    def test_atomic_write_default_0600_explicit_mode_and_preserve_mode(self, tmp_path: Path) -> None:
        out = tmp_path / "sub" / "a..b" / "out.json"
        lib.atomic_write(out, '{"k": 1}\n')
        assert out.read_text(encoding="utf-8") == '{"k": 1}\n'
        assert stat.S_IMODE(out.stat().st_mode) == 0o600

        # Explicit mode respected.
        lib.atomic_write(out, '{"k": 2}\n', mode=0o640)
        assert stat.S_IMODE(out.stat().st_mode) == 0o640

        # Subsequent write with mode=None preserves existing regular file mode.
        lib.atomic_write(out, '{"k": 3}\n')
        assert out.read_text(encoding="utf-8") == '{"k": 3}\n'
        assert stat.S_IMODE(out.stat().st_mode) == 0o640

    def test_atomic_write_dir_fsync_errno_policy(self, tmp_path: Path) -> None:
        real_fsync = os.fsync

        # Ignored errnos on directory fsync succeed cleanly.
        for ign in (errno.EINVAL, errno.EROFS, errno.EBADF, errno.ENOTSUP, errno.EOPNOTSUPP):
            target = tmp_path / f"ign_{ign}.json"
            calls = {"n": 0}

            def _fake_fsync_ign(fd: int, _ign: int = ign, _calls: dict[str, int] = calls) -> None:
                _calls["n"] += 1
                st = os.fstat(fd)
                if stat.S_ISDIR(st.st_mode):
                    raise OSError(_ign, os.strerror(_ign))
                real_fsync(fd)

            with mock.patch.object(os, "fsync", side_effect=_fake_fsync_ign):
                lib.atomic_write(target, "{}\n")
            assert target.read_text(encoding="utf-8") == "{}\n"
            assert calls["n"] >= 2

        # EIO and ENOSPC on directory fsync MUST be re-raised.
        for fatal in (errno.EIO, errno.ENOSPC):
            target = tmp_path / f"fatal_{fatal}.json"

            def _fake_fsync_fatal(fd: int, _fatal: int = fatal) -> None:
                st = os.fstat(fd)
                if stat.S_ISDIR(st.st_mode):
                    raise OSError(_fatal, os.strerror(_fatal))
                real_fsync(fd)

            with mock.patch.object(os, "fsync", side_effect=_fake_fsync_fatal):
                with pytest.raises(OSError) as exc:
                    lib.atomic_write(target, "{}\n")
            assert exc.value.errno == fatal

        # File fsync MUST NOT ignore EINVAL, and temp file must be unlinked on failure.
        target_file_fail = tmp_path / "file_fsync_fail.json"

        def _fake_file_fsync(fd: int) -> None:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode):
                raise OSError(errno.EINVAL, "simulated file fsync error")
            real_fsync(fd)

        with mock.patch.object(os, "fsync", side_effect=_fake_file_fsync):
            with pytest.raises(OSError) as exc_f:
                lib.atomic_write(target_file_fail, "{}\n")
        assert exc_f.value.errno == errno.EINVAL
        assert not target_file_fail.exists()
        stray = [p for p in tmp_path.iterdir() if p.name.startswith(".file_fsync_fail")]
        assert stray == []

    def test_atomic_write_rejects_symlinks_specials_hardlinks_dotdot_and_bad_types(self, tmp_path: Path) -> None:
        real = tmp_path / "real.json"
        real.write_text("keep\n", encoding="utf-8")
        sym = tmp_path / "sym.json"
        sym.symlink_to(real)
        with pytest.raises(OSError) as exc_s:
            lib.atomic_write(sym, "overwrite\n")
        assert exc_s.value.errno == errno.ELOOP
        assert real.read_text(encoding="utf-8") == "keep\n"

        real_dir = tmp_path / "rdir"
        real_dir.mkdir()
        sym_dir = tmp_path / "sdir"
        sym_dir.symlink_to(real_dir)
        with pytest.raises(OSError) as exc_sd:
            lib.atomic_write(sym_dir / "out.json", "{}\n")
        assert exc_sd.value.errno == errno.ELOOP

        fifo = tmp_path / "out.fifo"
        os.mkfifo(fifo)
        with pytest.raises(OSError):
            lib.atomic_write(fifo, "{}\n")

        subdir = tmp_path / "adir"
        subdir.mkdir()
        with pytest.raises(OSError):
            lib.atomic_write(subdir, "{}\n")

        hard = tmp_path / "hard.json"
        os.link(real, hard)
        with pytest.raises(OSError) as exc_h:
            lib.atomic_write(hard, "{}\n")
        assert exc_h.value.errno == errno.EMLINK

        with pytest.raises(OSError):
            lib.atomic_write(tmp_path / ".." / "escape.json", "{}\n")
        with pytest.raises(OSError):
            lib.atomic_write(tmp_path / "bad\tname.json", "{}\n")

        # Exact type validation.
        with pytest.raises(TypeError):
            lib.atomic_write(_PathSub(tmp_path / "x.json"), "{}\n")
        with pytest.raises(TypeError):
            lib.atomic_write(tmp_path / "x.json", _StrSub("{}\n"))
        with pytest.raises(TypeError):
            lib.atomic_write(tmp_path / "x.json", "{}\n", mode=True)
        with pytest.raises(TypeError):
            lib.atomic_write(tmp_path / "x.json", "{}\n", mode=_IntSub(0o600))
        with pytest.raises(ValueError):
            lib.atomic_write(tmp_path / "x.json", "{}\n", mode=0o4755)
        with pytest.raises(ValueError):
            lib.atomic_write(tmp_path / "x.json", "\ud800")

    def test_refuse_live_home_symlinks_hardlinks_and_home_validation(self, tmp_path: Path) -> None:
        home = tmp_path / "a..b"
        (home / ".claude").mkdir(parents=True)
        (home / ".codex").mkdir(parents=True)
        live_claude = home / ".claude" / "settings.json"
        live_codex = home / ".codex" / "config.toml"
        live_claude.write_text("{}\n", encoding="utf-8")
        live_codex.write_text("", encoding="utf-8")

        # Valid HOME with `a..b` accepted and live targets refused.
        with mock.patch.dict(os.environ, {"HOME": str(home)}, clear=False):
            assert lib.refuse_live_home(live_claude) is not None
            assert lib.refuse_live_home(live_codex) is not None
            assert lib.refuse_live_home(Path("~/.claude/settings.json")) is not None
            assert lib.refuse_live_home(home / "safe.json") is None

        # Symlink pointing to live config is refused.
        sym_target = tmp_path / "alias.json"
        sym_target.symlink_to(live_claude)
        assert lib.refuse_live_home(sym_target, home=home) is not None

        # Hardlink pointing to live config is refused.
        hard_target = tmp_path / "hard.json"
        os.link(live_claude, hard_target)
        assert lib.refuse_live_home(hard_target, home=home) is not None

        # Symlinked `.claude` dir in home: writing via either real dir or ~/.claude is refused.
        home2 = tmp_path / "home2"
        real_store = tmp_path / "real_claude_store"
        home2.mkdir()
        real_store.mkdir()
        (home2 / ".claude").symlink_to(real_store)
        assert lib.refuse_live_home(real_store / "settings.json", home=home2) is not None
        assert lib.refuse_live_home(home2 / ".claude" / "settings.json", home=home2) is not None

        # Invalid/unset/oversized HOME fails closed with a refusal message.
        for bad_home in (
            None,
            "",
            "relative/home",
            f" {home}",
            f"{home} ",
            f"{home}/../other",
            f"{home}\tbad",
            f"{home}\nbad",
            f"{home}\rbad",
            f"{home}\x1b[31m",
            f"{home}\x85bad",
            f"{home}\u202ebad",
            "/" + ("a" * 5000),
            "/" + ("\u00e9" * 2049),
        ):
            env_patch = dict(os.environ)
            if bad_home is None:
                env_patch.pop("HOME", None)
            else:
                env_patch["HOME"] = bad_home
            with mock.patch.dict(os.environ, env_patch, clear=True):
                reason = lib.refuse_live_home(tmp_path / "fixture.json")
                assert reason is not None
                assert "refusing to write" in reason

        # Exact _MAX_HOME_LEN boundary accepted; +1 rejected.
        max_ok_home = "/" + ("a" * (lib._MAX_HOME_LEN - 1))
        assert lib._validate_home_str(max_ok_home) == Path(max_ok_home)
        with pytest.raises(ValueError):
            lib._validate_home_str("/" + ("a" * lib._MAX_HOME_LEN))

        # Unsafe paths fail closed; non-Path raises TypeError.
        assert lib.refuse_live_home(tmp_path / ".." / "out.json", home=home) is not None
        assert lib.refuse_live_home(Path("bad\tpath.json"), home=home) is not None
        with pytest.raises(TypeError):
            lib.refuse_live_home(_PathSub(tmp_path / "x.json"), home=home)
        with pytest.raises(TypeError):
            lib.refuse_live_home(tmp_path / "x.json", home=_PathSub(home))


# ---- 2. Strict iterative O(N) JSON & TOML pre-parse and safe encoders ---------------------


class TestJsonAndTomlGuards:
    def test_json_rejects_surrogates_dups_nonfinite_depth_nodes_digits(self) -> None:
        # Valid surrogate pair accepted; lone surrogates (raw & escaped) rejected.
        assert lib.load_json(r'{"emoji": "\uD83D\uDE00"}') == {"emoji": "\U0001f600"}
        for bad_surr in (
            '{"a": "\ud800"}',
            '{"a": "\udfff"}',
            r'{"a": "\uD800"}',
            r'{"a": "\uDFFF"}',
            r'{"a": "\uD83D\u0041"}',
        ):
            with pytest.raises(ValueError):
                lib.load_json(bad_surr)

        # Duplicate keys (raw and \uXXXX escaped).
        for dup in (
            '{"a": 1, "a": 2}',
            r'{"a": 1, "\u0061": 2}',
            r'{"\u0061": 1, "a": 2}',
            r'{"nested": {"k": 1, "\u006b": 2}}',
        ):
            with pytest.raises(ValueError, match="duplicate"):
                lib.load_json(dup)

        # Non-finite numbers and overflow floats.
        for nonfin in (
            '{"x": NaN}',
            '{"x": Infinity}',
            '{"x": -Infinity}',
            '{"x": 1e999}',
            '{"x": -1e999}',
            '{"x": 1e309}',
        ):
            with pytest.raises(ValueError):
                lib.load_json(nonfin)

        # Excessive integer digits.
        with pytest.raises(ValueError, match="digits"):
            lib.load_json('{"n": ' + ("9" * (lib.MAX_INT_DIGITS + 1)) + "}")

        # Excessive depth (iterative; no RecursionError).
        deep_obj = '{"a":' * (lib.MAX_DEPTH + 2) + "1" + "}" * (lib.MAX_DEPTH + 2)
        with pytest.raises(ValueError, match="depth"):
            lib.load_json(deep_obj)
        deep_arr = '{"a":' + ("[" * (lib.MAX_DEPTH + 2)) + ("]" * (lib.MAX_DEPTH + 2)) + "}"
        with pytest.raises(ValueError, match="depth"):
            lib.load_json(deep_arr)

        # Excessive node count.
        with mock.patch.object(lib, "MAX_NODES", 50):
            with pytest.raises(ValueError, match="node"):
                lib.load_json('{"a": [' + ",".join("1" for _ in range(60)) + "]}")

        # Byte limit and exact str type.
        with mock.patch.object(lib, "MAX_TEXT_BYTES", 32):
            with pytest.raises(ValueError, match="byte"):
                lib.load_json('{"long": "' + ("x" * 64) + '"}')
        with pytest.raises(TypeError):
            lib.load_json(_StrSub("{}"))
        with pytest.raises(ValueError, match="JSON root must be an object"):
            lib.load_json("[1, 2, 3]")

    def test_real_claude_and_codex_templates_load_cleanly(self) -> None:
        claude_tmpl = (REPO / "agents" / "claude" / "settings.json.tmpl").read_text(encoding="utf-8")
        claude_rendered = re.sub(r"\{\{.*?\}\}", "placeholder", claude_tmpl)
        loaded_claude = lib.load_json(claude_rendered)
        assert isinstance(loaded_claude, dict)
        assert "model" in loaded_claude

        codex_tmpl = (REPO / "agents" / "codex" / "config.toml.tmpl").read_text(encoding="utf-8")
        codex_rendered = re.sub(r"\{\{.*?\}\}", "placeholder", codex_tmpl)
        loaded_codex = lib.load_toml(codex_rendered)
        assert isinstance(loaded_codex, dict)
        assert "model" in loaded_codex

    def test_toml_rejects_surrogates_dups_nonfinite_depth_nodes_digits_and_withholds_secrets(self) -> None:
        # Bare keys named inf/nan with string values are valid; float nan/inf values are rejected.
        assert lib.load_toml('inf = "ok"\nnan = "ok"\n') == {"inf": "ok", "nan": "ok"}
        for bad_num in (
            "x = nan\n",
            "x = +nan\n",
            "x = -nan\n",
            "x = inf\n",
            "x = +inf\n",
            "x = -inf\n",
            "x = 1e999\n",
            "x = -1e999\n",
            "x = 1e309\n",
        ):
            with pytest.raises(ValueError):
                lib.load_toml(bad_num)

        # Surrogates (raw and escaped \u / \U) and disallowed controls.
        for bad_s in (
            'a = "\ud800"\n',
            'a = "\\uD800"\n',
            'a = "\\uDFFF"\n',
            'a = "\\U0000D800"\n',
            'a = "bad\x00nul"\n',
            'a = "bad\x7fdel"\n',
        ):
            with pytest.raises(ValueError):
                lib.load_toml(bad_s)

        # Duplicate keys (raw and \uXXXX escaped).
        for dup in (
            "a = 1\na = 2\n",
            'a = 1\n"\\u0061" = 2\n',
        ):
            with pytest.raises(ValueError):
                lib.load_toml(dup)

        # Excessive int digits (decimal & hex).
        with pytest.raises(ValueError, match="digits"):
            lib.load_toml("n = " + ("9" * (lib.MAX_INT_DIGITS + 1)) + "\n")
        with pytest.raises(ValueError, match="digits"):
            lib.load_toml("n = 0x" + ("f" * (lib.MAX_INT_DIGITS + 1)) + "\n")

        # Excessive depth (arrays, inline tables, dotted table headers, dotted keys).
        with pytest.raises(ValueError, match="depth"):
            lib.load_toml("a = " + ("[" * (lib.MAX_DEPTH + 2)) + ("]" * (lib.MAX_DEPTH + 2)) + "\n")
        with pytest.raises(ValueError, match="depth"):
            lib.load_toml("[" + ".".join(f"t{i}" for i in range(lib.MAX_DEPTH + 2)) + "]\nx = 1\n")
        with pytest.raises(ValueError, match="depth"):
            lib.load_toml(".".join(f"k{i}" for i in range(lib.MAX_DEPTH + 2)) + " = 1\n")

        # Parse errors never echo secret TOML text.
        sec = _join("ghp", "_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2")
        with pytest.raises(ValueError) as exc:
            lib.load_toml(_join('secret = "', sec, '" broken_tail\n'))
        assert sec not in str(exc.value)
        assert "withheld" in str(exc.value)

        with pytest.raises(TypeError):
            lib.load_toml(_StrSub("a = 1\n"))

    def test_dump_json_and_dump_toml_safety_and_control_escaping(self) -> None:
        # dump_toml escapes all controls (incl. \n, \b, \f, \x00, \x7f DEL) in BOTH keys and values
        # so header/key injection is impossible and round-trip is exact.
        tricky_key = 'evil]\n[injected]\nx = "pwn"\n\x00\x08\x0c\x1b\x7f'
        tricky_val = "line1\n\r\t\b\f\x00\x07\x1b\x7fend"
        data = {tricky_key: {"v": tricky_val, "arr": [tricky_val, 1, True, 2.5]}}
        dumped = lib.dump_toml(data)
        assert "\x7f" not in dumped
        assert "\x00" not in dumped
        assert "\n[injected]\n" not in dumped
        assert lib.load_toml(dumped) == data

        # Reject non-finite floats, surrogates, cycles, and exact-type subclasses.
        for bad_val in (float("nan"), float("inf"), float("-inf"), "\ud800"):
            with pytest.raises(ValueError):
                lib.dump_json({"x": bad_val})
            with pytest.raises(ValueError):
                lib.dump_toml({"x": bad_val})

        cyc: dict[str, object] = {}
        cyc["self"] = cyc
        with pytest.raises(ValueError, match="cyclic"):
            lib.dump_json(cyc)
        with pytest.raises(ValueError, match="cyclic"):
            lib.dump_toml(cyc)

        with pytest.raises(TypeError):
            lib.dump_json(_DictSub({"a": 1}))
        with pytest.raises(TypeError):
            lib.dump_toml(_DictSub({"a": 1}))
        with pytest.raises(TypeError):
            lib.dump_toml({"a": _IntSub(1)})
        with pytest.raises(TypeError):
            lib.dump_toml({"a": _FloatSub(1.5)})
        with pytest.raises(TypeError):
            lib.dump_toml({"a": _StrSub("x")})
        with pytest.raises(TypeError):
            lib.dump_toml({"a": _ListSub([1])})

    def test_merge_owned_guards_cycles_depth_subclasses_and_bool_int_distinction(self) -> None:
        # True and 1 are distinct JSON/TOML types and must not collide in list dedup.
        assert lib.merge_owned([1], [True]) == [True, 1]
        assert lib.merge_owned([False, 0], [True, 1]) == [True, 1, False, 0]

        cyc: dict[str, object] = {}
        cyc["loop"] = cyc
        with pytest.raises(ValueError, match="cyclic"):
            lib.merge_owned({}, cyc)

        deep: dict[str, object] = {"leaf": 1}
        for _ in range(lib.MAX_DEPTH + 2):
            deep = {"n": deep}
        with pytest.raises(ValueError, match="depth"):
            lib.merge_owned({}, deep)

        with pytest.raises(TypeError):
            lib.merge_owned({}, _DictSub({"a": 1}))
        with pytest.raises(ValueError):
            lib.merge_owned({}, {"x": float("nan")})


# ---- 3. Day-1 O(N) idempotent diagnostic sanitizer ----------------------------------------


class TestDiagnosticSanitizer:
    def test_controls_ansi_and_folding_preservation(self) -> None:
        raw = "\x1b[31merr\x1b[0m\x9b2J\x1b]0;title\x07\x00\x07\x7f\x85\u202eok"
        got = lib.sanitize_diagnostic(raw)
        assert got == "errok"
        assert lib.sanitize_diagnostic(got) == got

        # 8-bit C1 control string payloads (OSC, DCS, SOS, PM, APC) must be stripped cleanly.
        c1_cases = [
            ("a\x9d0;title\x07b", "ab"),
            ("a\x9d0;title\x9cb", "ab"),
            ("a\x9d0;title\x1b\\b", "ab"),
            ("\x9d0;title\x07ok", "ok"),
            ("a\x90payload\x9cb", "ab"),
            ("a\x90payload\x1b\\b", "ab"),
            ("\x90payload\x9cok", "ok"),
            ("a\x98payload\x9cb", "ab"),
            ("a\x9epayload\x9cb", "ab"),
            ("a\x9fpayload\x9cb", "ab"),
            ("a\x9d0;title", "a"),
            ("a\x9fpayload", "a"),
            ("a\x9d0;title\x1b[31mb", "ab"),
        ]
        for c1_raw, expected in c1_cases:
            c1_got = lib.sanitize_diagnostic(c1_raw)
            assert c1_got == expected, f"c1_raw={c1_raw!r} got={c1_got!r}"
            assert lib.sanitize_diagnostic(c1_got) == expected

    def test_pem_zero_width_label_truncated_and_putty_ppk_and_der(self) -> None:
        b64_line = _join("MIIEvQIBADANBgkqhkiG", "9w0BAQEFAASCBKcwggSj", "AgEAAoIBAQC7")
        short_sec = _join("s3cr3t", "Z9xQ7", "mK2p")
        pem_zero_label = _join(
            "-----BEGIN ", "PRIVATE", " KEY-----\n",
            b64_line, "\n",
            "-----END ", "PRIVATE", " KEY-----",
        )
        pem_short_body = _join(
            "-----BEGIN ", "PRIVATE", " KEY-----\n",
            short_sec, "\n",
            "-----END ", "PRIVATE", " KEY-----",
        )
        pem_named = _join(
            "-----BEGIN ", "RSA ", "PRIVATE", " KEY-----\n",
            "Proc-Type: 4,ENCRYPTED\n",
            b64_line, "\n",
            "-----END ", "RSA ", "PRIVATE", " KEY-----",
        )
        pem_trunc = _join(
            "prefix ",
            "-----BEGIN ", "PRIVATE", " KEY-----\n",
            b64_line, "\n",
            "after_line",
        )
        putty_ppk = _join(
            "PuTTY-", "User-", "Key-", "File-2: ssh-rsa\n",
            "Encryption: none\n",
            "Comment: demo\n",
            "Public-Lines: 1\n",
            b64_line, "\n",
            "Private-Lines: 1\n",
            b64_line, "\n",
            "Private-MAC: ", "0123456789abcdef", "0123456789abcdef",
        )
        putty_ppk_short = _join(
            "PuTTY-", "User-", "Key-", "File-2: ssh-rsa\n",
            "Encryption: none\n",
            "Comment: demo\n",
            "Public-Lines: 1\n",
            "AAAA\n",
            "Private-Lines: 1\n",
            short_sec, "\n",
            "Private-MAC: ", "deadbeef", "01234567",
        )
        putty_ppk_v3 = _join(
            "PuTTY-", "User-", "Key-", "File-3: ssh-ed25519\n",
            "Encryption: aes256-cbc\n",
            "Comment: demo\n",
            "Public-Lines: 1\n",
            "AAAA\n",
            "Key-Derivation: Argon2id\n",
            "Argon2-Memory: 8192\n",
            "Argon2-Passes: 13\n",
            "Argon2-Parallelism: 1\n",
            "Argon2-Salt: 00112233\n",
            "Private-Lines: 1\n",
            short_sec, "\n",
            "Private-MAC: ", "deadbeef", "01234567",
        )
        putty_ppk_json = _join(
            '{"k": "',
            "PuTTY-", "User-", "Key-", "File-2: ssh-rsa\\n",
            "Encryption: none\\n",
            "Public-Lines: 1\\n",
            "AAAA\\n",
            "Private-Lines: 1\\n",
            short_sec, "\\n",
            "Private-MAC: ", "deadbeef",
            '"}',
        )
        putty_ppk_trunc = _join(
            "PuTTY-", "User-", "Key-", "File-2: ssh-rsa\n",
            "Private-Lines: 1\n",
            short_sec, "\n",
            "after_line",
        )
        putty_ppk_partial = _join(
            "err\n",
            "Private-", "Lines: 1\n",
            short_sec, "\n",
            "Private-MAC: ", "deadbeef", "\n",
            "after_line",
        )
        der_pkcs8 = _join("MIIEvQIBADANBgkqhkiG", "9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==")
        der_ed25519 = _join("MC4CAQAwBQYDK2VwBCIE", "ICAgICAgICAgICAgICAgICAgICAgICAgICAg")
        der_pem_b64 = _join("LS0tLS1CRUdJTi", "BQUklWQVRFIEtFWS0tLS0t")

        for probe in (
            pem_zero_label,
            pem_short_body,
            pem_named,
            putty_ppk,
            putty_ppk_short,
            putty_ppk_v3,
            putty_ppk_json,
            der_pkcs8,
            der_ed25519,
            der_pem_b64,
            _join("pkcs8=", der_pkcs8),
            _join("ed=", der_ed25519),
        ):
            out = lib.sanitize_diagnostic(probe)
            assert b64_line not in out
            assert short_sec not in out
            assert der_pkcs8 not in out
            assert der_ed25519 not in out
            assert "[REDACTED]" in out
            assert lib.sanitize_diagnostic(out) == out

        assert lib.sanitize_diagnostic(putty_ppk_json) == '{"k": "[REDACTED]"}'

        for trunc_probe in (pem_trunc, putty_ppk_trunc, putty_ppk_partial):
            out_trunc = lib.sanitize_diagnostic(trunc_probe)
            assert b64_line not in out_trunc
            assert short_sec not in out_trunc
            assert "after_line" in out_trunc
            assert lib.sanitize_diagnostic(out_trunc) == out_trunc

    def test_http_headers_auth_schemes_yaml_and_json_secrets(self) -> None:
        sec = _join("s3cr3t", "Val998877")
        bearer_kw = _join("Bear", "er ")
        basic_kw = _join("Bas", "ic ")
        api_key_sp = _join("Api-", "Key ")
        x_api_key_sp = _join("X-API-", "Key ")
        apikey_sp = _join("Api", "Key ")
        cases = [
            (_join("Authorization: ", bearer_kw, sec), "Authorization: [REDACTED]"),
            (_join("Authorization: ", bearer_kw, sec, "\r\n\tcont_", sec, "\r\nX-Safe: ok"),
             "Authorization: [REDACTED]\nX-Safe: ok"),
            (_join("X-Goog-Api-Key: ", sec), "X-Goog-Api-Key: [REDACTED]"),
            (_join("X-Goog-Signature: ", sec), "X-Goog-Signature: [REDACTED]"),
            (_join("X-Amz-Signature: ", sec), "X-Amz-Signature: [REDACTED]"),
            (_join("Private-Token: ", sec), "Private-Token: [REDACTED]"),
            (_join("API-Key: ", sec), "API-Key: [REDACTED]"),
            (_join("API  Key: ", sec), "API  Key: [REDACTED]"),
            (_join(api_key_sp, sec), _join(api_key_sp, "[REDACTED]")),
            (_join(apikey_sp, sec), _join(apikey_sp, "[REDACTED]")),
            (_join(x_api_key_sp, sec), _join(x_api_key_sp, "[REDACTED]")),
            (_join(api_key_sp, '"', sec, '"'), _join(api_key_sp, '"[REDACTED]"')),
            (_join(api_key_sp, "[REDACTED] ", sec), _join(api_key_sp, "[REDACTED]")),
            (_join(x_api_key_sp, "[[REDACTED]] ", sec), _join(x_api_key_sp, "[REDACTED]")),
            (_join("curl -H \"Authorization: ", bearer_kw, sec, "\" https://example.com"),
             'curl -H "Authorization: [REDACTED]" https://example.com'),
            (_join('{"raw": "Authorization: ', bearer_kw, sec, '\\r\\nX-Goog-Api-Key: ', sec, '\\r\\nX-Safe: 1"}'),
             '{"raw": "Authorization: [REDACTED]\\r\\nX-Goog-Api-Key: [REDACTED]\\r\\nX-Safe: 1"}'),
            (_join('{"api_token": "', sec, '", "ok": true}'), '{"api_token": "[REDACTED]", "ok": true}'),
            (_join('{\\"api_token\\": \\"', sec, '\\"}'), '{\\"api_token\\": \\"[REDACTED]\\"}'),
            (_join("api_token: |-\n  line1_", sec, "\n  line2_", sec, "\nsafe: yes"),
             "api_token: [REDACTED]\nsafe: yes"),
            (_join("error using ", bearer_kw, sec, " for call"),
             _join("error using ", bearer_kw, "[REDACTED] for call")),
            (_join("got ", basic_kw, sec, " failure"),
             _join("got ", basic_kw, "[REDACTED] failure")),
            (_join("AWS4-HMAC-SHA256 Credential=id/20260101/us-east-1/s3/", "aws4_", "request, SignedHeaders=host, Signature=", sec, " failed"),
             "AWS4-HMAC-SHA256 [REDACTED] failed"),
            (_join('Digest username="u", nonce="n", response="', sec, '" err'),
             "Digest [REDACTED] err"),
            (_join('Hawk id="i", ts="1", nonce="n", mac="', sec, '" err'),
             "Hawk [REDACTED] err"),
        ]
        for raw, expected in cases:
            got = lib.sanitize_diagnostic(raw)
            assert got == expected, f"raw={raw!r} got={got!r}"
            assert sec not in got
            assert lib.sanitize_diagnostic(got) == got

    def test_uri_userinfo_params_smuggling_cli_flags_and_token_prefixes(self) -> None:
        sec = _join("t0k", "Secret42")
        bearer_kw = _join("Bear", "er ")
        basic_kw = _join("Bas", "ic ")
        probes = [
            # URI userinfo variants (raw, user-only, slash-only-pw, at-slash-bare, 1x/2x pct, backslash, eq_dbl_slash, bare).
            (_join("https://alice:", sec, "@example.com/path"), "https://[REDACTED]@example.com/path"),
            (_join("https://", sec, "@example.com/path"), "https://[REDACTED]@example.com/path"),
            (_join("https://alice:/", sec, "@example.com/path"), "https://[REDACTED]@example.com/path"),
            (_join("https://alice", ":/", "@example.com/path"), "https://[REDACTED]@example.com/path"),
            (_join("https:///", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https://://", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https://", sec, "/@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https://alice/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https://alice%3A/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https://", sec, "@/path"), "https://[REDACTED]@/path"),
            (_join("https://alice@/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https://alice%40/", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("alice@/", sec, "@example.com"), "[REDACTED]@example.com"),
            (_join("alice:/", sec, "@example.com"), "[REDACTED]@example.com"),
            (_join(":/", sec, "@example.com"), "[REDACTED]@example.com"),
            (_join("://", sec, "@example.com"), "[REDACTED]@example.com"),
            (_join(":", sec, "@example.com"), "[REDACTED]@example.com"),
            (_join("/", sec, "@example.com"), "[REDACTED]@example.com"),
            (_join(sec, ":/@example.com"), "[REDACTED]@example.com"),
            (_join(sec, "/@example.com"), "[REDACTED]@example.com"),
            (_join("alice:pw/", sec, "@example.com"), "[REDACTED]@example.com"),
            (_join("https%3A%2F%2Falice%3A", sec, "%40example.com%2Fp"),
             "https%3A%2F%2F[REDACTED]%40example.com%2Fp"),
            (_join("https%3A%2F%2Falice%3A%2F", sec, "%40example.com/a"),
             "https%3A%2F%2F[REDACTED]%40example.com/a"),
            (_join("https%3A%2F%2F%2F", sec, "%40example.com/a"),
             "https%3A%2F%2F[REDACTED]%40example.com/a"),
            (_join("https%3A%2F%2Falice%40%2F", sec, "%40example.com/a"),
             "https%3A%2F%2F[REDACTED]%40example.com/a"),
            (_join("https%253A%252F%252Falice%253A", sec, "%2540example.com"),
             "https%253A%252F%252F[REDACTED]%2540example.com"),
            (_join("https:\\/\\/alice:", sec, "@example.com\\/p"),
             "https:\\/\\/[REDACTED]@example.com\\/p"),
            (_join("foo=//alice:", sec, "@example.com/p"), "foo=//[REDACTED]@example.com/p"),
            (_join("alice:", sec, "@db.example.com"), "[REDACTED]@db.example.com"),
            # Smuggling probes (spaced, double-bracket, double-slash, encoded).
            (_join("https://[REDACTED]/", sec, "@example.com/p"), "https://[REDACTED]@example.com/p"),
            (_join("https://[REDACTED]%40", sec, "@example.com/p"), "https://[REDACTED]@example.com/p"),
            (_join("https://[REDACTED] ", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https:// [REDACTED] ", sec, "@example.com/a"), "https://[REDACTED]@example.com/a"),
            (_join("https%3A%2F%2F%5BREDACTED%5D%2f", sec, "%40example.com/a"),
             "https%3A%2F%2F[REDACTED]%40example.com/a"),
            (_join("https%3A%2F%2F%5BREDACTED%5D%20", sec, "%40example.com/a"),
             "https%3A%2F%2F[REDACTED]%40example.com/a"),
            (_join("https://", sec, "@[REDACTED]/p"), "https://[REDACTED]@[REDACTED]/p"),
            (_join("Authorization: ", bearer_kw, "[REDACTED] ", sec), "Authorization: [REDACTED]"),
            (_join(bearer_kw, "[REDACTED]", sec, " tail"), _join(bearer_kw, "[REDACTED] tail")),
            (_join(bearer_kw, "[REDACTED] ", sec), _join(bearer_kw, "[REDACTED]")),
            (_join(bearer_kw, "[REDACTED] ", sec, " failed"), _join(bearer_kw, "[REDACTED] failed")),
            (_join(bearer_kw, "[[REDACTED]] ", sec), _join(bearer_kw, "[REDACTED]")),
            (_join(basic_kw, "[REDACTED] ", sec), _join(basic_kw, "[REDACTED]")),
            (_join("Digest ", "[REDACTED] ", sec), "Digest [REDACTED]"),
            (_join("// ", "[REDACTED] ", sec), "//[REDACTED]"),
            (_join("//", "[REDACTED] ", sec), "//[REDACTED]"),
            (_join("https:// ", "[REDACTED] ", sec), "https://[REDACTED]"),
            (_join("https://", "[REDACTED] ", sec), "https://[REDACTED]"),
            (_join("tok", "en=// ", "[REDACTED] ", sec), "token=[REDACTED]"),
            (_join("tok", "en=//", "[REDACTED] ", sec), "token=[REDACTED]"),
            (_join("foo=// ", "[REDACTED] ", sec), "foo=//[REDACTED]"),
            (_join("foo=//", "[REDACTED] ", sec), "foo=//[REDACTED]"),
            (_join("tok", "en=[REDACTED] ", sec), "token=[REDACTED]"),
            (_join("tok", "en=[[REDACTED]] ", sec), "token=[REDACTED]"),
            (_join("https://example.com/a?tok", "en=[REDACTED] ", sec, "&page=2"),
             "https://example.com/a?token=[REDACTED]&page=2"),
            (_join("https%3A%2F%2Fexample.com%2Fa%3Ftok", "en%3D%5BREDACTED%5D%20", sec, "%26page%3D2"),
             "https%3A%2F%2Fexample.com%2Fa%3Ftoken%3D[REDACTED]%26page%3D2"),
            ("token=[[REDACTED]]", "token=[REDACTED]"),
            (_join("tok", "en=[[REDACTED]]", sec), "token=[REDACTED]"),
            (_join("author", "ization=", bearer_kw, sec), "authorization=[REDACTED]"),
            # Query / matrix / fragment / bare params.
            (_join("https://example.com/a;jsessionid=", sec, "?key=", sec, "&otp=", sec, "&totp=", sec,
                   "&auth_code=", sec, "&hmac=", sec, "&x_goog_sig=", sec, "&code=", sec,
                   "&authorization=", sec, "&next=//evil.test/cb#access_token=", sec),
             "https://example.com/a;jsessionid=[REDACTED]?key=[REDACTED]&otp=[REDACTED]&totp=[REDACTED]"
             "&auth_code=[REDACTED]&hmac=[REDACTED]&x_goog_sig=[REDACTED]&code=[REDACTED]"
             "&authorization=[REDACTED]&next=[REDACTED]#access_token=[REDACTED]"),
            # CLI flags + benign trailing URL preservation & idempotency.
            (_join("cu", "rl ", "-u", " alice:", sec, " https://example.com"),
             _join("cu", "rl ", "-u [REDACTED] https://example.com")),
            (_join("cu", "rl ", "-u", "alice:", sec, " https://example.com"),
             _join("cu", "rl ", "-u[REDACTED] https://example.com")),
            (_join("cu", "rl ", "-U", " alice:", sec, " https://example.com"),
             _join("cu", "rl ", "-U [REDACTED] https://example.com")),
            (_join("cu", "rl ", "--oauth2-", "bearer=", sec, " https://example.com"),
             _join("cu", "rl ", "--oauth2-bearer=[REDACTED] https://example.com")),
            (_join("cu", "rl ", "--oauth2-", "bearer ", sec, " https://example.com"),
             _join("cu", "rl ", "--oauth2-bearer [REDACTED] https://example.com")),
            (_join("cu", "rl ", "--tok", "en [REDACTED] ", sec, " https://example.com"),
             _join("cu", "rl ", "--token [REDACTED] https://example.com")),
            (_join("cu", "rl ", "-u", " alice:", sec, " -U p:", sec, " --tok", "en ", sec,
                   " --bear", "er=", sec, " --oauth2-", "bearer ", sec, " --api-", "key ", sec,
                   " --pass", "word ", sec, " --us", "er bob:", sec, " --proxy-", "user q:", sec),
             _join("cu", "rl ", "-u [REDACTED] -U [REDACTED] --token [REDACTED] --bearer=[REDACTED]",
                   " --oauth2-bearer [REDACTED] --api-key [REDACTED] --password [REDACTED]",
                   " --user [REDACTED] --proxy-user [REDACTED]")),
        ]
        for raw, expected in probes:
            got = lib.sanitize_diagnostic(raw)
            assert got == expected, f"raw={raw!r} got={got!r}"
            assert sec not in got
            assert lib.sanitize_diagnostic(got) == got

        # Token prefixes & webhooks (all multi-arg assembled).
        tokens = [
            _join("pypi", "-", "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA"),
            _join("SG", ".", "AbCdEfGhIjKlMnOpQr", ".", "1234567890abcdefGHIJKL"),
            _join("MTIzNDU2Nzg5MDEyMzQ1Njc4", ".", "AbCdEf", ".", "0123456789abcdef0123456789ab"),
            _join("mfa", ".", "0123456789abcdef0123456789"),
            _join("https://hooks.", "slack", ".com/", "services/", "T00000000/B00000000/", "XXXXXXXXXXXXXXXX"),
            _join("https://", "discord", ".com/api/", "webhooks/", "123456789012345678/", "abcdef0123456789ABCDEF"),
            _join("eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
            _join("ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2"),
            _join("AK", "IA", "IOSFODNN7EXAMPLE"),
            _join("sk", "-", "ant-", "api03-", "aaaa1111", "bbbb2222", "cccc3333"),
        ]
        for tok in tokens:
            got = lib.sanitize_diagnostic(_join("err ", tok, " end"))
            assert got == "err [REDACTED] end", f"tok did not redact: {got!r}"
            assert lib.sanitize_diagnostic(got) == got

    def test_benign_strings_preserved_verbatim_and_idempotently(self) -> None:
        benign = [
            "git@github.com:org/repo.git",
            "ssh://git@github.com/org/repo.git",
            "https://example.com/docs/page?lang=en&page=2",
            "https://example.com/@alice/post",
            "https://example.com:8443/@alice/post",
            "https://[REDACTED]@example.com/@alice/post",
            "https://example.com/users/alice@example.com",
            "https://intranet/@alice/post",
            "mailto:alice@example.com",
            "exit code=0 status=ok",
            "python -u script.py",
            "adb --user 0",
            _join("error using ", "Bear", "er [REDACTED] for call"),
            _join("got ", "Bas", "ic [REDACTED] failure"),
            _join("tok", "en=[REDACTED] https://example.com"),
            "[REDACTED]",
        ]
        for s in benign:
            got = lib.sanitize_diagnostic(s)
            assert got == s, f"benign altered: {s!r} -> {got!r}"
            assert lib.sanitize_diagnostic(got) == s

    def test_adversarial_linear_timing_under_60ms_and_idempotent(self) -> None:
        basic_kw = _join("Bas", "ic ")
        bearer_red = _join("Bear", "er [REDACTED] ")
        tok_red = _join("tok", "en=[REDACTED] ")
        up_pair = _join("u", ":", "p", "@")
        probes: dict[str, str] = {
            "50k_cli_u": _join("-u ", "-u ") * 8_350,
            "100k_cli_u": _join("-u ", "-u ") * 16_700,
            "50k_basic": _join(basic_kw, "A" * 50_000),
            "100k_basic": _join(basic_kw, "A" * 100_000),
            "Basic*8k": basic_kw * 8_000,
            "50k_json_esc": _join('{"token": "', '\\"' * 25_000, '"}'),
            "50k_query": _join("https://example.com/?", "ab=1&" * 10_000, "tok", "en=sec"),
            "50k_colon": _join("a", ":") * 25_000,
            "enc_https_bare_at_50k": _join("https%3A%2F%2F" * 3_570, "@host"),
            "enc_https_bare_at_100k": _join("https%3A%2F%2F" * 7_140, "@host"),
            "enc_https_bare_at_red_50k": _join("https%3A%2F%2F[REDACTED]" * 2_080, "@host"),
            "enc2_https_bare_at_50k": _join("https%253A%252F%252F" * 2_770, "@host"),
            "enc2_lower_50k": _join("https%253a%252f%252f", "a%2540" * 8_333, "example.com"),
            "https_ats_up_4k": _join("https://", up_pair * 4_000, "host"),
            "https_ats_up_8k": _join("https://", up_pair * 8_000, "host"),
            "http_ats_up_4k": _join("http://", up_pair * 4_000, "host"),
            "http_ats_up_8k": _join("http://", up_pair * 8_000, "host"),
            "https_ats_sp_4k": _join("https://", "a@b ") * 4_000,
            "dbl_bracket_red": "[[REDACTED]]",
            "eq_dbl_open_50k": _join("tok", "en=", "[[" * 25_000),
            "nested_uri_bomb": _join("https://" * 6_250, up_pair, "host"),
            "c1_osc_50k": _join("\x9d" * 50_000, "\x1bX"),
            "at_slash_50k": _join("@/" * 25_000, "example.com"),
            "dbl_slash_50k": _join("// " * 16_000, "[REDACTED]"),
            "tok_red_rep_50k": tok_red * 3_000,
            "bearer_red_rep_50k": bearer_red * 3_000,
        }
        # Warm-up regex/code caches before measuring.
        lib.sanitize_diagnostic("warmup")

        for name, payload in probes.items():
            t0 = time.perf_counter()
            out1 = lib.sanitize_diagnostic(payload)
            dt1 = time.perf_counter() - t0
            t1 = time.perf_counter()
            out2 = lib.sanitize_diagnostic(out1)
            dt2 = time.perf_counter() - t1
            assert dt1 < 0.06, f"{name} pass 1 too slow: {dt1 * 1000:.2f}ms"
            assert dt2 < 0.06, f"{name} pass 2 too slow: {dt2 * 1000:.2f}ms"
            assert out2 == out1, f"{name} not idempotent"

        assert lib.sanitize_diagnostic(probes["dbl_bracket_red"]) == "[REDACTED]"
        assert lib.sanitize_diagnostic(probes["eq_dbl_open_50k"]) == "token=[REDACTED]"
        assert lib.sanitize_diagnostic(probes["https_ats_up_8k"]) == "https://[REDACTED]@host"
        assert lib.sanitize_diagnostic(probes["http_ats_up_8k"]) == "http://[REDACTED]@host"
        assert lib.sanitize_diagnostic(probes["nested_uri_bomb"]).endswith("[REDACTED]@host")
        assert lib.sanitize_diagnostic(probes["c1_osc_50k"]) == ""


# ---- 4. End-to-end caller verification (Claude JSON & Codex TOML CLIs) --------------------


class TestCallerEndToEnd:
    def test_claude_and_codex_cli_reject_symlink_write_and_poisoned_home(self, tmp_path: Path) -> None:
        desired_json = tmp_path / "desired.json"
        desired_json.write_text('{"model": "opus"}\n', encoding="utf-8")
        desired_toml = tmp_path / "desired.toml"
        desired_toml.write_text('model = "gpt-6.1-sol"\n', encoding="utf-8")

        real_out = tmp_path / "real.out"
        real_out.write_text("orig\n", encoding="utf-8")
        sym_out = tmp_path / "sym.out"
        sym_out.symlink_to(real_out)

        for cli, desired in ((CLAUDE_CLI, desired_json), (CODEX_CLI, desired_toml)):
            # Symlink write target exits 1 cleanly without modifying target.
            proc = subprocess.run(
                [sys.executable, str(cli), "--desired", str(desired), "--write", str(sym_out)],
                input="",
                capture_output=True,
                text=True,
            )
            assert proc.returncode == 1
            assert "cannot write" in proc.stderr
            assert "Traceback" not in proc.stderr
            assert real_out.read_text(encoding="utf-8") == "orig\n"

            # Poisoned HOME exits 1 cleanly on --write.
            bad_env = dict(os.environ)
            bad_env["HOME"] = "relative/bad/home"
            proc_home = subprocess.run(
                [sys.executable, str(cli), "--desired", str(desired), "--write", str(tmp_path / "out.cfg")],
                input="",
                capture_output=True,
                text=True,
                env=bad_env,
            )
            assert proc_home.returncode == 1
            assert "refusing to write" in proc_home.stderr
            assert "Traceback" not in proc_home.stderr
