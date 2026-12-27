"""Unit tests for hardened bin/ade_coord_wake_once.py."""
from __future__ import annotations

import contextlib
import gc
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock
import warnings

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "bin" / "ade_coord_wake_once.py"
_LIB_DIR = str(REPO_ROOT / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

import ade_diag_redact


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module(name: str = "ade_coord_wake_once_test", path: Path = SCRIPT_PATH):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to create module spec")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def _write_json(path: Path, obj: object, mode: int = 0o600) -> Path:
    path.write_text(json.dumps(obj), encoding="utf-8")
    os.chmod(path, mode)
    return path


def _make_coord_tree(root: Path, *, role: str = "lead_role", wake: bool = True):
    state_dir = root / "state"
    state_dir.mkdir(mode=0o700)
    manifest = _write_json(
        root / "manifest.json",
        {"generation": "gen1", "reconciled": True},
    )
    cfg_data = {
        "generation": "gen1",
        "generation_manifest": str(manifest),
        "state_dir": str(state_dir),
        "identity": {"host": "host1", "server": "srv1"},
        "roles": {role: {"wake": wake, "ownership_epoch": 1}},
        "claims": {},
        "aliases": {},
        "assignments": {},
    }
    cfg_path = _write_json(root / "config.json", cfg_data)
    marker_path = _write_json(root / "marker.json", {"config": str(cfg_path)})
    return state_dir, manifest, cfg_path, marker_path, cfg_data


class WakeOnceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_module()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name).resolve()

    def _run_main(self, argv: list[str], env: dict[str, str] | None = None):
        # Flush leaked sqlite3 connections from earlier test modules (e.g. Python 3.14 GC).
        gc.collect()
        stdout = io.StringIO()
        stderr = io.StringIO()
        ctx = mock.patch.dict(os.environ, env, clear=False) if env is not None else contextlib.nullcontext()
        with (
            ctx,
            warnings.catch_warnings(),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            warnings.filterwarnings("ignore", category=ResourceWarning, message=r".*sqlite3\.Connection.*")
            rc = self.mod.main(argv)
        return rc, stdout.getvalue(), stderr.getvalue()

    def test_happy_path_and_deferred_busy_unicode_owner(self) -> None:
        _state_dir, _manifest, cfg_path, marker_path, cfg_data = _make_coord_tree(self.root)
        fake_wake = types.SimpleNamespace(
            wake=lambda _cfg, _role: {"status": "deferred-busy", "processed": False}
        )
        fake_coord = types.SimpleNamespace(
            __file__=str(REPO_ROOT / "bin" / "ade_coord.py"),
            CoordinationError=type("CoordinationError", (ValueError,), {}),
            config=lambda: cfg_data,
            _sibling=lambda name: fake_wake,
            call=lambda cmd, req, cfg=None: {"record": {"owner": {"agent": "ag_\U0001f680_h1"}}},
        )
        env = {
            "HOME": str(self.root),
            "ADE_COORD_CONFIG": str(cfg_path),
            "ADE_COORD_ENROLLMENT_MARKER": str(marker_path),
        }
        with mock.patch.object(self.mod, "_coord", return_value=fake_coord):
            rc, out, err = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        parsed = json.loads(out)
        self.assertEqual(
            parsed,
            {"ok": True, "result": {"status": "deferred-busy", "processed": False, "owner_agent": "ag_\U0001f680_h1"}},
        )

    def test_deferred_busy_drops_invalid_owner_and_survives_lookup_error(self) -> None:
        _state_dir, _manifest, cfg_path, marker_path, cfg_data = _make_coord_tree(self.root)
        fake_wake = types.SimpleNamespace(
            wake=lambda _cfg, _role: {"status": "deferred-busy", "processed": False}
        )

        def _bad_owner(_cmd, _req, cfg=None):
            return {"record": {"owner": {"agent": "ag\x1b[31m"}}}

        fake_coord = types.SimpleNamespace(
            CoordinationError=type("CoordinationError", (ValueError,), {}),
            config=lambda: cfg_data,
            _sibling=lambda _name: fake_wake,
            call=_bad_owner,
        )
        env = {
            "HOME": str(self.root),
            "ADE_COORD_CONFIG": str(cfg_path),
            "ADE_COORD_ENROLLMENT_MARKER": str(marker_path),
        }
        with mock.patch.object(self.mod, "_coord", return_value=fake_coord):
            rc, out, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 0)
        self.assertNotIn("owner_agent", json.loads(out)["result"])

        fake_coord.call = mock.Mock(side_effect=RuntimeError("boom"))
        with mock.patch.object(self.mod, "_coord", return_value=fake_coord):
            rc2, out2, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc2, 0)
        self.assertEqual(json.loads(out2)["result"]["status"], "deferred-busy")

    def test_role_not_enrolled_unsafe_error_code_and_oversized_response(self) -> None:
        env = {
            "HOME": str(self.root),
            "ADE_COORD_CONFIG": "",
            "ADE_COORD_ENROLLMENT_MARKER": str(self.root / "absent.json"),
        }
        coord_err = type("CoordinationError", (ValueError,), {})
        fake_coord = types.SimpleNamespace(
            CoordinationError=coord_err,
            config=lambda: None,
            _sibling=lambda _name: types.SimpleNamespace(wake=lambda _c, _r: {}),
        )
        with mock.patch.object(self.mod, "_coord", return_value=fake_coord):
            rc, out, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out), {"ok": False, "error": {"code": "ROLE_NOT_ENROLLED"}})

        fake_coord.config = mock.Mock(side_effect=coord_err("secret\x1b[31m value with spaces"))
        with mock.patch.object(self.mod, "_coord", return_value=fake_coord):
            rc2, out2, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc2, 1)
        self.assertEqual(json.loads(out2), {"ok": False, "error": {"code": "UNKNOWN"}})

        fake_coord.config = lambda: {"roles": {"lead_role": {"wake": True}}}
        fake_coord._sibling = lambda _n: types.SimpleNamespace(
            wake=lambda _c, _r: {"blob": "x" * (self.mod.MAX_OUTPUT_BYTES + 10)}
        )
        with mock.patch.object(self.mod, "_coord", return_value=fake_coord):
            rc3, out3, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc3, 1)
        self.assertEqual(json.loads(out3), {"ok": False, "error": {"code": "RESPONSE_TOO_LARGE"}})

    def test_role_validation_rejects_bad_values(self) -> None:
        bad_roles = [
            "",
            "a" * 129,
            "role.dot",
            "role/slash",
            "role space",
            "role\x00nul",
            "role\x1besc",
            "role\u202ebidi",
            "role\ud800sur",
            "role;semi",
        ]
        for bad in bad_roles:
            with self.subTest(bad=repr(bad)):
                rc, out, _ = self._run_main(["--role", bad], env={"HOME": str(self.root)})
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(out), {"ok": False, "error": {"code": "INVALID_ROLE"}})

    def test_env_validation_home_and_paths(self) -> None:
        cases = [
            ({"HOME": ""}, "INVALID_HOME"),
            ({"HOME": "relative/path"}, "INVALID_HOME"),
            ({"HOME": "/" + "a" * self.mod.MAX_HOME_LEN}, "INVALID_HOME"),
            ({"HOME": "/" + "\u00e9" * 2048}, "INVALID_HOME"),
            ({"HOME": str(self.root) + "\x07"}, "INVALID_HOME"),
            ({"HOME": str(self.root) + "\u202e"}, "INVALID_HOME"),
            ({"HOME": str(self.root), "ADE_COORD_CONFIG": "rel.json"}, "INVALID_CONFIG_PATH"),
            ({"HOME": str(self.root), "ADE_COORD_ENROLLMENT_MARKER": "rel.json"}, "INVALID_MARKER_PATH"),
            ({"HOME": str(self.root), "ADE_COORD_BUNDLE_ROOT": "rel"}, "INVALID_BUNDLE_PATH"),
            ({"HOME": str(self.root), "ADE_COORD_METRICS": "rel"}, "INVALID_METRICS_PATH"),
            ({"HOME": str(self.root), "ADE_PASEO_BIN": "paseo\nbin"}, "INVALID_PASEO_BIN"),
        ]
        for env, expected in cases:
            with self.subTest(expected=expected, env=env):
                rc, out, _ = self._run_main(["--role", "lead_role"], env=env)
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(out), {"ok": False, "error": {"code": expected}})

        # Test lone surrogate and embedded NUL directly against _validate_env (Linux environ blocks putenv).
        for env, expected in (
            ({"HOME": str(self.root) + "\ud800"}, "INVALID_HOME"),
            ({"HOME": str(self.root), "PASEO_AGENT_ID": "ag\x00id"}, "INVALID_ENV"),
        ):
            with self.subTest(expected=expected, direct_env=True):
                with mock.patch.object(self.mod.os, "environ", env):
                    rc, out, _ = self._run_main(["--role", "lead_role"])
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(out), {"ok": False, "error": {"code": expected}})

    def test_safe_io_rejects_symlinks_fifo_oversized_and_writable(self) -> None:
        state_dir, manifest, cfg_path, marker_path, _cfg_data = _make_coord_tree(self.root)

        # Symlinked config
        cfg_link = self.root / "cfg_link.json"
        cfg_link.symlink_to(cfg_path)
        rc, out, _ = self._run_main(
            ["--role", "lead_role"],
            env={"HOME": str(self.root), "ADE_COORD_CONFIG": str(cfg_link)},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "INVALID_ENROLLMENT_OR_GENERATION")

        # Symlinked marker when config unset
        marker_link = self.root / "marker_link.json"
        marker_link.symlink_to(marker_path)
        rc, out, _ = self._run_main(
            ["--role", "lead_role"],
            env={"HOME": str(self.root), "ADE_COORD_CONFIG": "", "ADE_COORD_ENROLLMENT_MARKER": str(marker_link)},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "ENROLLMENT_MARKER_INVALID")

        # FIFO (named pipe) must fail immediately via O_NONBLOCK | S_ISREG check
        fifo = self.root / "cfg.fifo"
        os.mkfifo(fifo, 0o600)
        t0 = time.monotonic()
        rc, out, _ = self._run_main(
            ["--role", "lead_role"],
            env={"HOME": str(self.root), "ADE_COORD_CONFIG": str(fifo)},
        )
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "INVALID_ENROLLMENT_OR_GENERATION")

        # Group-writable config rejected
        os.chmod(cfg_path, 0o660)
        rc, out, _ = self._run_main(
            ["--role", "lead_role"],
            env={"HOME": str(self.root), "ADE_COORD_CONFIG": str(cfg_path)},
        )
        os.chmod(cfg_path, 0o600)
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "INVALID_ENROLLMENT_OR_GENERATION")

        # Oversized config rejected
        big_cfg = self.root / "big.json"
        big_cfg.write_bytes(b" " * (self.mod.MAX_JSON_BYTES + 1))
        os.chmod(big_cfg, 0o600)
        rc, out, _ = self._run_main(
            ["--role", "lead_role"],
            env={"HOME": str(self.root), "ADE_COORD_CONFIG": str(big_cfg)},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "INVALID_ENROLLMENT_OR_GENERATION")

        # Symlinked registry rejected
        real_reg = self.root / "real_reg.json"
        _write_json(real_reg, {"version": 1, "generation": "gen1", "roles": {}, "aliases": {}, "assignments": {}, "claims": {}})
        (state_dir / "enrolled_registry.json").symlink_to(real_reg)
        rc, out, _ = self._run_main(
            ["--role", "lead_role"],
            env={"HOME": str(self.root), "ADE_COORD_CONFIG": str(cfg_path)},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "INVALID_ENROLLMENT_OR_GENERATION")

        # Symlinked manifest rejected
        (state_dir / "enrolled_registry.json").unlink()
        man_link = self.root / "man_link.json"
        man_link.symlink_to(manifest)
        cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg_data["generation_manifest"] = str(man_link)
        _write_json(cfg_path, cfg_data)
        rc, out, _ = self._run_main(
            ["--role", "lead_role"],
            env={"HOME": str(self.root), "ADE_COORD_CONFIG": str(cfg_path)},
        )
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "INVALID_ENROLLMENT_OR_GENERATION")

    def test_strict_json_guards(self) -> None:
        state_dir, manifest, cfg_path, _marker, cfg_data = _make_coord_tree(self.root)
        env = {"HOME": str(self.root), "ADE_COORD_CONFIG": str(cfg_path)}

        # Duplicate keys
        cfg_path.write_text('{"generation":"gen1","generation":"gen2"}', encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        rc, out, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "INVALID_ENROLLMENT_OR_GENERATION")

        # Huge integer digit cap (py3.10 DoS defense)
        huge_int = "9" * (self.mod.MAX_INT_DIGITS + 10)
        cfg_path.write_text('{"n":' + huge_int + "}", encoding="utf-8")
        with self.assertRaises(self.mod._WakeGuardError):
            self.mod._parse_strict_json(cfg_path.read_bytes(), error_code="BAD_JSON")

        # Deep nesting defeated iteratively without RecursionError
        deep = b"[" * (self.mod.MAX_JSON_DEPTH + 5) + b"]" * (self.mod.MAX_JSON_DEPTH + 5)
        with self.assertRaises(self.mod._WakeGuardError):
            self.mod._parse_strict_json(deep, error_code="BAD_JSON")

        # Non-finite constants, BOM, NUL, invalid UTF-8
        for bad_raw in (
            b'{"a": NaN}',
            b'{"a": Infinity}',
            b'\xef\xbb\xbf{"a": 1}',
            b'{"a": "x\x00y"}',
            b"\xff\xfe",
        ):
            with self.subTest(raw=bad_raw):
                with self.assertRaises(self.mod._WakeGuardError):
                    self.mod._parse_strict_json(bad_raw, error_code="BAD_JSON")

        # bool rejected for int (ownership_epoch, version) and int rejected for bool (reconciled, wake)
        bad_epoch = {**cfg_data, "roles": {"lead_role": {"wake": True, "ownership_epoch": True}}}
        _write_json(cfg_path, bad_epoch)
        rc, _, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 1)

        bad_wake = {**cfg_data, "roles": {"lead_role": {"wake": 1}}}
        _write_json(cfg_path, bad_wake)
        rc, _, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 1)

        _write_json(cfg_path, cfg_data)
        _write_json(manifest, {"generation": "gen1", "reconciled": 1})
        rc, _, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 1)

        _write_json(manifest, {"generation": "gen1", "reconciled": True})
        _write_json(
            state_dir / "enrolled_registry.json",
            {"version": True, "generation": "gen1", "roles": {}, "aliases": {}, "assignments": {}, "claims": {}},
        )
        rc, _, _ = self._run_main(["--role", "lead_role"], env=env)
        self.assertEqual(rc, 1)

    def test_coord_loader_rejects_symlink_and_nul_and_stale_sys_modules(self) -> None:
        iso_dir = self.root / "bin"
        iso_dir.mkdir(mode=0o755)
        wake_copy = iso_dir / "ade_coord_wake_once.py"
        shutil.copy2(SCRIPT_PATH, wake_copy)
        real_target = self.root / "other.py"
        real_target.write_text("VALUE = 1\n", encoding="utf-8")
        os.chmod(real_target, 0o600)
        (iso_dir / "ade_coord.py").symlink_to(real_target)
        iso_mod = _load_module("iso_wake_once_symlink", wake_copy)
        with mock.patch.dict(sys.modules, {"ade_coord": types.SimpleNamespace(__file__=None)}):
            with self.assertRaises(iso_mod._WakeGuardError) as ctx:
                iso_mod._coord()
        self.assertEqual(ctx.exception.code, "COORD_LOAD_FAILED")

        # NUL byte in sibling module
        (iso_dir / "ade_coord.py").unlink()
        (iso_dir / "ade_coord.py").write_bytes(b"VALUE = 1\x00\n")
        os.chmod(iso_dir / "ade_coord.py", 0o600)
        with self.assertRaises(iso_mod._WakeGuardError) as ctx2:
            iso_mod._coord()
        self.assertEqual(ctx2.exception.code, "COORD_LOAD_FAILED")

    def test_keyboard_interrupt_exits_130(self) -> None:
        with mock.patch.object(self.mod, "_coord", side_effect=KeyboardInterrupt):
            rc, out, _ = self._run_main(
                ["--role", "lead_role"],
                env={"HOME": str(self.root), "ADE_COORD_CONFIG": "", "ADE_COORD_ENROLLMENT_MARKER": str(self.root / "none")},
            )
        self.assertEqual(rc, 130)
        self.assertEqual(json.loads(out), {"ok": False, "error": {"code": "INTERRUPTED"}})

    def test_real_coord_loads_and_reports_unenrolled(self) -> None:
        res = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--role", "lead_role"],
            env={
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(self.root),
                "ADE_COORD_CONFIG": "",
                "ADE_COORD_ENROLLMENT_MARKER": str(self.root / "absent.json"),
            },
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(res.returncode, 1)
        self.assertEqual(json.loads(res.stdout), {"ok": False, "error": {"code": "ROLE_NOT_ENROLLED"}})
        self.assertEqual(res.stderr, "")

    def test_argparse_sanitizes_untrusted_diagnostics(self) -> None:
        secret = _join("Val", "Tok", "998877", "Zz")
        bad_flag = _join("--", "pass", "word=", secret, "\x1b[31m")
        rc, out, err = self._run_main([bad_flag, "--role", "lead_role"])
        self.assertEqual(rc, 2)
        self.assertEqual(out, "")
        self.assertNotIn(secret, err)
        self.assertNotIn("\x1b", err)
        self.assertIn("[REDACTED]", err)

    def test_sanitize_diag_delegates_to_shared_ade_diag_redact(self) -> None:
        self.assertIs(self.mod._shared_sanitize_diagnostic, ade_diag_redact.sanitize_diagnostic)

        calls: list[tuple[object, int | None, int | None, bool]] = []
        real_shared = self.mod._shared_sanitize_diagnostic

        def spy(
            value: object,
            *,
            max_len: int | None = ade_diag_redact.DEFAULT_MAX_LEN,
            max_bytes: int | None = None,
            single_line: bool = True,
        ) -> str:
            calls.append((value, max_len, max_bytes, single_line))
            return real_shared(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

        with mock.patch.object(self.mod, "_shared_sanitize_diagnostic", side_effect=spy):
            self.assertEqual(self.mod._sanitize_diag("probe"), "probe")
            self.assertEqual(self.mod._sanitize_diag("probe", max_len=64), "probe")
            self.assertEqual(self.mod._sanitize_diag(None), "")
            bad_flag = _join("--", "tok", "en=", "Sec", "Spy", "1122")
            rc, _out, err = self._run_main([bad_flag, "--role", "lead_role"])

        self.assertEqual(rc, 2)
        self.assertNotIn("SecSpy1122", err)
        self.assertIn("[REDACTED]", err)
        self.assertEqual(
            calls[:3],
            [
                ("probe", self.mod.MAX_DIAG_LEN, self.mod.MAX_DIAG_LEN, True),
                ("probe", 64, 64, True),
                (None, self.mod.MAX_DIAG_LEN, self.mod.MAX_DIAG_LEN, True),
            ],
        )
        self.assertTrue(
            any(
                isinstance(val, str)
                and "SecSpy1122" in val
                and max_len == self.mod.MAX_DIAG_LEN
                and max_bytes == self.mod.MAX_DIAG_LEN
                and single_line is True
                for val, max_len, max_bytes, single_line in calls[3:]
            ),
            calls[3:],
        )

    def test_sanitize_diag_integration_redaction_coercion_and_bounds(self) -> None:
        sec = _join("Sec", "Val", "123456", "Xy")
        tok_gh = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1")
        tok_sk = _join("sk-", "ant-", "api03-AbCdEf1234567890")
        auth_hdr = _join("Author", "ization: Be", "arer ", sec)
        pem = _join("-----BEGIN ", "RSA PRIVATE KEY-----\n", sec, "\n-----END ", "RSA PRIVATE KEY-----\nafter")
        ppk = _join("PuTTY-User-Key-File-", "3: ssh-ed25519\nPrivate-Lines: 1\n", sec, "\nPrivate-MAC: deadbeef0123")

        samples = [
            (_join("err \x1b[31m", tok_sk, "\x1b[0m\u200b\r\nline2"), tok_sk),
            (tok_gh, "A1b2C3d4E5f6G7h8I9j0K1"),
            (auth_hdr, sec),
            (_join("cu", "rl ", "-u ", "alice:", sec, " https://example.invalid/ok"), sec),
            (_join("cu", "rl ", "--user=", "alice:", sec, " https://example.invalid/ok"), sec),
            (_join("cu", "rl ", '-H "', auth_hdr, '" https://example.invalid/ok'), sec),
            (_join("https://", "alice:", sec, "@example.invalid/repo"), sec),
            (_join("https://hooks.sl", "ack.com/ser", "vices/T00000001/B00000002/", sec), sec),
            (pem, sec),
            (ppk, sec),
            (_join('{"api_', 'key": "', sec, '"}'), sec),
            (_join("export API_", "KEY=", sec), sec),
            (_join("tool --pass", "word=", sec), sec),
        ]
        for raw, needle in samples:
            with self.subTest(raw=raw[:32]):
                once = self.mod._sanitize_diag(raw)
                twice = self.mod._sanitize_diag(once)
                self.assertNotIn(needle, once)
                self.assertNotIn("\x1b", once)
                self.assertNotIn("\u200b", once)
                self.assertNotIn("\n", once)
                self.assertNotIn("\r", once)
                self.assertEqual(once, twice)
                self.assertEqual(
                    once,
                    ade_diag_redact.sanitize_diagnostic(
                        raw,
                        max_len=self.mod.MAX_DIAG_LEN,
                        max_bytes=self.mod.MAX_DIAG_LEN,
                        single_line=True,
                    ),
                )

        for benign in (
            "Invalid bearer token provided",
            "git push -u origin main",
            "TOKEN_TTL=3600 max_tokens=1024",
            "see https://example.invalid or mail alice@example.invalid",
        ):
            self.assertEqual(self.mod._sanitize_diag(benign), benign)

        # Coercion, UTF-8 byte bounds, and atomic [REDACTED] truncation.
        self.assertEqual(self.mod._sanitize_diag(None), "")
        self.assertEqual(self.mod._sanitize_diag(123), "123")
        self.assertEqual(self.mod._sanitize_diag(b"ok\x1b[31m!"), "ok!")
        self.assertEqual(self.mod._sanitize_diag("a\ud800b"), "ab")
        cut = self.mod._sanitize_diag("ab\U0001f680\u4e2d", max_len=8)
        self.assertEqual(cut, "ab...")
        self.assertLessEqual(len(cut.encode("utf-8")), 8)
        cut2 = self.mod._sanitize_diag("ab\U0001f680\u4e2dX", max_len=9)
        self.assertEqual(cut2, "ab\U0001f680...")
        self.assertLessEqual(len(cut2.encode("utf-8")), 9)
        self.assertEqual(self.mod._sanitize_diag("ok [REDACTED] tail", max_len=10), "ok ...")
        self.assertEqual(self.mod._sanitize_diag("ok [REDACTED] tail", max_len=16), "ok [REDACTED]...")

    def test_unicode_category_control_and_surrogate_guards(self) -> None:
        for bad_cf in ("\u061c", "\u200b", "\u202e", "\u2066", "\ufeff", "\u2028", "\u2029", "\x85", "\ud800"):
            with self.subTest(bad=repr(bad_cf)):
                with self.assertRaises(self.mod._WakeGuardError):
                    self.mod._validate_bounded_str(
                        "/tmp/path" + bad_cf,
                        max_len=128,
                        code="BAD_PATH",
                        require_abs=True,
                        reject_bidi=True,
                    )
        # Non-path text checks (reject_bidi=False) still reject Cc/Cs/Zl/Zp.
        for bad_txt in ("\x85", "\u2028", "\u2029", "\ud800"):
            with self.subTest(bad_txt=repr(bad_txt)):
                with self.assertRaises(self.mod._WakeGuardError):
                    self.mod._validate_bounded_str(
                        "ag_" + bad_txt,
                        max_len=128,
                        code="BAD_TEXT",
                        reject_bidi=False,
                    )
        # Escaped surrogate inside a JSON key is rejected by _parse_strict_json.
        with self.assertRaises(self.mod._WakeGuardError):
            self.mod._parse_strict_json(b'{"bad\\ud800key": 1}', error_code="BAD_JSON")


if __name__ == "__main__":
    unittest.main()
