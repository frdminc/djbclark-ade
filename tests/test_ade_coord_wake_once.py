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

    def test_truncate_utf8_never_splits_codepoints(self) -> None:
        s = "ab\U0001f680\u4e2d"
        cut = self.mod._truncate_utf8(s, max_chars=10, max_bytes=5)
        self.assertEqual(cut, "ab")
        cut2 = self.mod._truncate_utf8(s, max_chars=10, max_bytes=6)
        self.assertEqual(cut2, "ab\U0001f680")
        self.assertNotIn("\ud800", self.mod._truncate_utf8("a\ud800b", max_chars=10, max_bytes=10))

    def test_sanitizer_secret_classes_and_idempotency(self) -> None:
        s1 = _join("Sec", "Val", "123456", "Xy")
        s2 = _join("Alt", "Val", "654321", "Wz")
        tok_gh = _join("gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1")
        tok_sk = _join("sk-", "ant-", "api03-AbCdEf1234567890")
        tok_jwt = _join("eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJ", "zdWIiOiIxMjM0NTYifQ", ".", "sig1234567890")
        tok_age = _join("AGE-SECRET-KEY-", "1QQQQQQQQQQQQQQQQQQQQ")
        der_80 = _join("MII", "EvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC", "7xYz9AbCdEf12345678901234567890")
        pem = _join("-----BEGIN ", "RSA PRIVATE KEY-----\n", s1, "\n-----END ", "RSA PRIVATE KEY-----")
        ppk_cr = _join(
            "PuTTY-User-Key-File-",
            "2: ssh-rsa\rEncryption: none\rPrivate-Lines: 2\r",
            s1,
            "\r",
            s2,
            "\rPrivate-MAC: deadbeef0123456789abcdef",
        )
        probes = [
            ("pem", pem, [s1]),
            ("ppk_cr", ppk_cr, [s1, s2, "deadbeef0123456789abcdef"]),
            ("ppk_orphan_cr", _join("ok\rPrivate-Lines: 1\r", s1, "\rnextok"), [s1]),
            ("ppk_orphan_mac", _join("x\rPrivate-MAC: deadbeef0123456789abcdef\ry"), ["deadbeef0123456789abcdef"]),
            ("age", tok_age, ["QQQQQQQQQQQQQQQQQQQQ"]),
            ("der_b64_pkcs8_80", der_80, ["EvQIBADANBgkqhkiG9w0"]),
            ("slack_wh_short", _join("https://", "hooks.slack.com/", "services/", "T12345/", "B67890/", "AbCdEf123456"), ["T12345", "B67890", "AbCdEf123456"]),
            ("slack_wh_pct", _join("https://", "hooks.slack.com%2f", "services%2f", "T12345%2f", "B67890%2f", "AbCdEf123456"), ["T12345", "B67890", "AbCdEf123456"]),
            ("discord_v10", _join("https://", "discord.com/api/", "v10/", "webhooks/123456789012/", s1), ["123456789012", s1]),
            ("discord_unv", _join("https://", "discordapp.com/api/", "webhooks/123456789012/", s1), ["123456789012", s1]),
            ("discord_pct", _join("https://", "discord.com%2fapi%2f", "v9%2f", "webhooks%2f123456789012%2f", s1), ["123456789012", s1]),
            ("gh_tok", tok_gh, ["A1b2C3d4E5f6G7h8I9j0K1"]),
            ("sk_tok", tok_sk, ["api03-AbCdEf1234567890"]),
            ("jwt", tok_jwt, ["hbGciOiJIUzI1NiJ9", "zdWIiOiIxMjM0NTYifQ", "sig1234567890"]),
            ("env_tok", _join("API_", "TOKEN=", s1), [s1]),
            ("env_export_tok", _join("export MY_", "TOKEN=", s1), [s1]),
            ("yaml_pw", _join("db_", "pass", "word: ", s1), [s1]),
            ("json_tok", _join('{"api_', 'token": "', s1, '"}'), [s1]),
            ("json_pw", _join('{"pass', 'word": "', s1, '"}'), [s1]),
            ("json_esc_kv", _join('{\\"api_', 'token\\":\\"', s1, '\\"}'), [s1]),
            ("json_esc_kv2", _join('{\\\\"pass', 'word\\\\":\\\\"', s1, '\\\\"}'), [s1]),
            ("cli_u", _join("tool -u alice:", s1, " https://example.com"), [s1]),
            ("cli_u_spaced", _join("tool -u alice : ", s1, " https://example.com"), [s1]),
            ("cli_u_spaced2", _join("tool --user alice: ", s1), [s1]),
            ("crlf_hdr", _join("ok\r\nX-Auth-", "Token: ", s1), [s1]),
            ("crlf_pct_hdr", _join("ok%0d%0aSet-", "Cookie: ", s1), [s1]),
            ("hdr_x_auth_token_nocolon", _join("X-Auth-", "Token ", s1), [s1]),
            ("ovh_app", _join("X-Ovh-", "Application: ", s1), [s1]),
            ("ovh_cons", _join("X-Ovh-", "Consumer: ", s1), [s1]),
            ("ovh_sig", _join("X-Ovh-", "Signature ", s1), [s1]),
            ("ovh_env", _join("OVH_CONSUMER_", "KEY=", s1), [s1]),
            ("prose_bearer", _join("using bear", "er ", s1), [s1]),
            ("prose_tok", _join("the api ", "token is ", s1), [s1]),
            ("pct_mixed_1", _join("user%3a", s1, "@host/path"), [s1]),
            ("pct_mixed_2", _join("user:", s1, "%40/host"), [s1]),
            ("pct_mixed_3", _join("user%253a", s1, "%2540/host"), [s1]),
            ("bare_at_slash", _join(s1, "@/host"), [s1]),
            ("bare_at_pct_slash", _join(s1, "%40%2fhost"), [s1]),
            ("https_sp_at", _join("https:// ", s1, "@example.com/a"), [s1]),
            ("red_at_bare_tok", _join("[REDACTED]@", s1), [s1]),
            ("red_at_bare_slash", _join("[REDACTED]@/", s1), [s1]),
            ("spaced_red_at", _join("[REDACTED] ", s1, "@example.com"), [s1]),
            ("dbl_slash_eq_red_sp", _join("https://h//tok=[REDACTED] ", s1), [s1]),
            ("trail_q_dot_space", _join("https://h/?tok", "en=", s1, ". ", s2), [s1, s2]),
            ("trail_q_space", _join("tok", "en=", s1, "? ", s2), [s1, s2]),
            ("digest", _join('Digest username="alice", response="', s1, '", nonce="', s2, '"'), ["alice", s1, s2]),
            ("digest_hdr", _join("Authori", "zation: Di", 'gest username="a", response="', s1, '"'), [s1]),
            ("digest_hdr_crlf", _join("ok\r\nAuthori", "zation: Di", 'gest username="a", response="', s1, '"'), [s1]),
            ("digest_hdr_json_esc", _join('{"h": "Authori', "zation: Di", 'gest username=\\"a\\", response=\\"', s1, '\\""}'), [s1]),
            ("digest_unquoted", _join("Authori", "zation: Di", "gest username=a, response=", s1), [s1]),
            ("digest_unclosed", _join("Authori", "zation: Di", 'gest username="', s1), [s1]),
            ("discord_rel", _join("/api/", "v9/", "webhooks/", "123456789012345678/", s1), ["123456789012345678", s1]),
            ("discord_rel_unv", _join("/api/", "webhooks/", "123456789012345678/", s1), ["123456789012345678", s1]),
            ("discord_rel_pct", _join("%2fapi%2f", "v9%2f", "webhooks%2f", "123456789012345678%2f", s1), ["123456789012345678", s1]),
            ("red_smug_tok_sp", _join("tok", "en=[REDACTED] ", s1), [s1]),
            ("red_smug_tok_sp_multi", _join("tok", "en=[REDACTED] ", s1, " [REDACTED] ", s2), [s1, s2]),
            ("red_smug_tok_sp_bearer", _join("Bear", "er [REDACTED] ", s1), [s1]),
            ("red_smug_tok_sp_uri", _join("https://h//tok", "en=[REDACTED] https://example.com/?a=", s1), [s1]),
            ("red_smug_tok_sp_uri_path", _join("https://h/api/[REDACTED] ", s1), [s1]),
            ("eq_dbl_slash_red_red_sp", _join("k=//[REDACTED] [REDACTED] ", s1), [s1]),
            ("eq_dbl_slash_red_red_sp_tok", _join("tok", "en=//[REDACTED] [REDACTED] ", s1), [s1]),
            ("eq_dbl_slash_red_red_sp_pct", _join("k=%252f%252f[REDACTED] [REDACTED] ", s1), [s1]),
            ("cli_u_spaced_nocol", _join("tool ", "-u ", "alice ", s1, " https://example.com"), [s1]),
            ("cli_u_spaced_empty_u", _join("tool ", "-u ", ": ", s1), [s1]),
            ("cli_u_spaced_attached_u", _join("tool ", "-u", "alice: ", s1), [s1]),
            ("cli_u_spaced_q_pw", _join("tool ", "-u ", 'alice: "', s1, '"'), [s1]),
            ("cli_u_spaced_q_both", _join("tool ", "-u ", '"alice": "', s1, '"'), [s1]),
            ("https_sp_at_trail", _join("https:// ", s1, " @example.com/a"), [s1]),
            ("https_sp_at_user_col_sp", _join("https://user: ", s1, "@example.com/a"), [s1]),
            ("https_sp_at_enc2", _join("https://user%253a ", s1, "%2540example.com/a"), [s1]),
            ("https_sp_at_rep", _join("https:// ", "a @ " * 8), []),
            ("https_bare_at_rep", "https://a@b https://a@b ", []),
            ("ansi_osc", _join("\x1b]0;evil\x07ok\x1b[31mred\x1b[0m\u202ebidi\x00\ud800"), ["\x1b", "\u202e", "\x00", "\ud800", "evil"]),
            ("c1_osc", _join("\x9d0;title\x9cok\x9b31m"), ["\x9d", "\x9c", "\x9b", "title"]),
            ("brackets_collapse", _join("[[REDACTED]][REDACTED] ", s1), []),
        ]
        for name, inp, forbidden in probes:
            with self.subTest(probe=name):
                out1 = self.mod._sanitize_diag(inp)
                out2 = self.mod._sanitize_diag(out1)
                for bad in forbidden:
                    self.assertNotIn(bad, out1)
                self.assertEqual(out1, out2)
        self.assertEqual(self.mod._sanitize_diag("[[REDACTED]][REDACTED] ok"), "[REDACTED] ok")

        for benign in (
            "missing Authorization header",
            "error: invalid role_id foo_bar-1",
            "bearer of good news",
            "the bearer token arrived safely",
            "the bearer token was accepted safely",
            "token is invalid",
            "git push -u origin main",
            "TOKEN_TTL=3600 max_tokens=1024",
            "mailto:user@example.com",
            "see https://example.com or mail alice@example.com",
        ):
            self.assertNotIn("[REDACTED]", self.mod._sanitize_diag(benign))
        self.assertEqual(self.mod._sanitize_diag("the bearer token arrived safely"), "the bearer token arrived safely")
        self.assertEqual(self.mod._sanitize_diag("git push -u origin main"), "git push -u origin main")

    def test_sanitizer_linear_timing_50k(self) -> None:
        shapes = [
            ("brackets_50k", "[" * 50000),
            ("brackets_at_50k", "[" * 49998 + "@/"),
            ("at_50k", "a@b " * 12500),
            ("pct40_50k", "a%40b " * 8333),
            ("pct2540_50k", "a%2540b " * 6250),
            ("pct_mixed_50k", "u%3ap%40/h " * 4545),
            ("osc_50k", "\x1b]" * 25000),
            ("csi_50k", "\x1b[1;" * 12500),
            ("red_sp_50k", "[REDACTED] " * 4545),
            ("scheme_50k", "https://" * 6250 + "@"),
            ("ppk_cr_50k", "Private-Lines: 1\r" * 2941),
            ("slash_50k", "//a=[REDACTED] " * 3333),
            ("json_esc_50k", '\\"k\\":\\"' * 6250),
            ("plain_50k", "x" * 50000),
            ("u_colon_50k", "u:p@" * 12500),
            ("multi_red_50k", "[[REDACTED]][REDACTED]" * 2272),
        ]
        for name, text in shapes:
            with self.subTest(shape=name):
                best = min(
                    self._time_sanitize(text)
                    for _ in range(3)
                )
                out1 = self.mod._sanitize_diag(text)
                out2 = self.mod._sanitize_diag(out1)
                self.assertEqual(out1, out2)
                self.assertLess(best, 0.25, f"{name} took {best:.4f}s")

    def _time_sanitize(self, text: str) -> float:
        t0 = time.perf_counter()
        self.mod._sanitize_diag(text)
        return time.perf_counter() - t0


if __name__ == "__main__":
    unittest.main()
