"""Unit tests for bin/ade_coord_controller.py hardening and shared-redactor delegation."""
from __future__ import annotations

import ast
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import ade_diag_redact

CTRL_PATH = ROOT / "bin" / "ade_coord_controller.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_controller():
    spec = importlib.util.spec_from_file_location("ade_coord_controller_tested", CTRL_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("unable to load controller module")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ade_coord_controller_tested"] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop("ade_coord_controller_tested", None)
        raise
    return mod


CTRL = _load_controller()
RED = _join("[", "REDAC", "TED", "]")
HDR_AUTH = _join("Author", "ization")
FAKE_SECRET = _join("s3c", "r3t", "Val", "987654")
SYNTH_GHP = _join("gh", "p_", "A1b2C3d4E5f6", "G7h8I9j0K1l2", "M3n4O5p6")


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = CTRL.main(argv)
    return rc, out.getvalue(), err.getvalue()


class AdeCoordControllerTests(unittest.TestCase):
    def test_python_310_ast_and_stdlib_only(self) -> None:
        source = CTRL_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(CTRL_PATH), feature_version=(3, 10))
        self.assertIsInstance(tree, ast.Module)
        self.assertIn("from __future__ import annotations", source)
        for banned in (
            _join("# type:", " ignore"),
            _join("# no", "sec"),
            _join("# no", "qa"),
            _join("adversary", "-verdict"),
        ):
            self.assertNotIn(banned, source)
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.Assert)
        self.assertTrue(source.endswith("raise SystemExit(main())\n"))
        self.assertFalse(source.endswith("\n\n"))

    def test_safe_read_bytes_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = root / "ok.py"
            reg.write_bytes(b"value = 1\n")
            os.chmod(reg, 0o600)
            self.assertEqual(CTRL._safe_read_bytes(reg, max_bytes=64), b"value = 1\n")

            with self.assertRaises(OSError):
                CTRL._safe_read_bytes(reg, max_bytes=4)

            link = root / "link.py"
            link.symlink_to(reg)
            with self.assertRaises(OSError):
                CTRL._safe_read_bytes(link, max_bytes=64)

            world = root / "world.py"
            world.write_bytes(b"x = 2\n")
            os.chmod(world, 0o646)
            with self.assertRaises(OSError):
                CTRL._safe_read_bytes(world, max_bytes=64)

            fifo = root / "pipe"
            os.mkfifo(fifo, 0o600)
            self.assertTrue(stat.S_ISFIFO(os.lstat(fifo).st_mode))
            with self.assertRaises(OSError):
                CTRL._safe_read_bytes(fifo, max_bytes=64)

    def test_lazy_exports_and_unknown_attr(self) -> None:
        self.assertTrue(callable(CTRL.pump))
        self.assertTrue(callable(CTRL.remember_enrollment))
        self.assertTrue(issubclass(CTRL.CoordinationError, ValueError))
        with self.assertRaises(AttributeError):
            _ = CTRL.does_not_exist_attr

    def test_env_and_role_validation(self) -> None:
        max_len = CTRL.MAX_HOME_LEN
        CTRL.validate_environment({"HOME": "a" * max_len})
        for bad_home in (
            "",
            "a" * (max_len + 1),
            "\u00e9" * (max_len // 2 + 1),
            _join("/tmp/ok", "\x00", "bad"),
            _join("/tmp/ok", "\n", "bad"),
            _join("/tmp/ok", "\x1b", "bad"),
            _join("/tmp/ok", "\u202e", "bad"),
            _join("/tmp/ok", "\ud800", "bad"),
        ):
            with self.assertRaisesRegex(ValueError, "INVALID_HOME"):
                CTRL.validate_environment({"HOME": bad_home})

        CTRL.validate_environment({"ADE_COORD_CONFIG": ""})
        for var in ("ADE_COORD_CONFIG", "ADE_COORD_ENROLLMENT_MARKER", "ADE_COORD_BUNDLE_ROOT"):
            with self.assertRaisesRegex(ValueError, "INVALID_ENV"):
                CTRL.validate_environment({var: _join("/tmp/", "\u202e", "cfg")})
            with self.assertRaisesRegex(ValueError, "INVALID_ENV"):
                CTRL.validate_environment({var: "x" * (CTRL.MAX_PATH_ENV_LEN + 1)})

        self.assertEqual(CTRL.validate_role("lead_paseo-1"), "lead_paseo-1")
        for bad_role in ("", "a" * 129, "../escape", "bad role", "r\x00x", "r\u202ex", "r\ud800x"):
            with self.assertRaisesRegex(ValueError, "INVALID_ROLE"):
                CTRL.validate_role(bad_role)

    def test_cli_validation_errors_and_interrupt(self) -> None:
        rc, out, _ = _run_main([])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out), {"ok": False, "error": {"code": "ROLE_REQUIRED"}})

        rc, out, _ = _run_main(["--enroll", "--role", "abc"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out), {"ok": False, "error": {"code": "CONFLICTING_ARGS"}})

        rc, out, _ = _run_main(["--role", "../bad"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out), {"ok": False, "error": {"code": "INVALID_ROLE"}})

        rc, _, err = _run_main(["--en"])
        self.assertEqual(rc, 2)
        self.assertIn("unrecognized", err)

        with patch.object(CTRL, "_coord", side_effect=KeyboardInterrupt):
            rc, _, _ = _run_main(["--role", "valid"])
            self.assertEqual(rc, 130)

        bad_flag_val = _join("--role=", "\x1b[31m", SYNTH_GHP)
        rc, _, err_san = _run_main(["--bogus", bad_flag_val])
        self.assertEqual(rc, 2)
        self.assertNotIn("\x1b", err_san)
        self.assertNotIn(SYNTH_GHP, err_san)

    def test_cli_json_output_guards_and_error_sanitization(self) -> None:
        class FakeErr(ValueError):
            pass

        untrusted = _join("bad ", "\x1b[31m", HDR_AUTH, ": ", "Bea", "rer ", FAKE_SECRET, "\u202e")
        fake_mod = SimpleNamespace(
            CoordinationError=FakeErr,
            remember_enrollment=lambda: {"val": float("nan")},
            pump=lambda role: (_ for _ in ()).throw(FakeErr(untrusted)),
        )
        with patch.object(CTRL, "_coord", return_value=fake_mod):
            rc, out_raw, _ = _run_main(["--enroll"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_raw), {"ok": False, "error": {"code": "INVALID_RESULT"}})

            rc, out_raw, _ = _run_main(["--role", "alpha"])
            self.assertEqual(rc, 1)
            err_out = json.loads(out_raw)
            self.assertIs(err_out["ok"], False)
            code = err_out["error"]["code"]
            self.assertNotIn(FAKE_SECRET, code)
            self.assertNotIn("\x1b", code)
            self.assertNotIn("\u202e", code)
            self.assertIn(RED, code)

        huge_mod = SimpleNamespace(
            CoordinationError=FakeErr,
            remember_enrollment=lambda: {"blob": "x" * (CTRL.MAX_OUTPUT_BYTES + 10)},
            pump=lambda role: (_ for _ in ()).throw(RuntimeError(FAKE_SECRET)),
        )
        with patch.object(CTRL, "_coord", return_value=huge_mod):
            rc, out_raw, _ = _run_main(["--enroll"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out_raw), {"ok": False, "error": {"code": "OUTPUT_TOO_LARGE"}})

            out = io.StringIO()
            with redirect_stdout(out), self.assertRaises(SystemExit) as exc:
                CTRL.main(["--role", "alpha"])
            self.assertEqual(exc.exception.code, 1)
            self.assertEqual(json.loads(out.getvalue()), {"ok": False, "error": {"code": "UNKNOWN"}})

    def test_subprocess_isolated_mode_zero_resource_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                **os.environ,
                "ADE_COORD_CONFIG": "",
                "ADE_COORD_ENROLLMENT_MARKER": str(Path(tmp) / "absent.json"),
            }
            proc = subprocess.run(
                [sys.executable, "-I", "-W", "default", str(CTRL_PATH), "--role", "unenrolled"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("ResourceWarning", proc.stderr)
            self.assertNotIn("ModuleNotFoundError", proc.stderr)
            self.assertIs(json.loads(proc.stdout)["ok"], False)

    def test_sanitize_diagnostic_delegates_to_shared_redactor(self) -> None:
        self.assertIs(CTRL._shared_sanitize_diagnostic, ade_diag_redact.sanitize_diagnostic)
        raw = _join("bad ", "\x1b[31m", HDR_AUTH, ": Bea", "rer ", FAKE_SECRET, "\u202e ", SYNTH_GHP)
        out = CTRL.sanitize_diagnostic(raw, max_bytes=CTRL.MAX_ERROR_BYTES, single_line=True)
        self.assertEqual(
            out,
            ade_diag_redact.sanitize_diagnostic(
                raw, max_len=None, max_bytes=CTRL.MAX_ERROR_BYTES, single_line=True
            ),
        )
        for leaked in (FAKE_SECRET, SYNTH_GHP, "\x1b", "\u202e"):
            self.assertNotIn(leaked, out)
        self.assertIn(RED, out)
        self.assertEqual(CTRL.sanitize_diagnostic(""), "")
        multi = CTRL.sanitize_diagnostic("\u20ac" * 400, max_bytes=7)
        self.assertLessEqual(len(multi.encode("utf-8")), 7)

    def test_bad_input_chars_use_unicode_categories(self) -> None:
        for bad in ("\x00", "\x7f", "\x85", "\u00ad", "\u200b", "\u202e", "\u2028", "\u2029", "\ud800"):
            self.assertTrue(CTRL._has_bad_input_char("a" + bad + "b"), repr(bad))
        for good in ("abc", "caf\u00e9", "/tmp/\u20ac", "a b"):
            self.assertFalse(CTRL._has_bad_input_char(good), repr(good))


if __name__ == "__main__":
    unittest.main()
