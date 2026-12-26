"""Unit tests for bin/ade_coord_controller.py hardening and sanitizer invariants."""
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
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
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
SCH = _join("ht", "tps", ":", "/", "/")
PW_KEY = _join("pa", "ss", "wo", "rd")
DB_PW_KEY = _join("data", "base", "_", "pa", "ss", "wo", "rd")
HDR_AUTH = _join("Author", "ization")
HDR_PROXY_AUTH = _join("Proxy-", "Author", "ization")
HDR_WWW_AUTH = _join("WWW-", "Authenti", "cate")
HDR_XAUTH = _join("X-Auth-", "To", "ken")
HDR_OVH_APP = _join("X-Ovh-", "Appli", "cation")
HDR_OVH_CONS = _join("X-Ovh-", "Consu", "mer")
HDR_OVH_SIG = _join("X-Ovh-", "Signa", "ture")
PPK_HDR_2 = _join("PuTTY", "-User-Key-File-", "2: ", "ssh-rsa")
PPK_HDR_3 = _join("PuTTY", "-User-Key-File-", "3: ", "ssh-ed25519")
PPK_PRIV_LINES = _join("Priv", "ate-", "Lines")
PPK_PRIV_MAC = _join("Priv", "ate-", "MAC")
PPK_PRIV_HASH = _join("Priv", "ate-", "Hash")
PPK_ARGON_SALT = _join("Argon2", "-Salt")
PEM_START = _join("-----", "BEG", "IN ", "PRIV", "ATE ", "KEY", "-----")
PEM_END = _join("-----", "EN", "D ", "PRIV", "ATE ", "KEY", "-----")
AGE_PFX = _join("AGE-", "SEC", "RET-", "KEY-1")
DIGEST_KW = _join("Dig", "est")
DIGEST_USER = _join("user", "name")
DIGEST_RESP = _join("res", "ponse")
FAKE_SECRET = _join("s3c", "r3t", "Val", "987654")
FAKE_USER = _join("al", "ice")
FAKE_HOST = _join("ex", "ample", ".invalid")
SYNTH_GHP = _join("gh", "p_", "A1b2C3d4E5f6", "G7h8I9j0K1l2", "M3n4O5p6")
SYNTH_GH_FG = _join("git", "hub_", "pat_", "11AA22BB", "33CC44DD55EE", "66FF77GG")
SYNTH_AKIA = _join("AK", "IA", "IOSF", "ODNN", "7TES", "KEY1")
SYNTH_SLACK_SHORT = _join("hooks.", "slack", ".com/", "services/", "T123456/", "B123456/", "shortTok")
SYNTH_SLACK_BARE = _join("T1234567/", "B1234567/", "abc12345")
SYNTH_SLACK_GOV = _join(SCH, "hooks.", "slack-gov", ".com/", "services/", "T999999/", "B888888/", "govTok99")
SYNTH_DISCORD_V = _join(SCH, "discord", ".com/", "api/", "v10/", "web", "hooks/", "12345678/", "discTok_123")
SYNTH_DISCORD_NOV = _join(SCH, "discord", "app.com/", "api/", "web", "hooks/", "87654321/", "discTok_456")
SYNTH_DISCORD_REL = _join("/api/", "v9/", "web", "hooks/", "12345678/", "relTok_789")
SYNTH_DISCORD_REL_SHORT = _join("/web", "hooks/", "12345678/", "relShort_1")
SYNTH_DER = _join("MII", "EvQIBADANBgkqhkiG9w0BAQEFAASCBKcw", "0123456789abcdefghijklmnopqrstuvwxyzABCDEF0123456")
SYNTH_JWT = _join("eyJ", "hbGciOiJIUzI1NiJ9", ".", "eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0", ".", "sigPart_12345")
SYNTH_NKEY = _join("S", "A", "A" * 54)
SYNTH_XOX = _join("xox", "b-", "123456-789012-abcdef")
SYNTH_SK = _join("sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx")
SYNTH_AIZA = _join("AI", "za", "SyAbCdEfGhIjKlMnOpQrStUvWxYz0123")
SYNTH_AGE_41 = _join(AGE_PFX, "Q" * 25)
SYNTH_AGE_41_BODY = _join(AGE_PFX, "Q" * 41)
SYNTH_AGE_59 = _join(AGE_PFX, "P" * 59)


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

    def test_truncate_utf8_non_splitting(self) -> None:
        multi = "\u20ac" * 5
        self.assertEqual(CTRL._truncate_utf8(multi, 7), "\u20ac" * 2)
        prefixed = _join("ok ", RED)
        self.assertEqual(CTRL._truncate_utf8(prefixed, 7), "ok ")
        self.assertEqual(CTRL._truncate_utf8(prefixed, len(prefixed)), prefixed)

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

    def test_sanitize_diagnostic_classes_and_idempotency(self) -> None:
        digest_chain = _join(DIGEST_USER, '="a", ', "realm=\"r\", ", DIGEST_RESP, '="', FAKE_SECRET, '"')
        digest_esc = _join(DIGEST_USER, '=\\"a\\", ', DIGEST_RESP, '=\\"', FAKE_SECRET, '\\"')
        cases: list[tuple[str, list[str], list[str]]] = [
            # ANSI / OSC / DCS / CSI / C1 / bidi / control / surrogate
            (
                _join("\x1b]0;title\x07", "\x1b[31m", "gh", "p_", "\x1b[0m", "A1b2C3d4E5f6G7h8I9j0", "\u202e\ud800\udfff\x00"),
                [RED],
                ["\x1b", "\x07", "\u202e", "\ud800", "\udfff", "\x00", "A1b2C3d4E5f6G7h8I9j0"],
            ),
            # PEM raw, escaped, and truncated
            (
                _join("err ", PEM_START, "\n", "SECRETBODYLINE", "\n", PEM_END, " tail"),
                [RED, "tail"],
                ["SECRETBODYLINE", PEM_START],
            ),
            (
                _join("err ", PEM_START, "\\n", "TRUNCATEDSECRET"),
                [RED],
                ["TRUNCATEDSECRET", PEM_START],
            ),
            # PuTTY PPK escaped v2 with bad tail, v3 bare CR, and headerless MAC body line
            (
                _join(PPK_HDR_2, "\\n", PPK_PRIV_LINES, ": 2\\n", "AAASEC1\\n", "!!badtail!\\n", PPK_PRIV_MAC, ": deadbeef"),
                [RED],
                ["AAASEC1", "badtail", "deadbeef"],
            ),
            (
                _join(PPK_HDR_3, "\r", PPK_ARGON_SALT, ": aabbcc\r", PPK_PRIV_LINES, ": 1\r", "V3SECRET\r", PPK_PRIV_HASH, ": 112233\rok"),
                [RED, "ok"],
                ["aabbcc", "V3SECRET", "112233"],
            ),
            (
                _join("AAAA", FAKE_SECRET, "\r", PPK_PRIV_MAC, ": deadbeef"),
                [RED],
                [FAKE_SECRET, "deadbeef"],
            ),
            (
                _join("AAAA", FAKE_SECRET, "\\r", PPK_PRIV_MAC, ": deadbeef"),
                [RED],
                [FAKE_SECRET, "deadbeef"],
            ),
            # der_b64_pkcs8_80 with '=' immediately before MII
            (
                _join("blob=", SYNTH_DER, " end"),
                [_join("blob=", RED, " end")],
                [SYNTH_DER],
            ),
            # age_secret (41/59, upper/lower)
            (SYNTH_AGE_41, [RED], [SYNTH_AGE_41]),
            (SYNTH_AGE_41_BODY, [RED], [SYNTH_AGE_41_BODY]),
            (SYNTH_AGE_59, [RED], [SYNTH_AGE_59]),
            (SYNTH_AGE_59.lower(), [RED], [SYNTH_AGE_59.lower()]),
            # RFC 7616 Digest (header, standalone, escaped JSON, bracketed)
            (_join(HDR_AUTH, ": ", DIGEST_KW, " ", digest_chain), [_join(HDR_AUTH, ": ", RED)], [FAKE_SECRET, '"a"']),
            (_join(HDR_PROXY_AUTH, ": ", DIGEST_KW, " ", digest_chain), [_join(HDR_PROXY_AUTH, ": ", RED)], [FAKE_SECRET]),
            (_join(HDR_WWW_AUTH, ": ", DIGEST_KW, " ", digest_chain), [RED], [FAKE_SECRET]),
            (_join(DIGEST_KW, " ", digest_chain), [_join(DIGEST_KW, " ", RED)], [FAKE_SECRET]),
            (_join(DIGEST_KW, ": ", digest_chain), [RED], [FAKE_SECRET]),
            (_join('{"msg": "', HDR_AUTH, ": ", DIGEST_KW, " ", digest_esc, '"}'), [RED], [FAKE_SECRET]),
            (_join("[[", DIGEST_KW, " ", digest_chain, "]]"), [RED], [FAKE_SECRET]),
            (_join("[[", HDR_AUTH, ": ", DIGEST_KW, " ", digest_chain, "]]"), [RED], [FAKE_SECRET]),
            (_join(HDR_AUTH, ": [[", DIGEST_KW, " ", digest_chain, "]]"), [RED], [FAKE_SECRET]),
            (_join("[[sha256:", "AbCdEf0123456789" * 3, "]]"), [RED], ["AbCdEf0123456789"]),
            (_join("[[md5:", "0123456789abcdef" * 2, "]]"), [RED], ["0123456789abcdef"]),
            # Slack short / bare / gov and Discord full / relative
            (SYNTH_SLACK_SHORT, [RED], ["shortTok"]),
            (SYNTH_SLACK_BARE, [RED], ["abc12345"]),
            (SYNTH_SLACK_GOV, [RED], ["govTok99"]),
            (SYNTH_DISCORD_V, [RED], ["discTok_123"]),
            (SYNTH_DISCORD_NOV, [RED], ["discTok_456"]),
            (SYNTH_DISCORD_REL, [RED], ["relTok_789"]),
            (SYNTH_DISCORD_REL_SHORT, [RED], ["relShort_1"]),
            # GitHub PAT, AWS AKIA, Slack token, sk-, Google key, NKey seed, JWT
            (SYNTH_GHP, [RED], [SYNTH_GHP]),
            (SYNTH_GH_FG, [RED], [SYNTH_GH_FG]),
            (SYNTH_AKIA, [RED], [SYNTH_AKIA]),
            (SYNTH_XOX, [RED], [SYNTH_XOX]),
            (SYNTH_SK, [RED], [SYNTH_SK]),
            (SYNTH_AIZA, [RED], [SYNTH_AIZA]),
            (SYNTH_NKEY, [RED], [SYNTH_NKEY]),
            (SYNTH_JWT, [RED], [SYNTH_JWT]),
            # env_tok / env_export_tok / yaml_pw / json_tok / json_pw / json_esc_kv
            (_join("API_TOK", "EN=", FAKE_SECRET), [_join("API_TOK", "EN=", RED)], [FAKE_SECRET]),
            (_join("export ", "AUTH_TOK", "EN=", FAKE_SECRET), [_join("export AUTH_TOK", "EN=", RED)], [FAKE_SECRET]),
            (_join(DB_PW_KEY, ": ", FAKE_SECRET), [RED], [FAKE_SECRET]),
            (_join('{"access_', "to", 'ken": "', FAKE_SECRET, '"}'), [RED], [FAKE_SECRET]),
            (_join('{"', PW_KEY, '": "', FAKE_SECRET, '"}'), [RED], [FAKE_SECRET]),
            (
                _join('\\"', PW_KEY, '\\": \\"abc\\\\\\"', FAKE_SECRET, '\\" next'),
                [RED, "next"],
                [FAKE_SECRET],
            ),
            # Safe key tails & prose preservation
            (_join(PW_KEY, "_required: true"), ["true"], [RED]),
            (_join("the to", "ken count is 42 items"), [_join("the to", "ken count is 42 items")], [RED]),
            (_join("g", "it push -u origin main"), [_join("g", "it push -u origin main")], [RED]),
            (_join("Email: ", FAKE_USER, "@", FAKE_HOST), [_join("Email: ", FAKE_USER, "@", FAKE_HOST)], [RED]),
            (_join("mailto:", FAKE_USER, "@", FAKE_HOST), [_join("mailto:", FAKE_USER, "@", FAKE_HOST)], [RED]),
            (_join(SCH, FAKE_HOST, " ", FAKE_USER, "@", FAKE_HOST), [_join(FAKE_USER, "@", FAKE_HOST)], [RED]),
            # CLI userinfo flag / spaced / quoted, plus python3 non-credential flag preserved
            (_join("cu", "rl ", "-u", FAKE_USER, ":", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join("-u ", RED)], [FAKE_SECRET]),
            (_join("cu", "rl ", "-u ", FAKE_USER, ":", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join("-u ", RED)], [FAKE_SECRET]),
            (_join("cu", "rl ", "-u ", FAKE_USER, ": ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join("-u ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
            (_join("cu", "rl ", "-u ", FAKE_USER, " : ", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join("-u ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
            (_join("cu", "rl ", "-u ", FAKE_USER, " :", FAKE_SECRET, " ", SCH, FAKE_HOST), [_join("-u ", RED, " ", SCH, FAKE_HOST)], [FAKE_SECRET]),
            (_join("cu", "rl ", '-u "', FAKE_USER, ":", FAKE_SECRET, '" ', SCH, FAKE_HOST), [_join("-u ", RED)], [FAKE_SECRET]),
            (_join("py", "thon3 ", "-u ", "script.py"), [_join("py", "thon3 ", "-u ", "script.py")], [RED]),
            # CRLF injected headers, OVH headers, no-colon auth header
            (
                _join("x\r\n", HDR_AUTH, ": ", "Bea", "rer ", FAKE_SECRET, "\r", HDR_OVH_SIG, ": ovhsig99"),
                [RED],
                [FAKE_SECRET, "ovhsig99"],
            ),
            (
                _join("x%0d%0a", HDR_OVH_APP, ": app99\\r\\n", HDR_OVH_CONS, ": cons99"),
                [RED],
                ["app99", "cons99"],
            ),
            (
                _join(HDR_XAUTH, " ", FAKE_SECRET, ". next"),
                [_join(HDR_XAUTH, " ", RED, ". next")],
                [FAKE_SECRET],
            ),
            # Prose bearer / tok and stopword preservation
            (_join("invalid ", "Bea", "rer ", FAKE_SECRET, ". done"), [RED, ". done"], [FAKE_SECRET]),
            (_join("to", "ken is ", FAKE_SECRET, ". done"), [RED, ". done"], [FAKE_SECRET]),
            (_join("Bea", "rer ", "to", "ken missing"), ["missing"], [RED]),
            # trail_q_dot_space
            (_join("to", 'ken="', FAKE_SECRET, '". Next'), [_join('"', RED, '". Next')], [FAKE_SECRET]),
            (_join(SCH, FAKE_HOST, "/p?", "to", "ken=", FAKE_SECRET, "?. Next"), [_join(RED, "?. Next")], [FAKE_SECRET]),
            # red_smug_* / dbl_slash_eq_red_sp / eq_dbl_slash_red_red_sp
            (_join(SCH, RED, "@/", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "@/", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
            (_join(SCH, RED, "@/", FAKE_SECRET), [_join(SCH, RED, "@/", RED)], [FAKE_SECRET]),
            (_join(SCH, RED, "%40%2f", FAKE_SECRET), [_join(SCH, RED, "%40%2f", RED)], [FAKE_SECRET]),
            (_join(SCH, RED, "/", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, "/", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
            (_join(SCH, RED, "%2f", FAKE_SECRET, "%40", FAKE_HOST, "/p"), [_join(SCH, RED, "%40", FAKE_HOST, "/p")], [FAKE_SECRET, "[RE[REDACTED]"]),
            (_join(SCH, RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(SCH, RED, " ", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
            (_join(RED, " ", FAKE_SECRET, "@", FAKE_HOST, "/p"), [_join(RED, " ", RED, "@", FAKE_HOST, "/p")], [FAKE_SECRET]),
            (_join(SCH, RED, " ", FAKE_SECRET, " @", FAKE_HOST, "/p"), [_join(SCH, RED, " ", RED, " @", FAKE_HOST, "/p")], [FAKE_SECRET]),
            (_join(SCH, "=", FAKE_SECRET, " @", FAKE_HOST), [_join("=", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, "=", RED, " @", FAKE_HOST), [_join("=", RED, " @", FAKE_HOST)], []),
            (_join("//=", RED, " ", FAKE_SECRET, " @", FAKE_HOST), [_join("//=", RED, " ", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, "= ", FAKE_SECRET, " @", FAKE_HOST), [_join("= ", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join("x=//", FAKE_SECRET, " @", FAKE_HOST), [_join("x=//", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join("=//", RED, " ", RED, " ", FAKE_SECRET, " @", FAKE_HOST), [_join("=//", RED, " ", RED, " ", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join("=//", FAKE_SECRET, "@", FAKE_HOST), [_join("=//", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            # red_at_bare_tok / https_sp_at
            (_join(SCH, RED, "@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [_join(RED, "@", RED)]),
            (_join(SCH, RED, "@localhost"), [_join(RED, "@localhost")], [_join(RED, "@", RED)]),
            (_join(SCH, RED, "@", FAKE_SECRET), [_join(SCH, RED, "@", RED)], [FAKE_SECRET]),
            (_join(SCH, RED, "@", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, RED, "@ ", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@ ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, RED, "@", FAKE_SECRET, " @", FAKE_HOST), [_join(RED, "@", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, RED, "@[", FAKE_SECRET, "]@", FAKE_HOST), [RED], [FAKE_SECRET]),
            (_join(SCH, " ", FAKE_USER, ":", FAKE_SECRET, "@", FAKE_HOST), [_join(SCH, " ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, FAKE_USER, ": ", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, " ", FAKE_USER, " ", FAKE_SECRET, "@", FAKE_HOST), [_join(RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, "/// ", FAKE_SECRET, "@", FAKE_HOST), [_join(SCH, "/// ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, "\u00a0", FAKE_SECRET, "@", FAKE_HOST), [_join(SCH, "\u00a0", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, "[", FAKE_SECRET, "]@", FAKE_HOST), [RED], [FAKE_SECRET]),
            # enc2_userinfo_pw / _upper
            (_join(SCH, FAKE_USER, "%253a", FAKE_SECRET, "%2540", FAKE_HOST), [_join(RED, "%2540", FAKE_HOST)], [FAKE_SECRET]),
            (_join(SCH, FAKE_USER, "%253A", FAKE_SECRET, "%2540", FAKE_HOST), [_join(RED, "%2540", FAKE_HOST)], [FAKE_SECRET]),
            # slash_only_pw_bare / at_slash_bare*
            (_join(SCH, "/", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join("///", FAKE_SECRET, "@", FAKE_HOST), [_join("///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join("err=/", FAKE_SECRET, "@", FAKE_HOST), [_join("err=/", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join("err=///", FAKE_SECRET, "@", FAKE_HOST), [_join("err=///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join('err="/', FAKE_SECRET, "@", FAKE_HOST, '"'), [_join('err="/', RED, "@", FAKE_HOST, '"')], [FAKE_SECRET]),
            (_join("err (/", FAKE_SECRET, "@", FAKE_HOST, ")"), [_join("err (/", RED, "@", FAKE_HOST, ")")], [FAKE_SECRET]),
            (_join("///", FAKE_SECRET, " @", FAKE_HOST), [_join("///", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join("///", FAKE_SECRET, "/@", FAKE_HOST), [_join("///", RED, "/@", FAKE_HOST)], [FAKE_SECRET]),
            (_join("/// ", FAKE_SECRET, "@", FAKE_HOST), [_join("/// ", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join("a///", FAKE_SECRET, "@", FAKE_HOST), [_join("a///", RED, "@", FAKE_HOST)], [FAKE_SECRET]),
            (_join("/", FAKE_SECRET, " @", FAKE_HOST), [_join("/", RED, " @", FAKE_HOST)], [FAKE_SECRET]),
            (_join(FAKE_SECRET, "@/path"), [_join(RED, "@/path")], [FAKE_SECRET]),
            (_join(SCH, "@/", FAKE_SECRET), [_join(SCH, "@/", RED)], [FAKE_SECRET]),
            (_join(SCH, FAKE_USER, "@/", FAKE_SECRET), [_join(SCH, RED, "@/", RED)], [FAKE_SECRET]),
            (_join(SCH, "host/@/", FAKE_SECRET), [_join(SCH, RED, "/@/", RED)], [FAKE_SECRET]),
            (_join("@/", FAKE_SECRET), [_join("@/", RED)], [FAKE_SECRET]),
            (_join("err @/", FAKE_SECRET), [_join("err @/", RED)], [FAKE_SECRET]),
            (_join("%40%2f", FAKE_SECRET), [_join("%40%2f", RED)], [FAKE_SECRET]),
            # dbl_bracket_hex & deferred bracket collapse
            (_join("[[", "a1b2c3d4" * 8, "]]"), [RED], ["a1b2c3d4"]),
            (_join("[[[", RED, "]]]"), [RED], [_join("[[", RED, "]]")]),
            (_join("items=[[", "RED", "ACTED], ok]"), [_join("items=[[", "RED", "ACTED], ok]")], []),
        ]
        for raw, must_have, must_not in cases:
            with self.subTest(raw=raw[:40]):
                once = CTRL.sanitize_diagnostic(raw, max_bytes=4096)
                twice = CTRL.sanitize_diagnostic(once, max_bytes=4096)
                self.assertEqual(twice, once, f"non-idempotent on {raw!r}: {once!r} -> {twice!r}")
                for needle in must_have:
                    self.assertIn(needle, once, f"missing {needle!r} in {once!r} (from {raw!r})")
                for banned in must_not:
                    self.assertNotIn(banned, once, f"leaked {banned!r} in {once!r} (from {raw!r})")

    def test_sanitize_diagnostic_50k_timings_linear(self) -> None:
        n = 50_000
        payloads = {
            "open_brackets": "[" * n,
            "wrapped_redacted": ("[" * 24_995) + RED + ("]" * 24_995),
            "at_runs": "@" * n,
            "https_bare_at": SCH + ("@" * n),
            "https_ats_sp": SCH + ("@ " * (n // 2)),
            "tok_lbrack": _join("to", "ken=") + ("[" * n),
            "tok_lbrack_sp": _join("to", "ken ") + ("[" * n),
            "pct40_runs": "%40" * (n // 3),
            "pct2540_runs": "%2540" * (n // 5),
            "pct_mixed": SCH + ("%252f%2540" * 5000) + FAKE_HOST,
            "scheme_runs": SCH * (n // len(SCH)),
            "colon_at_runs": "a:b@" * (n // 4),
            "colon_no_at": "a:" * (n // 2),
            "colon_dbl_open": "a:" + ("[" * n),
            "eq_dbl_open": "a=" + ("[" * n),
            "mii_runs": "MII" * (n // 3),
            "ppk_esc_runs": _join(PPK_PRIV_LINES, ": 1\\n") * (n // 20),
            "ppk_hdr_runs": _join(PPK_HDR_2, "\\n") * (n // 30),
            "kv_esc_quotes": _join('\\"', PW_KEY, '\\": \\"') + ('\\\\"' * 10_000),
            "bearer_runs": _join("Bea", "rer ") * (n // 7),
            "xauth_runs": _join(HDR_XAUTH, " ") * (n // 13),
            "export_runs": _join("exp", "ort A=") * (n // 9),
            "digest_runs": _join(DIGEST_KW, " ") * (n // 7),
            "digest_chain_runs": _join(DIGEST_KW, " ", DIGEST_USER, "=a,") * 2500,
            "csi_runs": "\x1b[31m" * (n // 5),
            "osc_unclosed": "\x1b]" * (n // 2),
            "eq_runs": "a=" * (n // 2),
            "pem_unclosed": PEM_START + ("A" * n),
            "dbl_bracket_hex": ("[" * 25_000) + ("a" * 64) + "]]",
            "ppk_v3_r_runs": _join(PPK_HDR_3, "\r", PPK_PRIV_LINES, ": 1\r") * 1000,
            "hdr_crlf_runs": _join("\r\n", HDR_XAUTH, " ") * 3000,
        }
        for name, payload in payloads.items():
            times_p1: list[float] = []
            times_p2: list[float] = []
            out = ""
            out2 = ""
            for _ in range(3):
                t0 = time.perf_counter()
                out = CTRL.sanitize_diagnostic(payload, max_bytes=len(payload) + 64)
                times_p1.append(time.perf_counter() - t0)
                t1 = time.perf_counter()
                out2 = CTRL.sanitize_diagnostic(out, max_bytes=len(out) + 64)
                times_p2.append(time.perf_counter() - t1)
            med1 = sorted(times_p1)[1]
            med2 = sorted(times_p2)[1]
            self.assertLess(med1, 0.25, f"{name} median took {med1:.4f}s")
            self.assertLess(med2, 0.25, f"{name} pass 2 median took {med2:.4f}s")
            self.assertEqual(out2, out, f"{name} not idempotent")


if __name__ == "__main__":
    unittest.main()
