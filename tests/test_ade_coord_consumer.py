"""Pure stdlib unittest suite for bin/ade_coord_consumer.py."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from unittest.mock import patch

ROOT_DIR = Path(__file__).resolve().parents[1]
BIN_DIR = ROOT_DIR / "bin"
LIB_DIR = ROOT_DIR / "lib"
CONSUMER_PATH = BIN_DIR / "ade_coord_consumer.py"
for _path in (BIN_DIR, LIB_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import ade_coord_consumer as consumer
import ade_diag_redact


def _join(*parts: str) -> str:
    return "".join(parts)


class AdeCoordConsumerEnvAndMainTests(unittest.TestCase):
    def test_executable_mode_preserved(self) -> None:
        mode = stat.S_IMODE(CONSUMER_PATH.stat().st_mode)
        self.assertEqual(mode & 0o111, 0o111)

    def test_build_env_allowlist_override_and_stripping(self) -> None:
        tok = _join("tok", "_", "fixture", "123456")
        target = _join("nats", "://", "127.0.0.1:5222")
        default_url = _join("nats", "://", "managed.invalid:4222")
        src = {
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp/home",
            "XDG_CONFIG_HOME": "/tmp/bad\x00cfg",
            "LANG": "C.UTF-8\n",
            "LC_ALL": "C\ud800",
            "LC_CTYPE": "UTF-8",
            "TMPDIR": "/tmp",
            "TMP": "/tmp",
            "TEMP": "/tmp",
            "ADE_NATS_URL": default_url,
            "ADE_COORD_TARGET_URL": target,
            "ADE_NATS_TOKEN": tok,
            "NODE_OPTIONS": "--inspect",
            "UNRELATED_SECRET": _join("sec", "_", "dropme"),
        }
        env = consumer.build_env(src)
        self.assertEqual(env["ADE_NATS_URL"], target)
        self.assertEqual(env["ADE_NATS_TOKEN"], tok)
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(env["LC_CTYPE"], "UTF-8")
        self.assertNotIn("XDG_CONFIG_HOME", env)
        self.assertNotIn("LANG", env)
        self.assertNotIn("LC_ALL", env)
        self.assertNotIn("ADE_COORD_TARGET_URL", env)
        self.assertNotIn("NODE_OPTIONS", env)
        self.assertNotIn("UNRELATED_SECRET", env)

    def test_build_env_and_argv_reject_unicode_cf_zl_zp(self) -> None:
        tok = _join("tok", "_", "fixture", "cfzlzp")
        bad_chars = [
            "\u200b",  # Cf ZWSP
            "\u061c",  # Cf ALM
            "\u202e",  # Cf RLO
            "\u2028",  # Zl line separator
            "\u2029",  # Zp paragraph separator
            "\U000110bd",  # Cf Kaithi number sign
            "\U00013430",  # Cf Egyptian hieroglyph joiner
            "\U000e0001",  # Cf language tag
        ]
        for ch in bad_chars:
            with self.subTest(codepoint=hex(ord(ch))):
                env = consumer.build_env(
                    {
                        "HOME": f"/tmp/home{ch}",
                        "LANG": f"C{ch}.UTF-8",
                        "XDG_CONFIG_HOME": f"/tmp{ch}/cfg",
                        "PATH": "/usr/bin:/bin",
                        "ADE_NATS_TOKEN": tok,
                    }
                )
                self.assertNotIn("HOME", env)
                self.assertNotIn("LANG", env)
                self.assertNotIn("XDG_CONFIG_HOME", env)
                self.assertEqual(env["PATH"], "/usr/bin:/bin")
                self.assertIsNone(consumer._validate_argv([f"echo{ch}"]))

        for cp in range(0x110000):
            ch = chr(cp)
            if unicodedata.category(ch) in ("Cf", "Zl", "Zp"):
                self.assertTrue(consumer._has_invalid_env_char(ch), f"helper missed {hex(cp)}")
                self.assertTrue(consumer._has_invalid_secret_or_url_char(ch), f"secret helper missed {hex(cp)}")

    def test_build_env_empty_target_keeps_default_url(self) -> None:
        tok = _join("tok", "_", "fixture", "987654")
        default_url = _join("nats", "://", "managed.invalid:4222")
        env = consumer.build_env(
            {"ADE_NATS_URL": default_url, "ADE_COORD_TARGET_URL": "", "ADE_NATS_TOKEN": tok}
        )
        self.assertEqual(env["ADE_NATS_URL"], default_url)
        self.assertEqual(env["ADE_NATS_TOKEN"], tok)

    def test_build_env_omits_non_string_allowlisted_values(self) -> None:
        tok = _join("tok", "_", "fixture", "abc123")
        env = consumer.build_env({"PATH": 123, "HOME": None, "ADE_NATS_TOKEN": tok})
        self.assertNotIn("PATH", env)
        self.assertNotIn("HOME", env)
        self.assertEqual(env, {"ADE_NATS_TOKEN": tok})

    def test_invalid_or_missing_token_returns_exact_contract(self) -> None:
        bad_tokens = [
            None,
            "",
            "   ",
            "\t\n",
            _join("tok", "\x00", "bad"),
            _join("tok", "\n", "bad"),
            _join("tok", "\x7f", "bad"),
            _join("tok", "\u200b", "bad"),
            _join("tok", "\u061c", "bad"),
            _join("tok", "\ud800", "bad"),
        ]
        for idx, tok in enumerate(bad_tokens):
            with self.subTest(idx=idx):
                environ: dict[str, str] = {}
                if tok is not None:
                    environ["ADE_NATS_TOKEN"] = tok
                out = io.StringIO()
                err = io.StringIO()
                called = False

                def fake_exec(_f: str, _a: list[str], _e: dict[str, str]) -> None:
                    nonlocal called
                    called = True

                rc = consumer.main(["echo", "hi"], environ=environ, exec_fn=fake_exec, stdout=out, stderr=err)
                self.assertEqual(rc, 1)
                self.assertFalse(called)
                self.assertEqual(
                    json.loads(out.getvalue()),
                    {"ok": False, "error": {"code": "MANAGED_CREDENTIAL_MISSING"}},
                )
                self.assertEqual(err.getvalue(), "")
                if tok and tok.strip():
                    self.assertNotIn(tok, out.getvalue())

    def test_invalid_urls_rejected_without_leaking_userinfo(self) -> None:
        tok = _join("tok", "_", "valid", "12345")
        pw = _join("aaaa", "1111", "bbbb")
        cases = [
            ("ADE_NATS_URL", _join("nats", "://", "u", ":", pw, "@", "host:4222", "\n")),
            ("ADE_NATS_URL", _join("nats", "://", "u", ":", pw, "@", "host:4222", "\x00")),
            ("ADE_NATS_URL", _join("nats", "://", "u", ":", pw, "@", "host:4222", " extra")),
            ("ADE_NATS_URL", "   "),
            ("ADE_COORD_TARGET_URL", _join("nats", "://", "u", ":", pw, "@", "host:4222", "\t")),
            ("ADE_COORD_TARGET_URL", _join("nats", "://", "u", ":", pw, "@", "host:4222", "\u202e")),
            ("ADE_COORD_TARGET_URL", _join("nats", "://", "u", ":", pw, "@", "host:4222", "\ud800")),
        ]
        for key, bad_url in cases:
            with self.subTest(key=key):
                out = io.StringIO()
                err = io.StringIO()
                env = {"ADE_NATS_TOKEN": tok, key: bad_url}
                if key == "ADE_COORD_TARGET_URL":
                    env["ADE_NATS_URL"] = _join("nats", "://", "ok:4222")
                rc = consumer.main(
                    ["true"],
                    environ=env,
                    exec_fn=lambda *_a: self.fail("exec should not run"),
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(rc, 1)
                payload = json.loads(out.getvalue())
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["error"]["code"], "INVALID_NATS_URL")
                self.assertNotIn(pw, out.getvalue())
                self.assertNotIn(tok, out.getvalue())

    def test_invalid_argv_exits_2(self) -> None:
        tok = _join("tok", "_", "valid", "12345")
        bad_argvs = [
            [],
            "not-a-list",
            [""],
            ["   "],
            ["cmd\x00bad"],
            ["cmd\n"],
            ["cmd\x1b[31m"],
            ["ok", "bad\x00arg"],
            ["ok", "bad\ud800arg"],
            [123],
            ["ok", 123],
        ]
        for idx, argv in enumerate(bad_argvs):
            with self.subTest(idx=idx):
                out = io.StringIO()
                err = io.StringIO()
                rc = consumer.main(
                    argv,
                    environ={"ADE_NATS_TOKEN": tok},
                    exec_fn=lambda *_a: self.fail("exec should not run"),
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(rc, 2)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("invalid command", err.getvalue())

    def test_exec_failures_emit_sanitized_json_and_exit_codes(self) -> None:
        tok = _join("sk", "-", "test", "-", "aaaa1111bbbb2222cccc")
        pw = _join("aaaa", "1111", "pw99")
        other_sec = _join("bbbb", "2222", "cccc", "3333")
        raw_url = _join("nats", "://", "usr", ":", pw, "@", "broker.invalid:4222")
        cases = [
            (FileNotFoundError(2, "No such file or directory", _join("/missing/", tok)), 127),
            (PermissionError(13, "Permission denied", _join("/denied/", pw)), 126),
            (OSError(_join("dial ", raw_url, " failed with ", tok)), 126),
            (ValueError(_join("bad ", _join("Bea", "rer"), " ", tok, " ", raw_url)), 126),
            (OSError(_join("Author", "ization: Be", "arer ", other_sec)), 126),
        ]
        for exc, expected_rc in cases:
            with self.subTest(exc=type(exc).__name__, expected_rc=expected_rc):
                out = io.StringIO()
                err = io.StringIO()

                def boom(_f: str, _a: list[str], _e: dict[str, str], _exc: BaseException = exc) -> None:
                    raise _exc

                rc = consumer.main(
                    ["missing-cmd"],
                    environ={"ADE_NATS_TOKEN": tok, "ADE_NATS_URL": raw_url},
                    exec_fn=boom,
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(rc, expected_rc)
                raw_out = out.getvalue()
                data = json.loads(raw_out)
                self.assertFalse(data["ok"])
                self.assertEqual(data["error"]["code"], "EXEC_FAILED")
                self.assertNotIn(tok, raw_out)
                self.assertNotIn(pw, raw_out)
                self.assertNotIn(other_sec, raw_out)
                self.assertNotIn(raw_url, raw_out)

    def test_main_patches_os_execvpe_when_exec_fn_omitted(self) -> None:
        tok = _join("tok", "_", "patch", "123456")
        with patch("os.execvpe") as exec_mock:
            out = io.StringIO()
            err = io.StringIO()
            rc = consumer.main(
                ["echo", "ok"],
                environ={"ADE_NATS_TOKEN": tok, "DROP_ME": "nope"},
                stdout=out,
                stderr=err,
            )
        self.assertEqual(rc, 0)
        exec_mock.assert_called_once_with("echo", ["echo", "ok"], {"ADE_NATS_TOKEN": tok})

    def test_cli_subprocess_and_missing_command(self) -> None:
        tok = _join("tok", "_", "subproc", "123456")
        with tempfile.TemporaryDirectory() as tmp:
            missing_cmd = str(Path(tmp) / "does-not-exist")
            res = subprocess.run(
                [sys.executable, "-I", str(CONSUMER_PATH), missing_cmd],
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "ADE_NATS_TOKEN": tok},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 127)
            data = json.loads(res.stdout)
            self.assertFalse(data["ok"])
            self.assertEqual(data["error"]["code"], "EXEC_FAILED")
            self.assertNotIn(tok, res.stdout)

            res_no_cmd = subprocess.run(
                [sys.executable, "-I", str(CONSUMER_PATH)],
                env={"ADE_NATS_TOKEN": tok},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res_no_cmd.returncode, 2)

    def test_main_entrypoint_keyboard_interrupt_exits_130(self) -> None:
        import runpy

        tok = _join("tok", "_", "kbint", "123456")

        def raise_kb(_f: str, _a: list[str], _e: dict[str, str]) -> None:
            raise KeyboardInterrupt

        with (
            patch.dict(os.environ, {"ADE_NATS_TOKEN": tok}, clear=True),
            patch.object(sys, "argv", [str(CONSUMER_PATH), "echo", "hi"]),
            patch("os.execvpe", side_effect=raise_kb),
        ):
            with self.assertRaises(SystemExit) as ctx:
                runpy.run_path(str(CONSUMER_PATH), run_name="__main__")
        self.assertEqual(ctx.exception.code, 130)


class SanitizeDiagnosticDelegationTests(unittest.TestCase):
    def test_sanitize_diagnostic_delegates_to_shared_redactor(self) -> None:
        self.assertIs(consumer._shared_sanitize_diagnostic, ade_diag_redact.sanitize_diagnostic)
        self.assertEqual(consumer.REDACTION, ade_diag_redact.REDACTED)
        self.assertEqual(consumer.DEFAULT_MAX_DIAG_CHARS, ade_diag_redact.DEFAULT_MAX_LEN)

        calls: list[tuple[object, int | None, bool]] = []
        real_shared = consumer._shared_sanitize_diagnostic

        def spy(
            value: object,
            *,
            max_len: int | None = ade_diag_redact.DEFAULT_MAX_LEN,
            max_bytes: int | None = None,
            single_line: bool = True,
        ) -> str:
            calls.append((value, max_len, single_line))
            return real_shared(value, max_len=max_len, max_bytes=max_bytes, single_line=single_line)

        with patch.object(consumer, "_shared_sanitize_diagnostic", side_effect=spy):
            self.assertEqual(consumer.sanitize_diagnostic("probe"), "probe")
            self.assertEqual(consumer.sanitize_diagnostic("probe", max_len=64), "probe")

            out = io.StringIO()
            err = io.StringIO()

            def boom(_f: str, _a: list[str], _e: dict[str, str]) -> None:
                raise OSError("exec failed")

            rc = consumer.main(
                ["missing-cmd"],
                environ={"ADE_NATS_TOKEN": _join("tok", "_", "spy", "1111")},
                exec_fn=boom,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 126)

            out_url = io.StringIO()
            rc_url = consumer.main(
                ["true"],
                environ={"ADE_NATS_TOKEN": _join("tok", "_", "spy", "1111"), "ADE_NATS_URL": "bad url"},
                exec_fn=boom,
                stdout=out_url,
                stderr=err,
            )
            self.assertEqual(rc_url, 1)

        self.assertEqual(
            calls,
            [
                ("probe", None, True),
                ("probe", 64, True),
                ("OSError: exec failed", consumer.DEFAULT_MAX_DIAG_CHARS, True),
                (
                    "ADE_NATS_URL must not contain NUL, control characters, or whitespace",
                    consumer.DEFAULT_MAX_DIAG_CHARS,
                    True,
                ),
            ],
        )

    def test_sanitize_diagnostic_integration_redaction_coercion_and_bounds(self) -> None:
        sec = _join("aaaa", "1111", "bbbb", "2222")
        sk_tok = _join("sk", "-", "test", "-", "aaaa1111bbbb2222")
        mac_hex = _join("aaaa", "1111", "bbbb", "2222")
        hook_tok = _join("aaaa1111", "bbbb2222")
        auth_hdr = _join("Author", "ization: Be", "arer ", sec)
        pem_sample = _join(
            "-----BEGIN ", "PRI", "VATE KEY-----\n",
            sec, "\n",
            "-----END ", "PRI", "VATE KEY-----\nafter",
        )

        samples = [
            (_join("err \x1b[31m", sk_tok, "\x1b[0m\u200b\r\nline2"), sk_tok),
            (auth_hdr, sec),
            (_join("cu", "rl", " ", "-", "u ", "alice", ":", sec, " ht", "tps://example.invalid/ok"), sec),
            (_join("cu", "rl", " ", "--", "user=", "alice", ":", sec, " ht", "tps://example.invalid/ok"), sec),
            (_join("cu", "rl", " ", "-", "H \"", auth_hdr, "\" ht", "tps://example.invalid/ok"), sec),
            (_join("ht", "tps://", "alice", ":", sec, "@example.invalid/repo"), sec),
            (_join("ht", "tps://hooks.sl", "ack.com/ser", "vices/T00000001/B00000002/", hook_tok), hook_tok),
            (_join("Pri", "vate-MAC: ", mac_hex), mac_hex),
            (pem_sample, sec),
        ]
        for raw, needle in samples:
            with self.subTest(raw=raw[:32]):
                once = consumer.sanitize_diagnostic(raw)
                twice = consumer.sanitize_diagnostic(once)
                self.assertNotIn(needle, once)
                self.assertNotIn("\x1b", once)
                self.assertNotIn("\u200b", once)
                self.assertNotIn("\n", once)
                self.assertNotIn("\r", once)
                self.assertEqual(once, twice)
                self.assertEqual(once, ade_diag_redact.sanitize_diagnostic(raw, max_len=None, single_line=True))

        # Benign preservation.
        for benign in (
            "Invalid bearer token provided",
            "git push -u origin main",
            "token_ttl=3600",
            "contact alice@example.invalid for access",
        ):
            self.assertEqual(consumer.sanitize_diagnostic(benign), benign)

        # Coercion, unbounded default, and max_len truncation.
        self.assertEqual(consumer.sanitize_diagnostic(None), "")
        self.assertEqual(consumer.sanitize_diagnostic(""), "")
        self.assertEqual(consumer.sanitize_diagnostic(123), "123")
        self.assertEqual(consumer.sanitize_diagnostic(b"hello\x1b[31m!"), "hello!")
        long_text = "x" * (consumer.DEFAULT_MAX_DIAG_CHARS + 200)
        self.assertEqual(consumer.sanitize_diagnostic(long_text), long_text)
        self.assertEqual(consumer.sanitize_diagnostic("a" * 50, max_len=10), "aaaaaaa...")
        self.assertEqual(consumer.sanitize_diagnostic("abcdef", max_len=3), "...")
        self.assertEqual(consumer.sanitize_diagnostic("abcdef", max_len=2), "ab")
        self.assertEqual(consumer.sanitize_diagnostic("abcdef", max_len=0), "")


if __name__ == "__main__":
    unittest.main()
