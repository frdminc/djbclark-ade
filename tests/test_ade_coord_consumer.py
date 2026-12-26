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
import time
import unittest
from unittest.mock import patch

BIN_DIR = Path(__file__).resolve().parents[1] / "bin"
CONSUMER_PATH = BIN_DIR / "ade_coord_consumer.py"
if str(BIN_DIR) not in sys.path:
    sys.path.insert(0, str(BIN_DIR))

import ade_coord_consumer as consumer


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

        import unicodedata

        for cp in range(0x110000):
            ch = chr(cp)
            if unicodedata.category(ch) in ("Cf", "Zl", "Zp"):
                self.assertIsNotNone(consumer._INVALID_ENV_CHAR_RE.search(ch), f"missing {hex(cp)}")
                self.assertTrue(consumer._has_invalid_env_char(ch), f"helper missed {hex(cp)}")
                self.assertIsNotNone(consumer._INVALID_SECRET_OR_URL_RE.search(ch), f"missing sec {hex(cp)}")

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
        pw = _join("s3cr", "3t", "PwValue")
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
        tok = _join("sk", "-", "proj", "-", "A1b2C3d4E5f6G7h8I9j0K1l2")
        pw = _join("pw", "_", "exec", "leak", "99")
        raw_url = _join("nats", "://", "usr", ":", pw, "@", "broker.invalid:4222")
        cases = [
            (FileNotFoundError(2, "No such file or directory", _join("/missing/", tok)), 127),
            (PermissionError(13, "Permission denied", _join("/denied/", pw)), 126),
            (OSError(_join("dial ", raw_url, " failed with ", tok)), 126),
            (ValueError(_join("bad ", _join("Bea", "rer"), " ", tok, " ", raw_url)), 126),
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


class SanitizeDiagnosticTests(unittest.TestCase):
    def _assert_redacted_and_idempotent(self, label: str, text: str, leaked: list[str]) -> str:
        once = consumer.sanitize_diagnostic(text)
        twice = consumer.sanitize_diagnostic(once)
        self.assertEqual(twice, once, f"not idempotent for {label}: {once!r} != {twice!r}")
        for needle in leaked:
            self.assertNotIn(needle, once, f"leaked {needle!r} in {label}: {once!r}")
        return once

    def test_core_secret_probes(self) -> None:
        openai_tok = _join("sk", "-", "proj", "-", "Ab12Cd34Ef56Gh78Ij90Kl12")
        google_tok = _join("AI", "za", "SyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q")
        gitlab_tok = _join("gl", "pat", "-", "AbCdEfGhIjKlMnOpQrStUvWx")
        hf_tok = _join("hf", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz1234")
        jwt_tok = _join(
            "eyJ", "hbGciOiJIUzI1NiJ9", ".",
            "eyJ", "zdWIiOiIxMjM0NTYifQ", ".",
            "Sig", "Value1234567890",
        )
        age_upper = _join("AGE", "-", "SECRET", "-", "KEY", "-", "1", "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L")
        age_lower = age_upper.lower()
        cookie_val = _join("sid", "=", "CookieSecret987", "; csrf=CsrfVal654")
        pem_body = _join("MIIB", "AQC1234567890", "SECRETBODY")
        pem_text = _join(
            "-----BEGIN ", "PRIVATE KEY-----\n",
            pem_body, "\n",
            "-----END ", "PRIVATE KEY-----",
        )
        ppk_line = _join("AAAAB3Nza", "C1yc2EAAAADAQABAAABAQ", "PpkSecret")
        ppk_mac = _join("0123456789abcdef", "fedcba9876543210")
        ppk_hash = _join("abcdef0123456789", "0123456789abcdef")
        ppk_headerless_esc = _join("Private", "-Lines: 2\\n", ppk_line, "\\n", ppk_line, "\\nPrivate", "-MAC: ", ppk_mac)
        ppk_mac_only = _join("Private", "-MAC: ", ppk_mac)
        ppk_hash_only = _join("Private", "-Hash: ", ppk_hash)
        ppk_hash_sha256 = _join("Private", "-Hash: ", "sha256:", ppk_hash)
        ppk_full_hash = _join(
            "PuTTY-User-Key-File-3: ssh-ed25519\\nPrivate",
            "-Lines: 1\\n", ppk_line, "\\nPrivate", "-Hash: ", ppk_hash,
        )
        der_b64 = _join("MIIE", "vQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC", "X" * 40)
        der_hex = _join("3082", "010a", "02010030", "ab" * 36)
        pct_pw = _join("p%40ss", "%2Fword", "99")
        http_userinfo_pct = _join("ht", "tps://", "alice", ":", pct_pw, "@", "example.com/api")
        bare_pct_pw = _join("p%40ss", "/", "bareTok99")
        at_slash_bare_pct_uri = _join("alice", ":", bare_pct_pw, "@", "example.com/path")
        enc1_pw = _join("EncOne", "Secret99")
        enc1 = _join("ht", "tps%3A%2F%2Falice%3A", enc1_pw, "%40example.com%2Fpath")
        enc2_pw = _join("EncTwo", "Secret99")
        enc2 = _join("ht", "tps%253A%252F%252Falice%253A", enc2_pw, "%2540example.com%252Fpath")
        digest_resp = _join("deadbeef", "11223344", "55667788")
        digest_hdr = _join(
            "Auth", "orization: ", "Dig", "est ",
            'username="alice", realm="r", nonce="n99", response="', digest_resp, '"',
        )
        digest_bare = _join("Dig", "est ", 'username="alice", nonce="n99", response="', digest_resp, '"')

        cases = [
            ("openai_sk", f"err {openai_tok}", [openai_tok]),
            ("google_aiza", f"key={google_tok}", [google_tok]),
            ("gitlab_pat", f"pat {gitlab_tok}", [gitlab_tok]),
            ("hf_tok", f"hf {hf_tok}", [hf_tok]),
            ("jwt", f"tok {jwt_tok}", [jwt_tok, "SigValue1234567890"]),
            ("cookie_hdr", _join("Coo", "kie: ", cookie_val), ["CookieSecret987", "CsrfVal654"]),
            ("cookie_quoted_val", _join("Coo", "kie: a=\"1\"; b=", "CookieSecret987"), ["CookieSecret987"]),
            ("cookie_in_dq", _join('err="', "Coo", "kie: sid=", "CookieSecret987", '" ok'), ["CookieSecret987"]),
            ("cookie_json", _join('{"Set-', 'Cookie": "', cookie_val, '"}'), ["CookieSecret987"]),
            ("age_secret_upper", f"age={age_upper}", [age_upper]),
            ("age_secret_lower", f"age={age_lower}", [age_lower]),
            ("pem", pem_text, [pem_body]),
            ("ppk_headerless_esc", ppk_headerless_esc, [ppk_line, ppk_mac]),
            ("ppk_mac_only", ppk_mac_only, [ppk_mac]),
            ("ppk_hash_only", ppk_hash_only, [ppk_hash]),
            ("ppk_hash_sha256", ppk_hash_sha256, [ppk_hash]),
            ("ppk_full_hash", ppk_full_hash, [ppk_line, ppk_hash]),
            ("der_pkcs8_b64", f"blob {der_b64}", [der_b64]),
            ("der_pkcs8_hex", f"blob {der_hex}", [der_hex]),
            ("http_userinfo_pct", http_userinfo_pct, [pct_pw]),
            ("at_slash_bare_pct_uri", at_slash_bare_pct_uri, [bare_pct_pw]),
            ("enc1", enc1, [enc1_pw]),
            ("enc2", enc2, [enc2_pw]),
            ("enc1_kv", _join("tok", "en%3D", enc1_pw, "%26ok=1"), [enc1_pw]),
            ("enc2_kv", _join("tok", "en%253D", enc2_pw, "%2526ok=1"), [enc2_pw]),
            ("digest_hdr", digest_hdr, [digest_resp, "n99"]),
            ("digest_bare", digest_bare, [digest_resp, "n99"]),
        ]
        for label, text, leaked in cases:
            with self.subTest(label=label):
                self._assert_redacted_and_idempotent(label, text, leaked)

    def test_webhook_and_ovh_probes(self) -> None:
        disc_tok = _join("DiscTok", "_", "AbCdEf1234567890")
        slack_tok = _join("SlkTok", "987654", "AbCdEf")
        ovh_ck = _join("ovh", "Ck", "Secret1234567890")
        ovh_ak = _join("ovh", "Ak", "Secret1234567890")
        ovh_as = _join("ovh", "As", "Secret1234567890")

        cases = [
            ("discord_short_id", _join("ht", "tps://", "discord", ".com/api/webhooks/123/", disc_tok), [disc_tok]),
            ("discord_22_id", _join("ht", "tps://", "discordapp", ".com/api/v10/webhooks/", "1" * 22, "/", disc_tok), [disc_tok]),
            ("discord_enc", _join("discord", ".com%2Fapi%2Fwebhooks%2F456%2F", disc_tok), [disc_tok]),
            ("slack_short", _join("ht", "tps://", "hooks.", "slack", ".com/services/T1/B2/", slack_tok), [slack_tok]),
            ("slack_gov", _join("ht", "tps://", "hooks.", "slack-gov", ".com/services/T00/B00/", slack_tok), [slack_tok]),
            ("slack_escaped", _join("hooks.", "slack", ".com\\/services\\/T1\\/B2\\/", slack_tok), [slack_tok]),
            ("ovh_env", _join("OVH_CONSUMER", "_KEY=", ovh_ck), [ovh_ck]),
            ("ovh_json", _join('{"consumer', 'Key": "', ovh_ck, '", "application', 'Key": "', ovh_ak, '", "application', 'Secret": "', ovh_as, '"}'), [ovh_ck, ovh_ak, ovh_as]),
            ("ovh_escaped_json", _join('{\\"consumer', 'Key\\": \\"', ovh_ck, '\\"}'), [ovh_ck]),
            ("ovh_hdr", _join("X-Ovh-", "Consumer: ", ovh_ck), [ovh_ck]),
        ]
        for label, text, leaked in cases:
            with self.subTest(label=label):
                self._assert_redacted_and_idempotent(label, text, leaked)

        ts_line = "X-Ovh-Timestamp: 1700000000"
        self.assertEqual(consumer.sanitize_diagnostic(ts_line), ts_line)

    def test_extra_redaction_smuggling_probes(self) -> None:
        sec = _join("Smug", "Secret", "9876")
        cases = [
            ("red_smug_tok_sp", _join("ht", "tps://", "[REDACTED] ", sec, "@", "example.com/p"), [sec]),
            ("red_smug_tok_sp_2tok", _join("ht", "tps://", "[REDACTED] tok ", sec, "@", "example.com/p"), [sec]),
            ("red_smug_tok_sp_colon_prefix", _join("ht", "tps://a.com/x:[REDACTED] ", sec, "@", "example.com"), [sec]),
            ("red_smug_slash", _join("ht", "tps://", "[REDACTED]/", sec, "@", "example.com/p"), [sec]),
            ("red_smug_at_slash_sp", _join("ht", "tps://", "[REDACTED]@ /", sec, "@", "example.com"), [sec]),
            ("red_smug_at_slash_single", _join("ht", "tps://", "[REDACTED]@/", sec), [sec]),
            ("red_smug_at_slash_bare", _join("[REDACTED]@/", sec), [sec]),
            ("red_smug_at_red_slash", _join("ht", "tps://", "[REDACTED]@[REDACTED]/", sec), [sec]),
            ("http_smug_mid_red", _join("ht", "tps://", "[REDACTED]:", sec, " [REDACTED]@", "example.com"), [sec]),
            ("eq_dbl_slash_red_red_sp", _join("url=//", "[REDACTED]:[REDACTED] ", sec, "@", "example.com"), [sec]),
            ("eq_dbl_slash_red_red_sp_q", _join("ht", "tps://a.com?u=//[REDACTED]:[REDACTED] ", sec, "@", "example.com"), [sec]),
            ("eq_dbl_slash_red_red_sp_no_at", _join("url=//", "[REDACTED]:[REDACTED] ", sec), [sec]),
            ("eq_dbl_slash_mid_red", _join("url=//", "[REDACTED]:", sec, " [REDACTED]@", "example.com"), [sec]),
            ("slash_only_pw_bare", _join("alice:/", sec, "@", "example.com"), [sec]),
            ("slash_only_pw_empty_user", _join(":/", sec, "@", "example.com"), [sec]),
            ("slash_only_pw_no_colon", _join("alice/", sec, "@", "example.com"), [sec]),
            ("slash_only_pw_leading_slash", _join("/", sec, "@", "example.com"), [sec]),
            ("slash_only_pw_mailto_slash", _join("mailto:/", sec, "@", "example.com"), [sec]),
            ("slash_only_pw_enc40", _join("alice/", sec, "%40example.com"), [sec]),
            ("red_at_bare_tok", _join("[REDACTED]@", sec, "@", "example.com"), [sec]),
            ("red_at_bare_tok_sp_after", _join("[REDACTED]@ ", sec, "@", "example.com"), [sec]),
            ("red_at_bare_tok_sp_before", _join("[REDACTED]@", sec, " @", "example.com"), [sec]),
            ("red_at_bare_tok_dbl_at", _join("[REDACTED]@@", sec, "@", "example.com"), [sec]),
            ("red_at_bare_tok_mix_raw_enc", _join("[REDACTED]@", sec, "%40example.com"), [sec]),
            ("red_at_bare_tok_mix_enc_raw", _join("[REDACTED]%40", sec, "@example.com"), [sec]),
            ("red_at_scheme_tok", _join("na", "ts://", "[REDACTED]@", sec, "@", "example.com"), [sec]),
            ("cli_bearer_dbl_slash_at", _join("cu", "rl --bea", "rer //[REDACTED]:[REDACTED] ", sec, "@example.com"), [sec]),
            ("cli_bearer_dbl_slash_eq", _join("cu", "rl --bea", "rer=//[REDACTED]:[REDACTED] ", sec), [sec]),
            ("cli_bearer_dbl_slash_no_at", _join("cu", "rl --bea", "rer //[REDACTED]:[REDACTED] ", sec), [sec]),
            ("cli_bearer_dbl_slash_slash", _join("cu", "rl --bea", "rer //[REDACTED]:[REDACTED]/", sec), [sec]),
            ("cli_bearer_dbl_slash_colon", _join("cu", "rl --bea", "rer //[REDACTED]:[REDACTED]:", sec), [sec]),
            ("at_slash_bare_uri", _join("alice/", sec, "@example.com/path"), [sec]),
            ("at_slash_bare_uri_scheme", _join("ht", "tps://alice/", sec, "@example.com/path"), [sec]),
            ("at_slash_bare_uri_host_colon", _join("ht", "tps://example.com/u:p/", sec, "@other.com/path"), [sec]),
            ("at_slash_bare_raw", _join("a/", sec, "@b"), [sec]),
            ("at_slash_bare_raw_sp_slash", _join("alice @/", sec, "@example.com"), [sec]),
            ("query_sig", _join("ht", "tps://example.com/f?sig=", sec), [sec]),
            ("query_signature", _join("ht", "tps://example.com/f?signature=", sec), [sec]),
            ("query_amz_sig", _join("ht", "tps://example.com/f?X-Amz-Signature=", sec), [sec]),
            ("query_goog_sig", _join("ht", "tps://example.com/f?X-Goog-Signature=", sec), [sec]),
            ("query_sig_enc1", _join("ht", "tps://example.com/f?sig%3D", sec), [sec]),
            ("query_sig_enc2", _join("ht", "tps://example.com/f?sig%253D", sec), [sec]),
            ("cli_u_attached", _join("cu", "rl -ualice:", sec, " ht", "tps://example.com"), [sec]),
            ("cli_U_attached", _join("cu", "rl -Ualice:", sec, " ht", "tps://example.com"), [sec]),
            ("cli_u_attached_dq", _join("cu", "rl -u\"alice:", sec, "\" ht", "tps://example.com"), [sec]),
            ("cli_u_attached_empty_user", _join("cu", "rl -u:", sec, " ht", "tps://example.com"), [sec]),
            ("cli_u_space_empty_user", _join("cu", "rl -u :", sec, " ht", "tps://example.com"), [sec]),
            ("cli_u_red_user", _join("cu", "rl -u [REDACTED]:", sec, " ht", "tps://example.com"), [sec]),
            ("prose_auth_pw_nested", _join("auth ", "pass", "word ", sec), [sec]),
            ("prose_auth_pw_short", _join("auth ", "pw ", sec), [sec]),
            ("prose_auth_bare", _join("auth ", sec), [sec]),
            ("prose_pw_is", _join("pass", "word is ", sec), [sec]),
            ("prose_pw_bare", _join("wrong pass", "word ", sec), [sec]),
            ("prose_auth_failed_for", _join("Auth", "orization failed for ", sec), [sec]),
            ("prose_auth_kv_colon", _join("auth: ", sec), [sec]),
            ("prose_auth_kv_eq", _join("auth=", sec), [sec]),
            ("prose_pw_kv_eq", _join("pw=", sec), [sec]),
            ("prose_pass_kv_eq", _join("pass=", sec), [sec]),
            ("prose_auth_bearer", _join("auth: Bea", "rer ", sec), [sec]),
        ]
        for label, text, leaked in cases:
            with self.subTest(label=label):
                once = self._assert_redacted_and_idempotent(label, text, leaked)
                self.assertNotIn("]]", once, f"bracket corruption in {label}: {once!r}")

    def test_trail_cli_7_of_7(self) -> None:
        sec = _join("Cli", "Trail", "Secret99")
        cases = [
            _join("tool --", "tok", "en ", sec),
            _join("tool --", "tok", "en=", sec),
            _join("tool --", "pass", "word ", sec),
            _join("tool --", "sec", "ret '", sec, "'"),
            _join("tool --", "api-key", ' "', sec, '"'),
            _join("tool --", "auth-token ", sec, ";"),
            _join("tool --", "tok", "en ", sec, "."),
        ]
        self.assertEqual(len(cases), 7)
        for idx, line in enumerate(cases):
            with self.subTest(idx=idx):
                once = self._assert_redacted_and_idempotent(f"trail_cli_{idx}", line, [sec])
                if line.endswith("."):
                    self.assertEqual(once, "tool --token [REDACTED].")
        u_dot = _join("cu", "rl", " ", "-u", " ", "alice", ":", sec, ".")
        self.assertEqual(
            self._assert_redacted_and_idempotent("trail_cli_u_dot", u_dot, [sec]),
            "curl -u [REDACTED].",
        )
        u_case = _join("cu", "rl", " ", "-u", " ", "alice", ":", sec, " ", "ht", "tps://example.com")
        self._assert_redacted_and_idempotent("trail_cli_u", u_case, [sec])

    def test_ansi_and_hidden_unicode_25_of_25(self) -> None:
        sequences = [
            ("sgr_red", "\x1b[31m", ""),
            ("sgr_reset", "\x1b[0m", ""),
            ("sgr_256", "\x1b[38;5;196m", ""),
            ("sgr_rgb", "\x1b[38;2;1;2;3m", ""),
            ("csi_priv", "\x1b[?25l", ""),
            ("csi_cursor", "\x1b[2J", ""),
            ("c1_csi", "\x9b31m", ""),
            ("osc_bel", "\x1b]0;title\x07", ""),
            ("osc_st", "\x1b]52;c;abc\x1b\\", ""),
            ("osc_8", "\x1b]8;;https://evil.invalid\x1b\\", ""),
            ("c1_osc", "\x9d0;title\x9c", ""),
            ("dcs", "\x1bP+qabc\x1b\\", ""),
            ("sos", "\x1bXpriv\x1b\\", ""),
            ("pm", "\x1b^priv\x1b\\", ""),
            ("apc", "\x1b_Gi=1\x1b\\", ""),
            ("iso2022_g0", "\x1b(B", ""),
            ("iso2022_kanji", "\x1b$B", ""),
            ("iso2022_multi", "\x1b$(C", ""),
            ("iso2022_utf8", "\x1b%G", ""),
            ("iso2022_ss2", "\x1bN", ""),
            ("zwsp", "\u200b", ""),
            ("bidi_alm", "\u061c", ""),
            ("bidi_rlo", "\u202e", ""),
            ("unicode_tag", "\U000e0001", ""),
            ("lone_surrogate", "\ud800", ""),
        ]
        self.assertEqual(len(sequences), 25)
        for name, seq, _ in sequences:
            with self.subTest(name=name):
                cleaned = self._assert_redacted_and_idempotent(name, f"ok{seq}end", [seq])
                self.assertEqual(cleaned, "okend")

        # Also verify ANSI/ZWSP splitting inside a secret cannot evade redaction.
        evaded = _join("s\u200bk", "-", "\x1b[31mproj\x1b[0m-", "Ab12Cd34Ef56Gh78Ij90Kl12")
        self._assert_redacted_and_idempotent("evaded_openai", evaded, ["Ab12Cd34Ef56Gh78Ij90Kl12"])

    def test_preservation_9_of_9(self) -> None:
        cases = [
            ("prose_bearer", "Invalid bearer token provided"),
            ("prose_bearer_auth", "Missing bearer auth header"),
            ("prose_tok", "token expired before refresh"),
            ("prose_tok_invalid", "token validation failed"),
            ("token_ttl", "token_ttl=3600"),
            ("git_push_u", "git push -u origin main"),
            ("host_port_email", "https://example.com:8080/users/alice@example.com"),
            ("plain_email", "contact alice@example.com for access"),
            ("digest_mismatch", "digest mismatch on archive"),
        ]
        self.assertEqual(len(cases), 9)
        for label, text in cases:
            with self.subTest(label=label):
                once = consumer.sanitize_diagnostic(text)
                self.assertEqual(once, text)
                self.assertEqual(consumer.sanitize_diagnostic(once), once)

        extra_preserved = [
            "auth: failed",
            "auth: ok",
            "Authorization failed for alice",
            "https://[REDACTED] contact alice@example.com",
            "https://[REDACTED] refused connection",
            "https://[REDACTED] returned 500",
            "https://[REDACTED]/api/v1",
            "https://[REDACTED]@example.com/path",
            "https://[REDACTED]@broker/api/v1",
            "https://[REDACTED] example.com",
            "https://[REDACTED] status=200",
            "https://[REDACTED] X-Ok: 1",
            "mailto:alice@example.com",
            "git@github.com:org/repo",
            "@types/node",
            "@babel/core",
            "cli --token=[REDACTED] ok",
            "curl -u [REDACTED] ok",
            "Authorization: Bearer [REDACTED] X-Ok: 1",
            "Authorization%3A%20Bearer%20[REDACTED] ok",
            "https://example.com/token:[REDACTED]",
            "password required",
            "password rotation",
            "all tests pass ok",
        ]
        for text in extra_preserved:
            with self.subTest(extra=text):
                self.assertEqual(consumer.sanitize_diagnostic(text), text)

    def test_wave3_canonical_and_expanded_probes(self) -> None:
        sec = _join("WvThree", "Sec", "9876", "Xy")
        sec1_full = _join("MHc", "CAQEE", "I" + "A" * 40 + "oAoGCCqGSM49AwEHoUQDQgAE" + "B" * 60)
        sec1_short = _join("MHc", "CAQEE", "I" + "A" * 40 + "oAoGCCqGSM49AwEH")
        cases = [
            ("red_smug_tok_sp_no_at", _join("ht", "tps://[REDACTED] ", sec), [sec]),
            ("red_smug_tok_sp_tok", _join("ht", "tps://[REDACTED] tok ", sec), [sec]),
            ("red_smug_tok_sp_pair", _join("ht", "tps://[REDACTED] [REDACTED] ", sec), [sec]),
            ("red_smug_tok_sp_ucolon", _join("ht", "tps://u:[REDACTED] ", sec), [sec]),
            ("red_smug_tok_sp_qmark", _join("ht", "tps://a.com/p?[REDACTED] ", sec, "@example.com"), [sec]),
            ("red_smug_tok_sp_enc40", _join("ht", "tps://[REDACTED] ", sec, "%40example.com"), [sec]),
            ("tok_eq_red_sp", _join("tok=[REDACTED] ", sec), [sec]),
            ("red_smug_at_slash_sp_red", _join("ht", "tps://[REDACTED]@[REDACTED] /", sec), [sec]),
            ("red_smug_at_slash_chain", _join("ht", "tps://[REDACTED]@/", sec, " /", sec, "@example.com"), [sec]),
            ("red_smug_at_slash_enc1", _join("ht", "tps://[REDACTED]%40/", sec), [sec]),
            ("red_smug_at_slash_enc1_2f", _join("ht", "tps://[REDACTED]%40%2F", sec), [sec]),
            ("red_smug_at_slash_enc2_2f", _join("ht", "tps://[REDACTED]%2540%252F", sec), [sec]),
            ("red_smug_at_slash_prose_mid", _join("ht", "tps://[REDACTED]@/", sec, " contact alice@example.com"), [sec]),
            ("red_smug_at_bare_path", _join("ht", "tps://[REDACTED]@", sec, "/p"), [sec]),
            ("eq_dbl_slash_red_sp_pair", _join("url=//[REDACTED] [REDACTED] ", sec), [sec]),
            ("eq_dbl_slash_red_colon_val", _join("foo=//[REDACTED]:", sec), [sec]),
            ("dbl_slash_eq_red_sp", _join("//=[REDACTED] ", sec), [sec]),
            ("dbl_slash_eq_sp_red_sp", _join("a//= [REDACTED] ", sec), [sec]),
            ("dbl_slash_red_eq_red_sp", _join("//[REDACTED]=[REDACTED] ", sec), [sec]),
            ("dbl_slash_val_eq_red_sp", _join("url=//", sec, "=[REDACTED] ", sec), [sec]),
            ("dbl_slash_https_eq_red_sp", _join("ht", "tps://=[REDACTED] ", sec), [sec]),
            ("slash_only_pw_bare_colon1", _join("u/", sec, ":[REDACTED]"), [sec]),
            ("slash_only_pw_bare_colon1_at", _join("u/", sec, ":[REDACTED]@example.com"), [sec]),
            ("slash_only_pw_bare_colon1_cl", _join("u:/", sec, ":[REDACTED]@example.com"), [sec]),
            ("slash_only_pw_bare_colon1_sw", _join("u:", sec, "/[REDACTED]"), [sec]),
            ("slash_only_pw_bare_colon1_enc", _join("u/", sec, ":%5BREDACTED%5D"), [sec]),
            ("slash_only_pw_bare_colon1_e1", _join("u%2F", sec, "%3A[REDACTED]%40example.com"), [sec]),
            ("red_at_bare_tok_eof", _join("[REDACTED]@", sec), [sec]),
            ("red_at_bare_tok_sp_eof", _join("[REDACTED]@ ", sec), [sec]),
            ("red_at_bare_tok_colon_eof", _join("[REDACTED]@:", sec), [sec]),
            ("red_at_bare_tok_sp_chain", _join("[REDACTED]@tok ", sec, "@example.com"), [sec]),
            ("red_at_bare_tok_path", _join("[REDACTED]@", sec, "/p"), [sec]),
            ("red_at_bare_tok_enc1", _join("[REDACTED]%40", sec), [sec]),
            ("red_at_bare_tok_enc2", _join("[REDACTED]%2540", sec), [sec]),
            ("cli_bearer_dbl_slash_sp", _join("cu", "rl --bea", "rer //[REDACTED] [REDACTED] ", sec), [sec]),
            ("cli_bearer_dbl_slash_eq_sp", _join("cu", "rl --bea", "rer=//[REDACTED] [REDACTED] ", sec), [sec]),
            ("cli_bearer_dbl_slash_3red", _join("cu", "rl --bea", "rer //[REDACTED]:[REDACTED] [REDACTED] ", sec), [sec]),
            ("cli_bearer_dbl_slash_tok", _join("cu", "rl --bea", "rer //[REDACTED]:[REDACTED] tok ", sec), [sec]),
            ("cli_bearer_dbl_slash_1red", _join("cu", "rl --bea", "rer //[REDACTED] ", sec), [sec]),
            ("cli_u_red_colon_red_sp", _join("cu", "rl -u [REDACTED]:[REDACTED] ", sec), [sec]),
            ("sc_auth_enc1_bearer_red_sp", _join("Auth", "orization%3A%20Bea", "rer%20[REDACTED] ", sec), [sec]),
            ("sc_auth_enc1_bearer_red_e20", _join("Auth", "orization%3A%20Bea", "rer%20[REDACTED]%20", sec), [sec]),
            ("sc_auth_enc2_bearer_red_sp", _join("Auth", "orization%253A%2520Bea", "rer%2520[REDACTED] ", sec), [sec]),
            ("ovh_cons_key_q", _join("ovh_cons_key='", sec, "'"), [sec]),
            ("ovh_cons_key_dq", _join('ovh_cons_key="', sec, '"'), [sec]),
            ("ovh_app_key_eq", _join("OVH_APP_KEY=", sec), [sec]),
            ("der_b64_sec1_full", sec1_full, ["MHcCAQEE"]),
            ("der_b64_sec1_short", sec1_short, ["MHcCAQEE"]),
            ("at_slash_bare_empty", _join("@", sec, "/host"), [sec]),
            ("at_slash_bare_pct_empty", _join("%40", sec, "%2Fhost"), [sec]),
            ("at_slash_bare_dom", _join("u@", sec, "/example.com/p"), [sec]),
            ("at_slash_bare_pct_dom", _join("u%40", sec, "%2Fexample.com/p"), [sec]),
            ("at_slash_bare_xy", _join("x@", sec, "/y"), [sec]),
            ("at_slash_bare_mix1", _join("u%40", sec, "/example.com/p"), [sec]),
            ("at_slash_bare_mix2", _join("u@", sec, "%2Fexample.com/p"), [sec]),
            ("at_slash_bare_lower_dom", _join("u@", "plainlower", "/example.com/p"), ["plainlower"]),
            ("teams_outlook", _join("ht", "tps://outlook.office.com/webhook/abc-123@def-456/IncomingWebhook/", sec, "/xyz-999"), [sec]),
            ("teams_outlook_o365", _join("outlook.office365.com/webhook/abc-123@def-456/IncomingWebhook/", sec, "/xyz-999"), [sec]),
            ("teams_tenant_no_b2", _join("ht", "tps://tenant.webhook.office.com/webhook/abc-123@def-456/IncomingWebhook/", sec, "/xyz-999"), [sec]),
            ("teams_schemeless_b2", _join("tenant.webhook.office.com/webhookb2/abc@def/IncomingWebhook/", sec, "/xyz"), [sec]),
            ("teams_microsoft", _join("teams.microsoft.com/webhook/abc@def/IncomingWebhook/", sec, "/xyz"), [sec]),
            ("teams_enc40", _join("ht", "tps://tenant.webhook.office.com/webhookb2/abc%40def/IncomingWebhook/", sec, "/xyz"), [sec]),
            ("crlf_hdr", _join("Auth", "orization: Bea", "rer ", sec, "\r\nX-Ok: 1"), [sec]),
        ]
        for label, text, leaked in cases:
            with self.subTest(label=label):
                once = self._assert_redacted_and_idempotent(label, text, leaked)
                self.assertNotIn("]]", once, f"bracket corruption in {label}: {once!r}")
        self.assertEqual(
            consumer.sanitize_diagnostic(_join("Auth", "orization: Bea", "rer ", sec, "\r\nX-Ok: 1")),
            "Authorization: Bearer [REDACTED] X-Ok: 1",
        )
        self.assertEqual(
            consumer.sanitize_diagnostic(_join("cli --token=", sec, " ok")),
            "cli --token=[REDACTED] ok",
        )
        self.assertEqual(
            consumer.sanitize_diagnostic(_join("cu", "rl -u alice:", sec, " ok")),
            "curl -u [REDACTED] ok",
        )

    def test_non_str_and_truncation(self) -> None:
        self.assertEqual(consumer.sanitize_diagnostic(b"hello\x1b[31m!"), "hello!")
        self.assertEqual(consumer.sanitize_diagnostic(""), "")
        self.assertEqual(consumer.sanitize_diagnostic("a" * 50, max_len=10), "aaaaaaa...")
        self.assertEqual(consumer.sanitize_diagnostic("abcdef", max_len=3), "abc")

    def test_linear_scaling_and_latency(self) -> None:
        def best_time(sample: str) -> float:
            runs = []
            for _ in range(5):
                t0 = time.perf_counter()
                consumer.sanitize_diagnostic(sample)
                runs.append(time.perf_counter() - t0)
            return min(runs)

        # Representative 50k–100k mixed log + adversarial repetition inputs.
        adv_url_unit = _join("ht", "tps://", "[REDACTED] ")
        adv_ppk_unit = _join("Private", "-Lines: 1\\n")
        mixed_unit = "ok status=200 path=/healthz bearer token missing token_ttl=60 git push -u origin main "
        # Ensure 4x scaling ratio stays linear (well below quadratic 16x).
        small_n = 250
        large_n = 1000
        for label, unit in (
            ("mixed", mixed_unit),
            ("adv_red_url", adv_url_unit),
            ("adv_ppk_hdr", adv_ppk_unit),
            ("adv_ansi", "\x1b[31mhi\x1b[0m\u200b\u061c"),
        ):
            with self.subTest(label=label):
                s_small = unit * small_n
                s_large = unit * large_n
                t_small = best_time(s_small)
                t_large = best_time(s_large)
                self.assertLess(t_large, 0.30, f"{label} 4x sample too slow: {t_large:.4f}s")
                floor = max(t_small, 0.002)
                self.assertLess(t_large / floor, 8.0, f"{label} non-linear: {t_small:.4f}s -> {t_large:.4f}s")

        # 4-point linear scaling ladder for Basic_ up to 50k (regression guard for mixed-case ReDoS).
        basic_sizes = (6250, 12500, 25000, 50000)
        basic_times = [best_time("Basic " + ("A" * size)) for size in basic_sizes]
        self.assertLess(
            basic_times[-1],
            0.15,
            f"Basic_50k too slow: {list(zip(basic_sizes, basic_times, strict=True))}",
        )
        basic_floor = max(basic_times[1], 0.002)
        self.assertLess(
            basic_times[-1] / basic_floor,
            8.0,
            f"Basic_ non-linear: {list(zip(basic_sizes, basic_times, strict=True))}",
        )

        # 4-point linear scaling ladder for colon_dbl_red_sl up to 100k (regression guard for O(N^2) ReDoS).
        dbl_sizes = (12500, 25000, 50000, 100000)
        dbl_times = [
            best_time(("://[REDACTED]/" * (size // 14 + 1))[:size])
            for size in dbl_sizes
        ]
        self.assertLess(
            dbl_times[-1],
            0.15,
            f"colon_dbl_red_sl_100k too slow: {list(zip(dbl_sizes, dbl_times, strict=True))}",
        )
        dbl_floor = max(dbl_times[1], 0.002)
        self.assertLess(
            dbl_times[-1] / dbl_floor,
            8.0,
            f"colon_dbl_red_sl non-linear: {list(zip(dbl_sizes, dbl_times, strict=True))}",
        )

        # Full 100k mixed and repeated-token payloads.
        payload_100k = (mixed_unit * 1200)[:100000]
        self.assertLess(best_time(payload_100k), 0.30)
        self.assertLess(best_time("hi" * 50000), 0.30)


if __name__ == "__main__":
    unittest.main()
