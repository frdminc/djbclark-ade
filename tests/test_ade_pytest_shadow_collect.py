"""Unit and adversarial tests for hardened .github/scripts/ade_pytest_shadow_collect.py."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / ".github/scripts/ade_pytest_shadow_collect.py"
SPEC = importlib.util.spec_from_file_location("ade_pytest_shadow_collect_test", SCRIPT)
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


def _join(*parts: str) -> str:
    return "".join(parts)


class FileIOAndJSONGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_python310_ast_parse(self):
        ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 10))

    def test_read_json_file_accepts_regular_single_link(self):
        path = self.dir / "ok.json"
        path.write_text('{"a": 1, "b": "x"}', encoding="utf-8")
        self.assertEqual(mod.read_json_file(path), {"a": 1, "b": "x"})

    def test_read_json_file_rejects_symlink(self):
        target = self.dir / "real.json"
        target.write_text('{"a": 1}', encoding="utf-8")
        link = self.dir / "link.json"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            mod.read_json_file(link)

    def test_read_json_file_rejects_symlink_parent(self):
        sub = self.dir / "real_dir"
        sub.mkdir()
        (sub / "ok.json").write_text('{"a": 1}', encoding="utf-8")
        link_dir = self.dir / "link_dir"
        link_dir.symlink_to(sub)
        with self.assertRaises(OSError):
            mod.read_json_file(link_dir / "ok.json")

    def test_read_json_file_rejects_hardlink(self):
        orig = self.dir / "orig.json"
        orig.write_text('{"a": 1}', encoding="utf-8")
        alias = self.dir / "alias.json"
        os.link(orig, alias)
        with self.assertRaisesRegex(ValueError, "hardlink-refused"):
            mod.read_json_file(orig)

    def test_read_json_file_rejects_directory(self):
        sub = self.dir / "subdir"
        sub.mkdir()
        with self.assertRaisesRegex(ValueError, "not-regular-file"):
            mod.read_json_file(sub)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX mkfifo required")
    def test_read_json_file_rejects_fifo_without_blocking(self):
        fifo = self.dir / "pipe.json"
        os.mkfifo(fifo)
        t0 = time.monotonic()
        with self.assertRaisesRegex(ValueError, "not-regular-file"):
            mod.read_json_file(fifo)
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_read_json_file_rejects_oversized_input(self):
        path = self.dir / "big.json"
        path.write_bytes(b" " * 128 + b"{}")
        with self.assertRaisesRegex(ValueError, "oversized-input"):
            mod.read_json_file(path, max_bytes=64)

    def test_parse_json_bounded_guards(self):
        # Depth limit
        deep = "[" * (mod.MAX_JSON_DEPTH + 1) + "]" * (mod.MAX_JSON_DEPTH + 1)
        with self.assertRaisesRegex(ValueError, "json-depth-exceeded"):
            mod.parse_json_bounded(deep)
        # Duplicate key
        with self.assertRaisesRegex(ValueError, "duplicate-json-key"):
            mod.parse_json_bounded('{"k": 1, "k": 2}')
        # Integer digit cap (Python 3.10 DoS guard)
        huge_int = "1" * (mod.MAX_JSON_INT_DIGITS + 1)
        with self.assertRaisesRegex(ValueError, "json-int-too-large"):
            mod.parse_json_bounded(f'{{"n": {huge_int}}}')
        # Non-finite constants and float overflow
        for bad in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}', '{"x": 1e9999}'):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "json-non-finite"):
                    mod.parse_json_bounded(bad)
        # Lone surrogate escape
        with self.assertRaisesRegex(ValueError, "json-surrogate"):
            mod.parse_json_bounded(r'{"s": "\uD800"}')
        # Raw control char inside string
        with self.assertRaisesRegex(ValueError, "json-control-char"):
            mod.parse_json_bounded('{"s": "a\nb"}')
        # Invalid UTF-8 bytes
        with self.assertRaisesRegex(ValueError, "invalid-utf8"):
            mod.parse_json_bounded(b'{"s": "\xff"}')
        # RecursionError defense-in-depth
        with mock.patch.object(mod.json, "loads", side_effect=RecursionError("deep")):
            with self.assertRaisesRegex(ValueError, "json-depth-exceeded"):
                mod.parse_json_bounded("{}")

    def test_publish_once_atomic_0600_no_overwrite_and_cleanup(self):
        dst = self.dir / "out.json"
        mod.publish_once(dst, {"ok": True})
        self.assertEqual(json.loads(dst.read_text(encoding="utf-8")), {"ok": True})
        st = os.lstat(dst)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(st.st_nlink, 1)
        self.assertEqual(list(self.dir.glob(".ade-shadow-*")), [])

        # Existing destination must never be replaced.
        with self.assertRaises(FileExistsError):
            mod.publish_once(dst, {"ok": False})
        self.assertEqual(json.loads(dst.read_text(encoding="utf-8")), {"ok": True})
        self.assertEqual(list(self.dir.glob(".ade-shadow-*")), [])

        # Non-finite values rejected before writing.
        nan_dst = self.dir / "nan.json"
        with self.assertRaises(ValueError):
            mod.publish_once(nan_dst, {"x": float("nan")})
        self.assertFalse(nan_dst.exists())

    def test_atomic_write_bytes_replace_and_guards(self):
        dst = self.dir / "rep.json"
        mod._atomic_write_bytes(dst, b'{"v":1}', replace=True)
        mod._atomic_write_bytes(dst, b'{"v":2}', replace=True)
        self.assertEqual(dst.read_bytes(), b'{"v":2}')
        self.assertEqual(stat.S_IMODE(os.lstat(dst).st_mode), 0o600)
        self.assertEqual(list(self.dir.glob(".ade-shadow-*")), [])

        # Symlink destination refused on replace
        target = self.dir / "target.json"
        target.write_bytes(b"keep")
        sym = self.dir / "sym.json"
        sym.symlink_to(target)
        with self.assertRaisesRegex(ValueError, "not-regular-file"):
            mod._atomic_write_bytes(sym, b"bad", replace=True)
        self.assertEqual(target.read_bytes(), b"keep")

        # Hardlink destination refused on replace
        hl = self.dir / "hl.json"
        os.link(target, hl)
        with self.assertRaisesRegex(ValueError, "hardlink-refused"):
            mod._atomic_write_bytes(hl, b"bad", replace=True)

        # Oversized record in publish_once is a silent no-op (existing contract).
        oversized = self.dir / "huge.json"
        mod.publish_once(oversized, {"pad": "a" * (mod.evidence.MAX_INPUT + 10)})
        self.assertFalse(oversized.exists())

    def test_path_and_home_limits(self):
        self.assertEqual(mod.MAX_HOME_LEN, 4096)
        env = mod._scrubbed_git_env({
            "PATH": "relative/dir:/usr/bin:/bin",
            "HOME": "/" + "a" * (mod.MAX_HOME_LEN + 1),
            "ADE_SHADOW_IDENTITY": "/tmp/x",
            "GIT_DIR": "/tmp/evil",
            "PYTHONPATH": "/tmp/evil",
            _join("API_", "TOK", "EN"): _join("sec", "ret"),
        })
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertNotIn("HOME", env)
        self.assertNotIn("ADE_SHADOW_IDENTITY", env)
        self.assertNotIn("GIT_DIR", env)
        self.assertNotIn("PYTHONPATH", env)
        self.assertNotIn(_join("API_", "TOK", "EN"), env)
        self.assertEqual(env["GIT_OPTIONAL_LOCKS"], "0")
        self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")


class SubprocessGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_run_bounded_arg_and_timeout_validation(self):
        for bad_argv in ([], ["git", "ok\x00bad"], [123], "git status"):
            with self.subTest(bad_argv=bad_argv):
                with self.assertRaisesRegex(ValueError, "invalid-argv"):
                    mod._run_bounded(bad_argv, cwd=self.dir)
        for bad_to in (0, -1, True, float("nan"), float("inf"), 999.0):
            with self.subTest(bad_to=bad_to):
                with self.assertRaisesRegex(ValueError, "invalid-timeout"):
                    mod._run_bounded(["true"], cwd=self.dir, timeout=bad_to)
        sym_dir = self.dir / "symdir"
        sym_dir.symlink_to(self.dir)
        with self.assertRaisesRegex(ValueError, "invalid-cwd"):
            mod._run_bounded(["true"], cwd=sym_dir)

    def test_run_bounded_errors_replace_and_sanitizes_stderr(self):
        secret = _join("SeC", "ret", "Err", "98765")
        py_code = (
            "import sys; sys.stderr.buffer.write("
            + repr(b"bad=\xff\xfe " + _join("Author", "ization: ", "Bea", "rer ", secret).encode("utf-8"))
            + "); sys.exit(3)"
        )
        with self.assertRaises(subprocess.CalledProcessError) as ctx:
            mod._run_bounded([sys.executable, "-c", py_code], cwd=self.dir, timeout=5.0)
        self.assertNotIn(secret, ctx.exception.stderr)
        self.assertIn("[REDACTED]", ctx.exception.stderr)
        self.assertIn("\ufffd", ctx.exception.stderr)

    def test_run_bounded_timeout_reaps_process_group(self):
        pid_file = self.dir / "grandchild.pid"
        py_code = (
            "import subprocess, sys, time; "
            f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
            "time.sleep(30)"
        )
        secret = _join("Tok", "En", "To", "Kill99")
        bearer_line = _join("Bea", "rer ", secret, "\n")
        wrapper = (
            "import sys; "
            f"sys.stderr.write({bearer_line!r}); sys.stderr.flush(); "
            + py_code
        )
        with self.assertRaises(subprocess.TimeoutExpired) as ctx:
            mod._run_bounded([sys.executable, "-c", wrapper], cwd=self.dir, timeout=0.6)
        self.assertNotIn(secret, ctx.exception.stderr)
        self.assertIn("[REDACTED]", ctx.exception.stderr)
        if pid_file.exists():
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            time.sleep(0.15)
            alive = True
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                alive = False
            self.assertFalse(alive, f"grandchild {gc_pid} survived timeout killpg")

    def test_kill_process_group_checks_pgid_equals_pid(self):
        fake = mock.Mock()
        fake.pid = 424242
        fake.poll.return_value = None
        with mock.patch.object(mod.os, "getpgid", return_value=999999), \
             mock.patch.object(mod.os, "killpg") as killpg_mock:
            mod._kill_process_group(fake)
        killpg_mock.assert_not_called()
        fake.kill.assert_called_once()
        fake.wait.assert_called_once()

    def test_run_bounded_enforces_stdout_cap(self):
        with self.assertRaisesRegex(ValueError, "command-output-limit"):
            mod._run_bounded(
                [sys.executable, "-c", "import sys; sys.stdout.write('x' * 10000)"],
                cwd=self.dir,
                timeout=5.0,
                max_stdout=128,
            )

    def test_checked_head_rejects_non_sha_output(self):
        with mock.patch.object(mod, "_run_bounded", return_value="not-a-sha\n"):
            with self.assertRaisesRegex(ValueError, "invalid-head-sha"):
                mod.checked_head(self.dir)

    def test_terminal_and_configure_guards(self):
        self.assertIsNone(mod.terminal("not-a-dict"))
        self.assertIsNone(mod.terminal({"setup": "weird", "teardown": "passed"}))
        cfg = mock.Mock()
        with mock.patch.dict(os.environ, {
            "ADE_SHADOW_IDENTITY": "relative/id.json",
            "ADE_SHADOW_OUTCOME": str(self.dir / "out.json"),
        }, clear=False), mock.patch.object(mod, "full_invocation", return_value=True):
            mod.pytest_configure(cfg)
        cfg.pluginmanager.register.assert_not_called()

        session = mock.Mock()
        session.exitstatus = True
        collector = mod.Collector({"tested_sha": "1" * 40}, self.dir / "bool.json")
        gen = collector.pytest_sessionfinish(session)
        next(gen)
        with self.assertRaises(StopIteration):
            next(gen)
        self.assertFalse((self.dir / "bool.json").exists())


class DiagnosticSanitizerTests(unittest.TestCase):
    def test_leak_redaction_and_idempotency(self):
        s = _join("SeC", "ret", "Val", "987654")
        vectors = [
            ("pem_rsa", _join("-----", "BEG", "IN ", "RSA ", "PRI", "VATE KEY-----\n", "MIIE", "A" * 60, "\n-----", "EN", "D ", "RSA ", "PRI", "VATE KEY-----"), ["MIIE", "A" * 20]),
            ("pem_openssh", _join("-----", "BEG", "IN ", "OPEN", "SSH ", "PRI", "VATE KEY-----\n", "b3BlbnNzaC", "X" * 40, "\n-----", "EN", "D ", "OPEN", "SSH ", "PRI", "VATE KEY-----"), ["b3BlbnNzaC", "X" * 20]),
            ("pem_json_esc", _join('{"k":"', "-----", "BEG", "IN ", "PRI", "VATE KEY-----\\n", "MIIE", s, "\\n-----", "EN", "D ", "PRI", "VATE KEY-----", '"}'), [s]),
            ("pem_trunc_json", _join('{"k":"', "-----", "BEG", "IN ", "PRI", "VATE KEY-----\\n", "MIIE", s, '","ok":1}'), [s]),
            ("ppk_v3", _join("PuT", "TY-", "User-", "Key-", "File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\n", s, "AAAA\nPrivate-MAC: deadbeef0123456789"), [s, "deadbeef0123456789"]),
            ("ppk_json_esc", _join('{"k":"', "PuT", "TY-", "User-", "Key-", "File-2: ssh-rsa\\nEncryption: none\\nPrivate-Lines: 1\\n", s, "\\nPrivate-MAC: deadbeef0123456789", '"}'), [s, "deadbeef0123456789"]),
            ("der_b64_pkcs8_80", _join("MII", "E", "A" * 76), ["A" * 20]),
            ("der_migh", _join("MI", "GH", "B" * 76), ["B" * 20]),
            ("der_mc4c", _join("MC", "4C", "C" * 76), ["C" * 20]),
            ("uri_raw", _join("https", "://", "alice", ":", s, "@example.com/p"), ["alice", s]),
            ("uri_1x", _join("https", "%3A%2F%2F", "alice", "%3A", s, "%40example.com%2Fp"), ["alice", s]),
            ("uri_2x", _join("https", "%253A%252F%252F", "alice", "%253A", s, "%2540example.com%252Fp"), ["alice", s]),
            ("uri_bare_at_slash", _join("https", "://", s, "@/path"), [s]),
            ("bare_at_slash", _join(s, "@/path"), [s]),
            ("uri_slash_pw", _join("https", "://", "alice", ":/", "@example.com"), ["alice"]),
            ("uri_slash_pw_1x", _join("http%3A%2F%2Falice%3A%2F%40example.com"), ["alice"]),
            ("uri_spaced_red", _join("https", "://[REDACTED] ", s, "@example.com/p"), [s]),
            ("uri_spaced_dbl_red", _join("https://[REDACTED] [REDACTED] ", s, "@example.com"), [s]),
            ("uri_pct20_spaced", _join("https%3A%2F%2F[REDACTED]%20", s, "%40example.com"), [s]),
            ("bare_spaced_red", _join("[REDACTED] ", s, "@example.com"), [s]),
            ("bare_userinfo", _join("alice", ":", s, "@example.com"), ["alice", s]),
            ("bare_1x", _join("alice", "%3A", s, "%40example.com"), ["alice", s]),
            ("bare_2x", _join("alice", "%253A", s, "%2540example.com"), ["alice", s]),
            ("query_tok", _join("https://example.com/?a=1&tok", "en=", s, "&b=2"), [s]),
            ("query_1x", _join("https://example.com/?tok", "en%3D", s, "%26b%3D2"), [s]),
            ("query_2x", _join("https://example.com/?tok", "en%253D", s, "%2526b%253D2"), [s]),
            ("env_tok", _join("MY_API_TOK", "EN=", s), [s]),
            ("env_pass", _join("DB_PA", "SS=", s), [s]),
            ("yaml_pw", _join("  pass", "word: ", s), [s]),
            ("yaml_pw_dq", _join("  pass", 'word: "', s, '"'), [s]),
            ("json_tok", _join('{"tok', 'en": "', s, '"}'), [s]),
            ("json_pw", _join('{"pass', 'word": "', s, '"}'), [s]),
            ("json_esc_kv", _join('{\\"pass', 'word\\":\\"', s, '\\"}'), [s]),
            ("json_esc_sp", _join('{\\"access_tok', 'en\\": \\"', s, '\\"}'), [s]),
            ("digest_hdr", _join("Author", "ization: ", "Dig", 'est username="bob", realm="r", nonce="n1", response="', s, '"'), ["bob", s]),
            ("digest_standalone", _join("Dig", 'est username="bob", nonce="n1", response="', s, '"'), ["bob", s]),
            ("dbl_bracket_digest", _join("Dig", 'est [[REDACTED]] username="bob", response="', s, '"'), ["bob", s]),
            ("auth_digest_dbl", _join("Author", "ization: ", "Dig", 'est [[REDACTED]] response="', s, '"'), [s]),
            ("bearer_hdr", _join("Author", "ization: ", "Bea", "rer ", s), [s]),
            ("token_hdr", _join("Author", "ization: ", "To", "ken ", s), [s]),
            ("basic_hdr", _join("Author", "ization: ", "Ba", "sic ", s), [s]),
            ("bearer_standalone", _join("Bea", "rer ", s), [s]),
            ("nocolon_apikey", _join("X-API-", "Key ", s), [s]),
            ("nocolon_auth", _join("Author", "ization ", "Bea", "rer ", s), [s]),
            ("cli_u", _join("cu", "rl ", "-", "u ", "ali", "ce", ":", s, " https://example.com"), ["alice", s]),
            ("cli_u_nocolon", _join("cu", "rl ", "-", "u ", s, " https://example.com"), [s]),
            ("cli_bearer_dbl_1", _join("cu", "rl ", "--bea", 'rer="[[REDACTED]] ', s, '"'), [s]),
            ("cli_bearer_dbl_2", _join("cu", "rl ", "-H ", '"Author', "ization: ", "Bea", "rer [[REDACTED]] ", s, '"'), [s]),
            ("cli_bearer_dbl_3", _join("cu", "rl ", "--bea", 'rer ""', s, '""'), [s]),
            ("cli_bearer_tok", _join("cu", "rl ", "--bea", "rer-tok", "en=[[REDACTED]] ", s), [s]),
            ("cli_oauth2", _join("cu", "rl ", "--oa", "uth2-bea", "rer [[REDACTED]] ", s), [s]),
            ("cli_hdr_sq", _join("cu", "rl ", "-H ", "'Author", "ization: ", "Bea", "rer [[REDACTED]] ", s, "'"), [s]),
            ("cli_hdr_nocolon_sq", _join("cu", "rl ", "-H ", "'X-API-", "Key [[REDACTED]] ", s, "'"), [s]),
            ("tail_tok_sp_red", _join("tok", "en= [REDACTED] ", s), [s]),
            ("tail_dbl_slash_red", _join("// [REDACTED] ", s), [s]),
            ("tail_tok_sl_red", _join("tok", "en=//[REDACTED] ", s), [s]),
            ("tail_tok_sl_dbl_red", _join("tok", "en=// [REDACTED] [REDACTED] ", s), [s]),
            ("tail_bearer_dbl_br", _join("Bea", "rer [[REDACTED]] ", s), [s]),
            ("tail_bearer_red", _join("Bea", "rer [REDACTED] ", s), [s]),
            ("discord_v10", _join("https://dis", "cord.com/api/v10/web", "hooks/1234567890/", s), [s]),
            ("discord_v9", _join("https://dis", "cord.com/api/v9/web", "hooks/1234567890/", s), [s]),
            ("discord_unver", _join("https://dis", "cord.com/api/web", "hooks/1234567890/", s), [s]),
            ("discord_pct2f", _join("https://dis", "cord.com%2Fapi%2Fv10%2Fweb", "hooks%2F12345%2F", s), [s]),
            ("discord_canary", _join("https://canary.dis", "cordapp.com/api/v9/web", "hooks/12345/", s), [s]),
            ("slack_12", _join("https://hooks.sla", "ck.com/ser", "vices/T00000000/B00000000/", "AbCd1234EfGh"), ["AbCd1234EfGh"]),
            ("slack_24", _join("https://hooks.sla", "ck.com/ser", "vices/T12345678/B12345678/", "A" * 12 + "B" * 12), ["A" * 12 + "B" * 12]),
            ("tok_b64_eq", _join("tok", "en= [REDACTED] ", s, "=="), [s]),
            ("ghp_tok", _join("gh", "p_", "a" * 36), ["a" * 20]),
            ("glpat_tok", _join("gl", "pat-", "x" * 22), ["x" * 20]),
            ("gh_pat_tok", _join("git", "hub_", "pat_", "y" * 24), ["y" * 20]),
            ("aws_key", _join("AK", "IA", "IOSF", "ODNN7", "EXAMP", "LE"), [_join("IOSF", "ODNN7", "EXAMP", "LE")]),
            ("sk_ant", _join("sk", "-ant-", "a" * 24), ["a" * 20]),
            ("xoxb_tok", _join("xo", "xb-", "1234567890", "-", "1234567890", "-", "abcd"), [_join("1234567890", "-", "1234567890", "-", "abcd")]),
            ("jwt_raw", _join("ey", "JhbGciOi", "JIUzI1NiJ9", ".", "ey", "JzdWIiOiIx", "MjM0NTY3ODkwIn0", ".", "SflKxwRJSMe", "KKF2QT4fwpMe"), [_join("SflKxwRJSMe", "KKF2QT4fwpMe")]),
            ("der_keyeq_79", _join("key=", "MII", "E", "A" * 75), ["A" * 20]),
            ("der_keyeq_80", _join("key=", "MII", "E", "A" * 76), ["A" * 20]),
            ("der_keyeq_100", _join("key=", "MII", "E", "A" * 96), ["A" * 20]),
            ("der_keyeq_pad", _join("key=", "MII", "E", "A" * 74, "=="), ["A" * 20]),
            ("der_keyeq_migf", _join("key=", "MI", "Gf", "B" * 76), ["B" * 20]),
            ("ghp_keyeq", _join("key=", "gh", "p_", "a" * 36), ["a" * 20]),
            ("aws_keyeq", _join("key=", "AK", "IA", "IOSF", "ODNN7", "EXAMP", "LE"), [_join("IOSF", "ODNN7", "EXAMP", "LE")]),
            ("cli_u_quoted_dq", _join("cu", "rl ", "-", 'u "ali', "ce:", s, '" https://example.com'), ["alice", s]),
            ("cli_u_quoted_sq", _join("cu", "rl ", "-", "u 'ali", "ce:", s, "' https://example.com"), ["alice", s]),
            ("cli_u_quoted_val", _join("cu", "rl ", "-", "u ali", 'ce:"', s, '" https://example.com'), ["alice", s]),
            ("cli_u_nospace_dq", _join("cu", "rl ", "-", 'u"ali', "ce:", s, '" https://example.com'), ["alice", s]),
            ("cli_user_eq_dq", _join("cu", "rl ", "--us", 'er="ali', "ce:", s, '" "https://example.com/p"'), ["alice", s]),
            ("cli_u_red_secret_q", _join("cu", "rl ", "-", 'u [REDACTED] "', s, '"'), [s]),
            ("sop_bare_sl2", _join("ali", "ce://", "@example.com"), ["alice"]),
            ("sop_bare_sl3", _join("ali", "ce:///", "@example.com"), ["alice"]),
            ("sop_bare_pct2f2", _join("ali", "ce:%2f%2f", "@example.com"), ["alice"]),
            ("sop_bare_s_sl2", _join("ali", "ce:", s, "//@example.com"), ["alice", s]),
            ("sop_bare_a_sl2_s", _join("ali", "ce:a//", s, "@example.com"), ["alice", s]),
            ("sop_bare_sl_end", _join("ali", "ce:/@"), ["alice"]),
            ("sop_bare_sp_sl_sp", _join("ali", "ce: / @example.com"), ["alice"]),
            ("sop_bare_sl2_s", _join("ali", "ce://", s, "@example.com"), ["alice", s]),
            ("sop_bare_sl3_s", _join("ali", "ce:///", s, "@example.com"), ["alice", s]),
            ("sop_https_sl3_s", _join("https", ":///", s, "@example.com"), [s]),
            ("at_sl_bare_uri", _join("https", "://@/", s), [s]),
            ("at_sl_bare_uri_u", _join("https", "://ali", "ce@/", s), ["alice", s]),
            ("at_sl_bare_uri_red", _join("https", "://[REDACTED]@/", s), [s]),
            ("at_sl_bare_pct_uri", _join("https", "%3a%2f%2f%40%2f", s), [s]),
            ("at_sl_bare_pct2_uri", _join("https", "%253a%252f%252f%2540%252f", s), [s]),
            ("at_sl_bare_raw", _join("@/", s), [s]),
            ("at_sl_bare_raw_u", _join("ali", "ce@/", s), ["alice", s]),
            ("at_sl_bare_raw_red", _join("[REDACTED]@/", s), [s]),
            ("at_sl_bare_raw_pct", _join("%40%2f", s), [s]),
            ("tok_eq_lbrack", _join("tok", "en=[", s), [s]),
            ("eq_dbl_open", _join("tok", "en=[[", s), [s]),
            ("colon_dbl_open_sp", _join("tok", "en: [[", s), [s]),
            ("colon_dbl_open_nosp", _join("tok", "en:[[", s), [s]),
            ("trail_q_brack", _join("tok", "en=[", s, "]"), [s]),
            ("trail_q_brack_dbl", _join("tok", "en=[", s, "]]"), [s]),
            ("trail_q_brack_q", _join("tok", 'en=["', s, '"]'), [s]),
            ("hdr_nocolon_lbrack", _join("X-API-", "Key [", s, "]"), [s]),
            ("scheme_lbrack", _join("Bea", "rer [", s, "]"), [s]),
            ("red_at_bare_tok", _join("[REDACTED]@", s), [s]),
            ("red_at_dbl_br", _join("[[REDACTED]]@", s), [s]),
            ("red_at_sp_tok", _join("[REDACTED] @", s), [s]),
            ("red_pct40_tok", _join("[REDACTED]%40", s), [s]),
            ("https_red_at_tok", _join("https", "://[REDACTED]@", s, "/p"), [s]),
            ("https_red_at_sp_tok", _join("https", "://[REDACTED]@ ", s), [s]),
            ("https_sp_at_lead", _join("https", ":// ", s, "@example.com"), [s]),
            ("https_sp_at_trail", _join("https", "://", s, " @example.com"), [s]),
            ("https_sp_at_both", _join("https", ":// ", s, " @example.com"), [s]),
            ("https_sp_at_after", _join("https", "://ali", "ce:", s, "@ example.com"), ["alice", s]),
            ("https_sp_at_pct20", _join("https", "://", s, "@%20example.com"), [s]),
            ("https_sp_u_s_at", _join("https", "://ali", "ce ", s, "@example.com"), ["alice", s]),
            ("https_at_s_bare", _join("https", "://@", s), [s]),
            ("https_at_s_at_h", _join("https", "://@", s, "@example.com"), [s]),
            ("https_at_sp_s_at_h", _join("https", "://@ ", s, "@example.com"), [s]),
            ("ovh_app_hdr", _join("X-Ovh-", "Applicat", "ion: ", s), [s]),
            ("ovh_con_hdr", _join("X-Ovh-", "Consum", "er: ", s), [s]),
            ("ovh_sig_hdr", _join("X-Ovh-", "Signat", "ure: ", s), [s]),
            ("ovh_app_nocolon", _join("X-Ovh-", "Applicat", "ion ", s), [s]),
            ("ovh_con_nocolon", _join("X-Ovh-", "Consum", "er ", s), [s]),
            ("ovh_sig_nocolon", _join("X-Ovh-", "Signat", "ure ", s), [s]),
            ("ovh_app_key_hdr", _join("X-Ovh-", "App-", "Key: ", s), [s]),
            ("ovh_app_sec_hdr", _join("X-Ovh-", "App-", "Sec", "ret: ", s), [s]),
            ("ovh_env_app", _join("OVH_", "APPLICAT", "ION_", "KEY=", s), [s]),
            ("ovh_env_sec", _join("OVH_", "APPLICAT", "ION_", "SEC", "RET=", s), [s]),
            ("ovh_env_con", _join("OVH_", "CONSUM", "ER_", "KEY=", s), [s]),
            ("ovh_json", _join('{"X-Ovh-', "Applicat", 'ion":"', s, '"}'), [s]),
            ("slack_gov", _join("https://hooks.sla", "ck-gov.com/ser", "vices/T12345678/B12345678/", "AbCd1234EfGh"), ["AbCd1234EfGh"]),
            ("eq_dbl_sl_red_sl_sp", _join("tok", "en=//[REDACTED]// [REDACTED]"), []),
            ("eq_dbl_sl_red_ok", _join("tok", "en=//[REDACTED] [REDACTED] ", s, " ok"), [s]),
            ("url_cred_dot_sp", _join("https", "://ali", "ce:", s, "@host.example done"), ["alice", s]),
            ("prose_tok_s", _join("rate limit tok", "en ", s, " reset"), [s]),
            ("export_pw_sq", _join("export DB_PA", "SSWORD='", s, "'"), [s]),
            ("export_pw_dq", _join("export DB_PA", 'SSWORD="', s, '"'), [s]),
            ("export_tok_sq", _join("export API_TOK", "EN='", s, "'"), [s]),
            ("env_pw_dq", _join("DB_PA", 'SSWORD="', s, '"'), [s]),
            ("env_pw_multi_eq", _join("export DB_PA", 'SSWORD="', s, '" && export API_TOK', "EN='", s, "2'"), [s]),
            ("env_pw_space_dq", _join("export DB_PA", 'SSWORD="a ', s, ' b"'), [s]),
            ("env_pw_esc_dq", _join("export DB_PA", 'SSWORD="a\\"', s, '"'), [s]),
            ("json_inner_sq_pw", _join('{"msg": "DB_PA', "SSWORD='", s, "'\"}"), [s]),
            ("age_41", _join("AG", "E-SEC", "RET-K", "EY-1", "Q" * 29), ["Q" * 20]),
            ("age_59", _join("AG", "E-SEC", "RET-K", "EY-1", "Q" * 58), ["Q" * 20]),
            ("discord_rel_v9", _join("/api/v9/web", "hooks/123456789012/", s), [s]),
            ("discord_rel_pct", _join("%2fapi%2fv9%2fweb", "hooks%2f123456789012%2f", s), [s]),
            ("ppk_hdrless_priv_r", _join("Pri", "vate-Lines: 1\\rAAAA", s, "\\rPri", "vate-Body"), [s]),
            ("ppk_hdrless_priv_noend", _join("Pri", "vate-Lines: 1\\rAAAA", s), [s]),
            ("ppk_hdrless_pub", _join("Pub", "lic-Lines: 1\\nAAAA", s, "\\nPri", "vate-Lines: 1\\nAAAA", s, "\\nbadtail"), [s]),
            ("ppk_hdrless_mac", _join("AAAA", s, "\\rPri", "vate-MAC: deadbeef01234567"), [s, "deadbeef01234567"]),
            ("ppk_hdrless_priv_mac", _join("Pri", "vate-Lines: 1\\nAAAA", s, "\\nPri", "vate-MAC: deadbeef01234567"), [s, "deadbeef01234567"]),
            ("ppk_hdr_r_only_json", _join('{"k":"', "PuT", "TY-", "User-", "Key-", "File-3: ssh-ed25519\\rEncryption: none\\rPri", "vate-Lines: 1\\rAAAA", s, '","ok":1}'), [s]),
            ("dbl_sl_eq_red_sp", _join("//= [REDACTED] ", s), [s]),
            ("dbl_sl_eq_red", _join("//=[REDACTED] ", s), [s]),
            ("dbl_sl_sp_eq_red", _join("// = [REDACTED] ", s), [s]),
            ("red_smug_sl_tok", _join("tok", "en=[REDACTED] / ", s), [s]),
            ("red_smug_sl_bearer", _join("Bea", "rer [REDACTED] / ", s), [s]),
            ("red_smug_sl_lead", _join("tok", "en=/[REDACTED] ", s), [s]),
            ("red_smug_sl_lead_sp", _join("tok", "en=/ [REDACTED] ", s), [s]),
            ("red_smug_sl_chain", _join("tok", "en=//[REDACTED] / ", s), [s]),
            ("red_smug_sl_dbl_red", _join("tok", "en=[REDACTED]/ [REDACTED] ", s), [s]),
            ("red_smug_sl_bearer_ns", _join("Bea", "rer [REDACTED]/ ", s), [s]),
            ("red_smug_sl_pct2f2", _join("tok", "en=%2f%2f[REDACTED] ", s), [s]),
            ("red_smug_sl_pct252f2", _join("tok", "en=%252f%252f[REDACTED] ", s), [s]),
            ("slash_only_pw_colon_sp", _join("user:/ ", s, "@example.com"), [s]),
            ("slash_only_pw_colon_sp2", _join("user: / ", s, "@example.com"), [s]),
            ("cli_u_red_brack_sec", _join("cu", "rl -", "u [REDACTED] [", s, "]"), [s]),
            ("cli_u_red_paren_sec", _join("cu", "rl -", "u [REDACTED] (", s, ")"), [s]),
        ]
        for name, inp, secrets in vectors:
            with self.subTest(vector=name):
                out = mod.sanitize_diagnostic(inp)
                for secret in secrets:
                    self.assertNotIn(secret, out)
                self.assertEqual(mod.sanitize_diagnostic(out), out)

    def test_ansi_c1_iso2022_bidi_and_controls_stripped(self):
        vecs = [
            "\x1b[31mred\x1b[0m",
            "\x1b[1;38;5;196mcol\x1b[m",
            "\x1b[38;2;255;0;128mtc\x1b[0m",
            "\x1b[2Jclear",
            "\x1b[?25lhide",
            "\x1b]0;title\x07ok",
            "\x1b]2;title\x1b\\ok",
            "\x1b]8;;https://example.com\x07link\x1b]8;;\x07",
            "\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\",
            "\x1bPfoo\x1b\\dcs",
            "\x1b_foo\x1b\\apc",
            "\x1b^foo\x1b\\pm",
            "\x1bXfoo\x1b\\sos",
            "\x9b31mc1csi\x9b0m",
            "\x9b?25hc1",
            "\x9d0;title\x9cc1osc",
            "\x9d0;title\x07c1oscbel",
            "\x90dcs\x9cc1dcs",
            "\x9fapc\x9cc1apc",
            "\x1b(Biso1",
            "\x1b)0iso2",
            "\x1b$Biso3\x1b(B",
            "a\u202ebidi\u202c",
            "a\x00b\x07c\x08d\x0be\x0cf\x7fg\x85h\x9c",
            "a\ud800b\udfffc",
        ]
        forbidden = ("\x1b", "\x07", "\x00", "\x08", "\x0b", "\x0c", "\x7f", "\x85", "\x90", "\x9b", "\x9c", "\x9d", "\x9f", "\u202e", "\u202c", "\ud800", "\udfff")
        for idx, vec in enumerate(vecs):
            with self.subTest(idx=idx):
                out = mod.sanitize_diagnostic(vec)
                for ch in forbidden:
                    self.assertNotIn(ch, out)
                self.assertEqual(mod.sanitize_diagnostic(out), out)

    def test_benign_inputs_preserved(self):
        benign = [
            _join("The bea", "rer tok", "en is required for this endpoint"),
            _join("Bea", "rer authentication failed"),
            _join("No tok", "en provided; please retry"),
            _join("rate limit tok", "en reset"),
            _join("rate limit tok", "en [REDACTED] reset"),
            "https://example.com/docs/path?page=2&sort=asc",
            "https://example.com/@author/article",
            "contact alice@example.com for support",
            "see https://example.com alice@example.com",
            "see https://example.com @bob",
            "email me at foo@ bar",
            "git push -u origin main",
            "python -u script.py --verbose",
            "Digest verification completed in 12ms with exit code 0",
            _join("tok", "en=[REDACTED] status=ok"),
            _join("tok", "en=[]"),
            _join("tok", "en: []"),
            _join("tok", "en=[REDACTED] []"),
            _join("https", "://[REDACTED] done"),
            _join("https", "://[REDACTED]@example.com/p"),
            _join("cu", "rl -", 'u [REDACTED] "https://example.com/p"'),
            _join("X-Ovh-", "Timestamp: 1700000000"),
            "mailto:alice@example.com",
            _join("the bea", "rer tok", "en arrived safely"),
            _join("the bea", "rer tok", "en [REDACTED] safely"),
            _join("DB_PA", 'SSWORD=""'),
            _join("DB_PA", "SSWORD=''"),
            _join("DB_PA", 'SSWORD="[REDACTED]"'),
            _join("DB_PA", "SSWORD='[REDACTED]'"),
            _join('{"msg": "tok', 'en=", "next": "ok"}'),
            _join('{"msg": "tok', 'en="}'),
            _join("cu", "rl -", 'd "pass', 'word=" "https://example.com"'),
            "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
            "see https://example.com/ alice@example.com",
        ]
        for text in benign:
            with self.subTest(text=text):
                self.assertEqual(mod.sanitize_diagnostic(text), text)

    def test_idempotent_redacted_trailing_delimiters(self):
        s = _join("SeC", "ret", "Val", "987654")
        cases = [
            (_join("cu", "rl -", "u ali", "ce:", s, ' "https://example.com/p"'), ' "https://example.com/p"'),
            (_join("cu", "rl -", 'H "Author', "ization: ", "Bea", "rer ", s, '" "https://example.com/p"'), '" "https://example.com/p"'),
            (_join("cu", "rl -", "u ali", "ce:", s, " (https://example.com/p)"), " (https://example.com/p)"),
            (_join("cu", "rl -", "u ali", "ce:", s, ' ("https://example.com/p")'), ' ("https://example.com/p")'),
            (_join("cu", "rl -", "u ali", "ce:", s, " ()"), " ()"),
            (_join("cu", "rl -", "u ali", "ce:", s, " [https://example.com/p]"), " [https://example.com/p]"),
            (_join("cu", "rl -", "u ali", "ce:", s, ' ["https://example.com/p"]'), ' ["https://example.com/p"]'),
            (_join("https", "://ali", "ce:", s, "@host.example done"), "@host.example done"),
            (_join("tok", "en=//[REDACTED] [REDACTED] ", s, " ok"), " ok"),
            (_join("tok", "en=[REDACTED] / status=ok"), " status=ok"),
            (_join("tok", "en=/ status=ok"), " status=ok"),
            (_join("export DB_PA", "SSWORD='", s, "'"), "='[REDACTED]'"),
            (_join("export DB_PA", 'SSWORD="', s, '"'), '="[REDACTED]"'),
            (_join("export API_TOK", "EN='", s, "'"), "='[REDACTED]'"),
        ]
        for inp, tail in cases:
            with self.subTest(inp=inp):
                out = mod.sanitize_diagnostic(inp)
                self.assertNotIn(s, out)
                self.assertTrue(out.endswith(tail), f"{out!r} did not preserve {tail!r}")
                self.assertEqual(mod.sanitize_diagnostic(out), out)

    def test_test_file_python310_ast_parse(self):
        ast.parse(Path(__file__).read_text(encoding="utf-8"), feature_version=(3, 10))

    def test_linear_time_probes(self):
        probes = {
            "lbracket": lambda n: "[" * n,
            "nested_red": lambda n: "[" * (n // 2) + "REDACTED" + "]" * (n // 2),
            "bearer_br": lambda n: _join("Bea", "rer ") + "[" * n,
            "tok_br": lambda n: _join("tok", "en=") + "[" * n,
            "colon_dbl_open": lambda n: _join("tok", "en:") + "[" * n,
            "eq_dbl_open": lambda n: _join("tok", "en=") + "[" * n,
            "pct_mixed": lambda n: "https://" + "%252f%2540" * (n // 10) + "example.com",
            "https_ats_sp": lambda n: "https://" + "@ " * (n // 2) + "example.com",
            "enc2_https_rep": lambda n: "https://%253a%2540" * (n // 18),
            "empty_br_rep": lambda n: _join("tok", "en=[] ") * (n // 9),
            "quoted_eq_spam": lambda n: _join("tok", 'en="') * (n // 7),
            "quoted_eq_empty": lambda n: _join("tok", "en='' ") * (n // 9),
            "quoted_eq_val": lambda n: _join("tok", "en='x' ") * (n // 10),
            "quoted_eq_unclosed": lambda n: _join("tok", 'en="') + "a" * n,
            "slash_smug_spam": lambda n: _join("tok", "en=") + "/ " * (n // 2),
            "discord_rel_spam": lambda n: _join("/api/v9/web", "hooks/") * (n // 17),
            "ppk_mac_a_spam": lambda n: "A" * n + _join("Pri", "vate-MAC: deadbeef"),
            "at_spam": lambda n: "@" * n,
            "pct40_spam": lambda n: "%40" * (n // 3),
            "pct2540_spam": lambda n: "%2540" * (n // 5),
            "a_at": lambda n: "a" * n + "@b",
            "begin_spam": lambda n: _join("-----", "BEG", "IN x\n") * (n // 13),
            "quoted_spam": lambda n: '\\"' * (n // 2),
            "plain": lambda n: "hello world " * (n // 12),
            "red_spam": lambda n: "[REDACTED] " * (n // 11),
            "hdr_spam": lambda n: _join("Author", "ization: ") * (n // 15),
        }
        for name, gen in probes.items():
            s = gen(50_000)
            t0 = time.perf_counter()
            out = mod.sanitize_diagnostic(s)
            dt = time.perf_counter() - t0
            self.assertLess(dt, 0.25, f"{name} took {dt:.4f}s at 50k")
            self.assertEqual(mod.sanitize_diagnostic(out), out)


if __name__ == "__main__":
    unittest.main()
