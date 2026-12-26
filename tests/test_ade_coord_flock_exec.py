"""Tests for hardened bin/ade_coord_flock_exec.py."""
from __future__ import annotations

import errno
import fcntl
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "bin" / "ade_coord_flock_exec.py"


def _join(*parts: str) -> str:
    return "".join(parts)


def _load_module():
    spec = importlib.util.spec_from_file_location("ade_coord_flock_exec_mod", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class FlockContractAndValidationTests(unittest.TestCase):
    def _run(self, args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )

    def test_acquires_lock_writes_pid_and_execs_with_inherited_fd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            probe = (
                "import fcntl, os, sys; "
                "lock = sys.argv[1]; "
                "fd = os.open(lock, os.O_RDONLY); "
                "locked = False\n"
                "try:\n"
                "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
                "except BlockingIOError:\n"
                "    locked = True\n"
                "os.close(fd)\n"
                "print(f'pid={os.getpid()} locked={locked}')"
            )
            lock_path = state / "daemon.lock"
            res = self._run(["--state-dir", str(state), "--", sys.executable, "-c", probe, str(lock_path)])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("locked=True", res.stdout)
            self.assertEqual(stat.S_IMODE(os.lstat(state).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(lock_path).st_mode), 0o600)
            pid_text = lock_path.read_text(encoding="ascii").strip()
            self.assertIn(f"pid={pid_text}", res.stdout)

    def test_concurrent_lock_holder_exits_75(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            p1 = subprocess.Popen(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--state-dir",
                    str(state),
                    "--",
                    sys.executable,
                    "-c",
                    "import sys, time; sys.stdout.write('ready\\n'); sys.stdout.flush(); time.sleep(10)",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert p1.stdout is not None
                self.assertEqual(p1.stdout.readline().strip(), "ready")
                p2 = self._run(["--state-dir", str(state), "--", sys.executable, "-c", "print('bad')"])
                self.assertEqual(p2.returncode, 75)
                self.assertEqual(p2.stdout, "")
            finally:
                p1.terminate()
                p1.wait(timeout=5)
                if p1.stdout:
                    p1.stdout.close()
                if p1.stderr:
                    p1.stderr.close()

    def test_rejects_symlink_state_dir_and_dangling_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "real"
            real_dir.mkdir(mode=0o700)
            link_dir = Path(tmp) / "link"
            os.symlink(real_dir, link_dir)
            r1 = self._run(["--state-dir", str(link_dir), "--", sys.executable, "-c", "pass"])
            self.assertEqual(r1.returncode, 2)
            self.assertIn("state_dir untrusted", r1.stderr)

            dangling = Path(tmp) / "dangling"
            os.symlink(Path(tmp) / "missing_target", dangling)
            r2 = self._run(["--state-dir", str(dangling), "--", sys.executable, "-c", "pass"])
            self.assertEqual(r2.returncode, 2)
            self.assertIn("state_dir untrusted", r2.stderr)

    def test_rejects_file_state_dir_root_and_dotdot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg = Path(tmp) / "notadir"
            reg.write_text("x", encoding="utf-8")
            r1 = self._run(["--state-dir", str(reg), "--", sys.executable, "-c", "pass"])
            self.assertEqual(r1.returncode, 2)
            self.assertIn("state_dir untrusted", r1.stderr)

            r2 = self._run(["--state-dir", "/", "--", sys.executable, "-c", "pass"])
            self.assertEqual(r2.returncode, 2)
            self.assertIn("state_dir untrusted", r2.stderr)

            dotdot = str(Path(tmp) / "a" / ".." / "b")
            r3 = self._run(["--state-dir", dotdot, "--", sys.executable, "-c", "pass"])
            self.assertEqual(r3.returncode, 2)
            self.assertIn("state_dir untrusted", r3.stderr)

    def test_rejects_symlink_fifo_dir_and_hardlinked_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir(mode=0o700)
            lock = state / "daemon.lock"
            target = Path(tmp) / "victim"
            target.write_text("keep", encoding="utf-8")

            # Symlink lockfile
            os.symlink(target, lock)
            r1 = self._run(["--state-dir", str(state), "--", sys.executable, "-c", "pass"])
            self.assertEqual(r1.returncode, 2)
            self.assertIn("lockfile untrusted", r1.stderr)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")
            lock.unlink()

            # FIFO lockfile (O_NONBLOCK must prevent hanging)
            os.mkfifo(lock, 0o600)
            r2 = self._run(["--state-dir", str(state), "--", sys.executable, "-c", "pass"])
            self.assertEqual(r2.returncode, 2)
            self.assertIn("lockfile untrusted", r2.stderr)
            lock.unlink()

            # Directory lockfile
            lock.mkdir(mode=0o700)
            r3 = self._run(["--state-dir", str(state), "--", sys.executable, "-c", "pass"])
            self.assertEqual(r3.returncode, 2)
            self.assertIn("lockfile untrusted", r3.stderr)
            lock.rmdir()

            # Hardlinked lockfile (st_nlink > 1)
            os.link(target, lock)
            r4 = self._run(["--state-dir", str(state), "--", sys.executable, "-c", "pass"])
            self.assertEqual(r4.returncode, 2)
            self.assertIn("lockfile untrusted", r4.stderr)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_rejects_empty_relative_nul_control_and_long_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            r_empty = self._run(["--state-dir", str(state)])
            self.assertEqual(r_empty.returncode, 2)
            self.assertIn("absolute command path required", r_empty.stderr)

            r_dd = self._run(["--state-dir", str(state), "--"])
            self.assertEqual(r_dd.returncode, 2)

            r_rel = self._run(["--state-dir", str(state), "--", "relative/bin"])
            self.assertEqual(r_rel.returncode, 2)

            r_rel_state = self._run(["--state-dir", "relative/state", "--", sys.executable, "-c", "pass"])
            self.assertEqual(r_rel_state.returncode, 2)
            self.assertIn("absolute state_dir required", r_rel_state.stderr)

            with mock.patch.object(sys, "stderr", new_callable=lambda: _CaptureStream()) as buf:
                rc_nul = MOD.main(["--state-dir", str(state), "--", sys.executable, "a\x00b"])
                self.assertEqual(rc_nul, 2)
                self.assertIn("invalid command argument", buf.getvalue())

            with mock.patch.object(sys, "stderr", new_callable=lambda: _CaptureStream()) as buf:
                rc_ctrl = MOD.main(["--state-dir", str(state) + "\x1b[31m", "--", sys.executable])
                self.assertEqual(rc_ctrl, 2)
                self.assertNotIn("\x1b", buf.getvalue())

            with mock.patch.object(sys, "stderr", new_callable=lambda: _CaptureStream()) as buf:
                rc_cmd_ctrl = MOD.main(["--state-dir", str(state), "--", sys.executable + "\n"])
                self.assertEqual(rc_cmd_ctrl, 2)
                self.assertIn("absolute command path required", buf.getvalue())

            long_home = _join("/", "a" * (MOD.MAX_HOME_LEN + 10))
            env = {k: v for k, v in os.environ.items() if k != "HOME"}
            env["HOME"] = long_home
            r_home = self._run(["--state-dir", str(state), "--", sys.executable, "-c", "pass"], env=env)
            self.assertEqual(r_home.returncode, 2)
            self.assertIn("invalid HOME", r_home.stderr)

            long_path = "/" + ("x" * (MOD.MAX_PATH_LEN + 1))
            r_long = self._run(["--state-dir", long_path, "--", sys.executable, "-c", "pass"])
            self.assertEqual(r_long.returncode, 2)

    def test_validate_home_and_control_char_edge_cases(self) -> None:
        # Reject lone surrogates and Unicode Cf/Zl/Zp bidi/format chars.
        for bad in ("\x00", "\x1b", "\x1f", "\x7f", "\x85", "\ud800", "\udfff", "\u200b", "\u202e", "\u2066", "\ufeff", "\u2028", "\u2029"):
            self.assertTrue(MOD._has_control_char(f"a{bad}b"), f"missed {ord(bad):#x}")
        self.assertFalse(MOD._has_control_char("/tmp/caf\u00e9/state"))

        # Multi-byte UTF-8 HOME within char limit but exceeding MAX_HOME_LEN bytes.
        utf8_home = "/" + ("\u00e9" * (MOD.MAX_HOME_LEN // 2 + 20))
        self.assertLessEqual(len(utf8_home), MOD.MAX_HOME_LEN)
        self.assertGreater(len(utf8_home.encode("utf-8")), MOD.MAX_HOME_LEN)
        with mock.patch.dict(os.environ, {"HOME": utf8_home}):
            with mock.patch.object(sys, "stderr", new_callable=_CaptureStream) as buf:
                self.assertFalse(MOD._validate_home_env())
                self.assertIn("invalid HOME", buf.getvalue())

        # Control/bidi chars in HOME must be rejected.
        for bad_home in ("/tmp/a\nb", "/tmp/a\x1b[31mb", "/tmp/a\u202eb", "/tmp/a\u2028b", "/tmp/a\u2029b"):
            with mock.patch.dict(os.environ, {"HOME": bad_home}):
                with mock.patch.object(sys, "stderr", new_callable=_CaptureStream) as buf:
                    self.assertFalse(MOD._validate_home_env(), f"accepted {bad_home!r}")
                    self.assertIn("invalid HOME", buf.getvalue())

        # Lone surrogate HOME (e.g., via POSIX surrogateescape) must be rejected.
        with mock.patch.object(os, "environ", {"HOME": "/tmp/a\ud800b"}):
            with mock.patch.object(sys, "stderr", new_callable=_CaptureStream) as buf:
                self.assertFalse(MOD._validate_home_env())
                self.assertIn("invalid HOME", buf.getvalue())

        with mock.patch.dict(os.environ, {"HOME": "/tmp/caf\u00e9"}):
            self.assertTrue(MOD._validate_home_env())

    def test_handles_flock_timeout_oserror_and_execv_oserror_without_leaking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            secret = _join("gh", "p_", "AbCdEfGhIjKlMnOpQrStUv12")

            with mock.patch.object(fcntl, "flock", side_effect=TimeoutError(f"boom {secret}")):
                with mock.patch.object(sys, "stderr", new_callable=lambda: _CaptureStream()) as buf:
                    rc = MOD.main(["--state-dir", str(state), "--", sys.executable])
                    self.assertEqual(rc, 1)
                    self.assertNotIn(secret, buf.getvalue())
                    self.assertIn("[REDACTED]", buf.getvalue())

            with mock.patch.object(fcntl, "flock", side_effect=OSError(errno.EIO, f"io {secret}")):
                with mock.patch.object(sys, "stderr", new_callable=lambda: _CaptureStream()) as buf:
                    rc = MOD.main(["--state-dir", str(state), "--", sys.executable])
                    self.assertEqual(rc, 1)
                    self.assertNotIn(secret, buf.getvalue())

            with mock.patch.object(fcntl, "flock", side_effect=OSError(errno.EAGAIN, "busy")):
                with mock.patch.object(sys, "stderr", new_callable=lambda: _CaptureStream()):
                    rc = MOD.main(["--state-dir", str(state), "--", sys.executable])
                    self.assertEqual(rc, 75)

            bad_cmd = str(Path(tmp) / _join("no_", "to", "ken=", "s3cr3tVal99"))
            r_exec = self._run(["--state-dir", str(state), "--", bad_cmd])
            self.assertEqual(r_exec.returncode, 1)
            self.assertNotIn("s3cr3tVal99", r_exec.stderr)
            self.assertIn("exec failed", r_exec.stderr)

    def test_argparse_error_output_is_sanitized(self) -> None:
        secret = _join("sk-", "proj-", "XyZ1234567890AbCdEfGh")
        r = self._run([_join("--bad-", secret), "\x1b[31m\x9d0;evil\x07"])
        self.assertEqual(r.returncode, 2)
        self.assertNotIn(secret, r.stderr)
        self.assertNotIn("\x1b", r.stderr)
        self.assertNotIn("\x9d", r.stderr)
        self.assertNotIn("evil", r.stderr)

    def test_retry_when_lockfile_inode_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir(mode=0o700)
            dir_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            real_stat = os.stat
            calls = {"n": 0}

            def fake_stat(path, *args, **kwargs):
                res = real_stat(path, *args, **kwargs)
                if path == "daemon.lock" and kwargs.get("dir_fd") == dir_fd:
                    calls["n"] += 1
                    if calls["n"] == 1:
                        raise FileNotFoundError(errno.ENOENT, "unlinked")
                return res

            try:
                with mock.patch.object(os, "stat", side_effect=fake_stat):
                    lock_fd, rc = MOD._acquire_lock_fd(dir_fd)
                    self.assertEqual(rc, 0)
                    self.assertGreaterEqual(lock_fd, 0)
                    self.assertEqual(calls["n"], 2)
                    os.close(lock_fd)
            finally:
                os.close(dir_fd)

    def test_script_preserves_executable_bit(self) -> None:
        mode = stat.S_IMODE(os.lstat(SCRIPT).st_mode)
        self.assertTrue(mode & stat.S_IXUSR)


class _CaptureStream:
    def __init__(self) -> None:
        self._parts: list[str] = []

    def write(self, data: str) -> int:
        self._parts.append(data)
        return len(data)

    def flush(self) -> None:
        pass

    def getvalue(self) -> str:
        return "".join(self._parts)


class DiagnosticSanitizerTests(unittest.TestCase):
    def _check_idem_and_clean(self, raw: str, forbidden: list[str], expected_present: list[str] | None = None) -> str:
        once = MOD._sanitize_diag(raw)
        twice = MOD._sanitize_diag(once)
        self.assertEqual(once, twice, f"not idempotent:\n  once ={once!r}\n  twice={twice!r}")
        for f in forbidden:
            self.assertNotIn(f, once, f"leaked {f!r} in {once!r}")
        for ch in once:
            code = ord(ch)
            self.assertFalse(code < 0x20 or (0x7F <= code <= 0x9F), f"control char {code:#x} in {once!r}")
        self.assertNotIn("[[REDACTED]]", once, f"uncollapsed brackets in {once!r}")
        if expected_present:
            for exp in expected_present:
                self.assertIn(exp, once, f"missing {exp!r} in {once!r}")
        return once

    def test_strips_7bit_and_8bit_c1_ansi_iso2022_and_controls(self) -> None:
        cases = [
            (_join("\x1b", "[31;1merr\x1b[0m"), ["\x1b", "[31;1m"], ["err"]),
            (_join("\x9b", "38;2;1;2;3mval\x9b0m"), ["\x9b"], ["val"]),
            (_join("\x1b", "]8;;", "ht", "tps://", "u:p", "@ex.test\x07link\x1b]8;;\x07"), ["\x1b", "\x07", "u:p"], ["link"]),
            (_join("\x9d", "0;title", "\x9cbody"), ["\x9d", "\x9c", "title"], ["body"]),
            (_join("\x1b", "P", "dcsdata", "\x1b\\ok"), ["dcsdata", "\x1b"], ["ok"]),
            (_join("\x90", "dcs8", "\x9cok"), ["dcs8", "\x90"], ["ok"]),
            (_join("\x1b", "X", "sos7", "\x07ok"), ["sos7"], ["ok"]),
            (_join("\x98", "sos8", "\x9cok"), ["sos8"], ["ok"]),
            (_join("\x1b", "^", "pm7", "\x1b\\ok"), ["pm7"], ["ok"]),
            (_join("\x9e", "pm8", "\x9cok"), ["pm8"], ["ok"]),
            (_join("\x1b", "_", "apc7", "\x1b\\ok"), ["apc7"], ["ok"]),
            (_join("\x9f", "apc8", "\x9cok"), ["apc8"], ["ok"]),
            (_join("a", "\x1b(B", "b", "\x1b$(D", "c"), ["\x1b", "(B", "$(D"], ["abc"]),
            (_join("x", "\x00\x07\x08\x0b\x0c\x1f\x7f\x80\x85\u202e", "y"), ["\x00", "\x85", "\u202e"], ["xy"]),
            ("line1\r\nline2\tend", ["\r", "\n", "\t"], ["line1 line2 end"]),
        ]
        for raw, forb, exp in cases:
            self._check_idem_and_clean(raw, forb, exp)

    def test_redacts_pem_openssh_ppk_and_age_keys(self) -> None:
        pem_body = _join("MI", "IB", "FakeBody", "XYZ123")
        pem = _join("-----BE", "GIN RSA PRI", "VATE KEY-----\n", pem_body, "\n-----E", "ND RSA PRI", "VATE KEY-----")
        self._check_idem_and_clean(pem, [pem_body, "BE" + "GIN RSA"], ["[REDACTED]"])

        openssh_body = _join("b3Bl", "bnNzaC", "FakeKey", "999")
        openssh = _join(
            "prefix -----BE", "GIN OPEN", "SSH PRI", "VATE KEY-----\n",
            openssh_body, "\n-----E", "ND OPEN", "SSH PRI", "VATE KEY----- suffix",
        )
        self._check_idem_and_clean(openssh, [openssh_body], ["prefix [REDACTED] suffix"])

        # Truncated PEM without END consumes to EOF.
        trunc_body = _join("Trunc", "Secret", "Data77")
        trunc = _join("err -----BE", "GIN PRI", "VATE KEY-----\n", trunc_body)
        self._check_idem_and_clean(trunc, [trunc_body], ["err [REDACTED]"])

        ppk_body = _join("PrvLine", "Data", "445566")
        ppk_mac = _join("a1b2c3d4", "e5f60718", "293a4b5c", "6d7e8f90")
        ppk = _join(
            "PuTTY-User-", "Key-File-3: ssh-ed25519\n",
            "Private-Lines: 1\n", ppk_body, "\nPrivate-MAC: ", ppk_mac, " tail",
        )
        self._check_idem_and_clean(ppk, [ppk_body, ppk_mac], ["[REDACTED] tail"])

        age_val = _join("AGE-", "SECRET-", "KEY-1", "ABCD", "EFGH", "IJKL", "1234", "56")
        self._check_idem_and_clean(f"key={age_val}", [age_val], ["[REDACTED]"])

    def test_redacts_uri_and_bare_userinfo_raw_and_pct_encoded(self) -> None:
        pw = _join("s3cr", "3tPw", "99")
        cases = [
            (_join("ht", "tps://", "alice:", pw, "@host.example/api"), [pw, "alice:"]),
            (_join("ht", "tps://", pw, "@host.example/api"), [pw]),
            (_join("ht", "tps://", "alice:/", "@host.example/api"), ["alice:/"]),
            (_join("ht", "tps://", "alice:", pw, "/", "@host.example/api"), [pw]),
            (_join("ht", "tps://", "alice:", pw, "@/"), [pw]),
            (_join("ht", "tps%3A%2F%2F", "alice%3A", pw, "%40host.example%2Fapi"), [pw, "alice%3A"]),
            (_join("ht", "tps%253A%252F%252F", "alice%253A", pw, "%2540host.example%252Fapi"), [pw, "alice%253A"]),
            (_join("ht", "tps%3A%2F%2F", "alice%3A%2F%40host.example"), ["alice%3A%2F"]),
            (_join("alice:", pw, "@host.example"), [pw, "alice:"]),
            (_join("alice%3A", pw, "%40host.example"), [pw]),
            (_join("alice%253A", pw, "%2540host.example"), [pw]),
            (_join("alice:/", "@host.example"), ["alice:/"]),
            (_join(pw, "@/"), [pw]),
            (_join(pw, "%40%2F"), [pw]),
            (_join(pw, "%2540%252F"), [pw]),
            (_join("//", "alice:", pw, "@host.example"), [pw]),
            (_join("ht", "tps://", "[REDACTED] ", pw, "@host.example/p"), [pw]),
            (_join("[REDACTED] ", pw, "@host.example"), [pw]),
            (_join("[REDACTED] ", "[REDACTED] ", pw, ":/@host.example"), [pw]),
        ]
        for raw, forb in cases:
            self._check_idem_and_clean(raw, forb, ["[REDACTED]"])

    def test_redacts_query_params_headers_auth_schemes_cli_flags_and_tails(self) -> None:
        sec = _join("Val", "Sec", "8877")
        cases = [
            # Query / param secrets incl. url=/redirect=/href=
            (_join("ht", "tps://example.test/cb?", "to", "ken=", sec, "&ok=1"), [sec], ["&ok=1"]),
            (_join("ht", "tps://example.test/cb?", "u", "rl=", "ht", "tps://other.test/?a=", sec), [sec]),
            (_join("ht", "tps://example.test/cb?", "redi", "rect=", sec), [sec]),
            (_join("ht", "tps://example.test/cb?", "hr", "ef=", sec), [sec]),
            (_join("x%3F", "to", "ken%3D", sec, "%26a%3D1"), [sec], ["%26a%3D1"]),
            (_join("x%253F", "to", "ken%253D", sec, "%2526a%253D1"), [sec], ["%2526a%253D1"]),
            (_join("ht", "tps://example.test/?", "k", "ey=", sec), [sec]),
            (_join('{"', "sec", 'ret": "', sec, '", "ok": true}'), [sec], ['"ok": true']),
            # RFC 7616 Digest
            (
                _join("Author", "ization: Dig", "est user", 'name="bob", non', 'ce="', sec, '", res', 'ponse="abc123"'),
                [sec, "abc123", "bob"],
                ["Digest [REDACTED]"],
            ),
            (_join("Dig", "est [[REDACTED]] ", sec), [sec], ["Digest [REDACTED]"]),
            # Bearer / Token / Basic
            (_join("Bear", "er ", sec), [sec], ["Bearer [REDACTED]"]),
            (_join("To", "ken ", sec), [sec], ["Token [REDACTED]"]),
            (_join("Ba", "sic ", sec), [sec], ["Basic [REDACTED]"]),
            (_join("Bear", "er [[REDACTED]] ", sec), [sec], ["Bearer [REDACTED]"]),
            (_join("Bear", "er [REDACTED] ", sec), [sec], ["Bearer [REDACTED]"]),
            (_join("Bear", "er [REDACTED] failed"), [], ["Bearer [REDACTED] failed"]),
            # No-colon API-key headers and Cookie
            (_join("X-API-", "Key ", sec), [sec], ["[REDACTED]"]),
            (_join("X-Goog-API-", "Key ", sec), [sec], ["[REDACTED]"]),
            (_join("X-Auth-", "To", "ken ", sec), [sec], ["[REDACTED]"]),
            (_join("Coo", "kie: sid=", sec, "; theme=dark"), [sec, "theme=dark"], ["[REDACTED]"]),
            # CLI secret flags incl. cli_bearer_dbl_*
            (_join("tool --", "to", "ken ", sec, " --verbose"), [sec], ["--verbose"]),
            (_join("tool --", "api-", "key=", sec), [sec]),
            (_join("tool --", "pass", 'word "', sec, ' extra"'), [sec]),
            (_join("curl -", "u ", "alice:", sec, " ht", "tps://api.example.test"), [sec], ["api.example.test"]),
            (_join("tool --", "bear", "er [[REDACTED]] ", sec), [sec], ["[REDACTED]"]),
            (_join('tool --header "Author', 'ization: Bear', 'er [[REDACTED]] ', sec, '"'), [sec], ["[REDACTED]"]),
            (_join("tool --", "bear", "er=[[REDACTED]] ", sec), [sec], ["[REDACTED]"]),
            # Chained smuggled tails
            (_join("to", "ken= [REDACTED] ", sec), [sec], ["[REDACTED]"]),
            (_join("// [REDACTED] ", sec), [sec], ["//[REDACTED]"]),
            (_join("to", "ken=//[REDACTED] ", sec), [sec], ["[REDACTED]"]),
            (_join("to", "ken=// [REDACTED] [REDACTED] ", sec), [sec], ["[REDACTED]"]),
            # Cross-step interaction: token prefix followed by spaced @host
            (_join("ht", "tps://", "gh", "p_", "1234567890abcdef ", sec, "@host.example"), [sec, "1234567890abcdef"]),
        ]
        for case in cases:
            raw, forb = case[0], case[1]
            exp = case[2] if len(case) > 2 else ["[REDACTED]"]
            self._check_idem_and_clean(raw, forb, exp)

    def test_redacts_webhooks_and_token_prefixes(self) -> None:
        tok = _join("AbCdEf", "123456", "GhIjKl", "789012")
        webhooks = [
            _join("ht", "tps://", "disc", "ord.com/api/v10/web", "hooks/123456789012345678/", tok),
            _join("ht", "tps://", "disc", "ord.com/api/v9/web", "hooks/123456789012345678/", tok),
            _join("ht", "tps://", "disc", "ordapp.com/api/web", "hooks/123456789012345678/", tok),
            _join("ht", "tps%3A%2F%2F", "disc", "ord.com%2Fapi%2Fv10%2Fweb", "hooks%2F123456%2F", tok),
            _join("ht", "tps://", "hooks.", "slack.com/ser", "vices/T01234567890/B01234567890/", "AbCdEfGhIjKl"),
            _join("ht", "tps%3A%2F%2F", "hooks.", "slack.com%2Fser", "vices%2FT01234567890%2FB01234567890%2F", "AbCdEfGhIjKl"),
        ]
        for w in webhooks:
            self._check_idem_and_clean(w, [tok, "AbCdEfGhIjKl", "T01234567890"], ["[REDACTED]"])

        prefixes = [
            _join("gh", "p_", "1234567890abcdef"),
            _join("github_", "pat_", "1234567890abcdef"),
            _join("sk-", "ant-", "api03-1234567890abcd"),
            _join("sk-", "proj-", "1234567890abcdef"),
            _join("sk_", "live_", "1234567890abcdef"),
            _join("xox", "b-", "1234567890-abcdef"),
            _join("AK", "IA", "IOSFODNN7EXAMPLE"),
            _join("AI", "za", "SyA1234567890abcdefghij"),
            _join("gl", "pat-", "1234567890abcdef"),
            _join("hf", "_", "1234567890abcdef"),
            _join("eyJ", "hbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxMjM0NTY3ODkwIn0.", "SflKxwRJSMeKKF2QT4"),
        ]
        for p in prefixes:
            self._check_idem_and_clean(f"val {p} end", [p], ["val [REDACTED] end"])

    def test_redacts_wave2_core_extra_and_idempotency_regressions(self) -> None:
        sec = _join("Zx9", "Qp7", "Mn4", "Kb2")
        der80 = _join(
            "MIIEv",
            "QIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
            "1234567890abcdef1234567890AA",
        )
        der_migh = _join(
            "MIGH",
            "AgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg",
            "1234567890",
        )
        der_ed = _join("MC4C", "AQAwBQYDK2VwBCIEI", "1234567890abcdef1234567890abcdef")
        cases = [
            # Core leaks
            (_join("pass", "word: ", sec), [sec], ["password: [REDACTED]"]),
            (_join("pass", 'word: "', sec, '"'), [sec], ['"[REDACTED]"']),
            (_join("key=", der80), [der80], ["key=[REDACTED]"]),
            (der80, [der80], ["[REDACTED]"]),
            (_join("key=", der_migh), [der_migh], ["[REDACTED]"]),
            (_join("key=", der_ed), [der_ed], ["[REDACTED]"]),
            # Extra userinfo / smuggling leaks
            (_join("[REDACTED] ", sec, "@/"), [sec], ["[REDACTED]"]),
            (_join("[REDACTED] @/", sec), [sec], ["[REDACTED]"]),
            (_join("[REDACTED] ", sec, " @/path"), [sec], ["[REDACTED]"]),
            (_join("ht", "tps://[REDACTED]/", sec, "@example.com"), [sec], ["[REDACTED]"]),
            (_join("[REDACTED]/", sec, "@example.com"), [sec], ["[REDACTED]"]),
            (_join("ht", "tps://[REDACTED]%2f", sec, "%40example.com"), [sec], ["[REDACTED]"]),
            (_join("ht", "tps://[REDACTED]%252f", sec, "%2540example.com"), [sec], ["[REDACTED]"]),
            (_join("alice/", sec, "@example.com"), [sec], ["[REDACTED]@example.com"]),
            (_join("alice%2f", sec, "%40example.com"), [sec], ["[REDACTED]%40example.com"]),
            (_join("ht", "tps://", sec, "/@example.com"), [sec], ["[REDACTED]"]),
            (_join("ht", "tps://", sec, "@/path"), [sec], ["[REDACTED]"]),
            (_join("ht", "tps://", sec, "%2f%40example.com"), [sec], ["[REDACTED]"]),
            (_join("ht", "tps://", sec, "%252f%2540example.com"), [sec], ["[REDACTED]"]),
            (_join(sec, "/@example.com"), [sec], ["[REDACTED]/@example.com"]),
            (_join(sec, "@/path"), [sec], ["[REDACTED]@/path"]),
            (_join(sec, "%2f%40example.com"), [sec], ["[REDACTED]%2f%40example.com"]),
            (_join("[REDACTED]@", sec), [sec], ["[REDACTED]@[REDACTED]"]),
            (_join("ht", "tps://[REDACTED]@", sec, "/path"), [sec], ["https://[REDACTED]@[REDACTED]/path"]),
            (_join("ht", "tps:// ", sec, "@example.com"), [sec], ["[REDACTED]@example.com"]),
            (_join("ht", "tps:// alice: ", sec, "@example.com"), [sec], ["[REDACTED]@example.com"]),
            # Adjacent REDACTED / double-slash / double-open-bracket / Digest
            (_join("to", "ken=//[REDACTED][REDACTED] ", sec), [sec], ["token=[REDACTED]"]),
            (_join("to", "ken=// [REDACTED] [REDACTED] ", sec), [sec], ["token=[REDACTED]"]),
            (_join("to", "ken=[REDACTED]// ", sec), [sec], ["token=[REDACTED]"]),
            (_join("//to", "ken=[REDACTED] ", sec), [sec], ["//token=[REDACTED]"]),
            (
                _join('--header "Authorization: Bear', "er //[REDACTED][REDACTED] ", sec, '"'),
                [sec],
                ['Bearer [REDACTED]"'],
            ),
            (_join("Dig", "est [[REDACTED]] ", sec), [sec], ["Digest [REDACTED]"]),
            (_join("Dig", 'est [[REDACTED]], response="', sec, '"'), [sec], ["Digest [REDACTED]"]),
            (_join("Dig", "est: [[REDACTED]] ", sec), [sec], ["Digest: [REDACTED]"]),
            (_join("Dig", "est [[", sec, "]]"), [sec], ["Digest [REDACTED]"]),
            (_join("to", "ken: ", sec), [sec], ["token: [REDACTED]"]),
            (_join("to", "ken%3a ", sec), [sec], ["[REDACTED]"]),
            (_join("to", "ken:[[REDACTED]] ", sec), [sec], ["token:[REDACTED]"]),
            (_join("to", "ken:[[REDACTED]]", sec), [sec], ["token:[REDACTED]"]),
            (_join("to", "ken:[[", sec, "]]"), [sec], ["token:[REDACTED]"]),
            (_join("to", "ken=[REDACTED]]"), [], ["token=[REDACTED]"]),
            # Escaped JSON, CLI -u quoted/spaced, shell exports, OVH headers
            (_join('{\\"to', 'ken\\": \\"', sec, '\\"}'), [sec], ["[REDACTED]"]),
            (_join('{\\"pass', 'word\\": \\"', sec, '\\"}'), [sec], ["[REDACTED]"]),
            (_join('{\\\\"to', 'ken\\\\": \\\\"', sec, '\\\\"}'), [sec], ["[REDACTED]"]),
            (_join("cu", "rl -u ", "[REDACTED] ", sec, " ht", "tps://example.com"), [sec], [_join("cu", "rl -u [REDACTED] ht", "tps://example.com")]),
            (_join("cu", 'rl -u ', '"ali', 'ce:', sec, '" ht', "tps://example.com"), [sec], [_join("cu", 'rl -u "[REDACTED]" ht', "tps://example.com")]),
            (_join("cu", "rl -u ", "ali", 'ce:"', sec, '" ht', "tps://example.com"), [sec], ["https://example.com"]),
            (_join("cu", "rl -u ", "ali", "ce: ", sec, " ht", "tps://example.com"), [sec], [_join("cu", "rl -u [REDACTED] ht", "tps://example.com")]),
            (_join("export DB_PASS", "WORD=", sec), [sec], ["[REDACTED]"]),
            (_join("export MY_PASS", 'WORD="', sec, '"'), [sec], ['"[REDACTED]"']),
            (_join("export API_TO", "KEN=", sec), [sec], ["[REDACTED]"]),
            (_join("export MY_TO", 'KEN="', sec, '"'), [sec], ['"[REDACTED]"']),
            (_join("X-Ovh-Application: ", sec), [sec], ["[REDACTED]"]),
            (_join("X-Ovh-Consumer: ", sec), [sec], ["[REDACTED]"]),
            (_join("X-Ovh-Signature: ", sec), [sec], ["[REDACTED]"]),
            # CRLF and trailing punctuation idempotency
            (_join("ok Authorization: Bear", "er ", sec, "\r\nend"), [sec], ["ok Authorization: Bearer [REDACTED] end"]),
            (_join("ht", "tps://example.com/?to", "ken=", sec, ". next"), [sec], [". next"]),
        ]
        for raw, forb, exp in cases:
            self._check_idem_and_clean(raw, forb, exp)

    def test_preserves_benign_urls_cli_and_prose(self) -> None:
        benign = [
            _join("ht", "tps://example.com/docs/guide?page=2&sort=asc"),
            _join("ht", "tps://example.com/@alice/post"),
            _join("ht", "tps://example.com:8080/@alice"),
            _join("ht", "tps://localhost:8080/@alice"),
            _join("ht", "tps://registry.npmjs.org/@scope/pkg"),
            _join("ht", "tps://example.com/path/bob@example.com"),
            _join("ht", "tps://[REDACTED]@example.com/api"),
            "Contact alice@example.com for details",
            _join("mail", "to:alice@example.com"),
            "git@github.com:org/repo.git",
            "ade_coord_flock_exec --state-dir /var/tmp/state -- /usr/bin/node daemon.js",
            _join("curl -sS -H 'Accept: application/json' -X POST ", "ht", "tps://api.example.com/v1/items"),
            _join("curl -u ", "ht", "tps://example.com/api"),
            _join("curl -u [REDACTED] -X POST ", "ht", "tps://example.com/api"),
            "the bearer of good news arrived",
            "rate limit token bucket",
            "rate limit token exceeded",
            "rate limit token exhausted",
            "Token expired while contacting server",
            "Basic auth failed with status 401",
            "Digest the logs carefully",
            "X-Request-Id: req-12345",
            "ssh -p 2222 alice@example.com",
            "python3 -m pytest -q tests/example.py --maxfail=1",
        ]
        for text in benign:
            out = MOD._sanitize_diag(text)
            self.assertEqual(out, text)
            self.assertEqual(MOD._sanitize_diag(out), out)

    def test_linear_time_on_adversarial_inputs(self) -> None:
        payloads = [
            "a:b" * 30000,
            _join("ht", "tps://", "a:b/" * 15000),
            _join("ht", "tps://", "a@" * 20000),
            _join("ht", "tps://", "@ " * 25000, "example.com"),
            _join("\x1b]", "\x1b" * 40000),
            _join("-----BE", "GIN PRI", "VATE KEY----- ") * 1000,
            _join("Bear", "er ", "[REDACTED] " * 10000),
            _join("to", "ken=//", " [REDACTED]" * 10000),
            _join("Dig", "est ", 'a="1", ' * 10000),
            _join("%3A%2F%40" * 5555),
            _join("%2540" * 10000),
            _join("ht", "tps://", "%252f%2540" * 5000, "example.com"),
            _join("to", "ken:[" * 7142),
            "a=1&" * 25000,
            "a:" * 25000,
            _join("a" * 80000),
        ]
        for payload in payloads:
            t0 = time.perf_counter()
            out = MOD._sanitize_diag(payload)
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.06, f"slow ({elapsed:.4f}s) on payload len={len(payload)}")
            t1 = time.perf_counter()
            twice = MOD._sanitize_diag(out)
            elapsed2 = time.perf_counter() - t1
            self.assertLess(elapsed2, 0.06, f"slow pass2 ({elapsed2:.4f}s)")
            self.assertEqual(out, twice)


if __name__ == "__main__":
    unittest.main()
