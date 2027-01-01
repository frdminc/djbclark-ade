"""Targeted real-Git and malformed-input fixtures for the shadow predictor."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / ".github/scripts/pytest-shadow-predict.py"
SPEC = importlib.util.spec_from_file_location("predictor", SCRIPT)
predictor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(predictor)

SKILL = "skills/vm-and-containers/SKILL.md"
BASE = ("---\nname: vm-and-containers\ndescription: Plain text\n---\n"
        "\nCanonical source uses `git status --short` here.\n"
        "\n```sh\ngit status --short\n```\n")
SPACE = BASE.replace("Canonical source", "Canonical  source")
HEX_A, HEX_B = b"a" * 40, b"b" * 40
MOD = b":100644 100644 " + HEX_A + b" " + HEX_B + b" M\0"


class PredictorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "-q")
        self.put(SKILL, BASE)
        self.put("docs/skills.md", "Baseline documentation\n")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")
        self.files = predictor.load_policy()["test_files"]

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
            cwd=self.root, stderr=subprocess.PIPE, text=True,
        ).strip()

    def put(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
        return file

    def merge(self):
        self.git("add", "-A")
        tree = self.git("write-tree")
        self.head = self.git("commit-tree", tree, "-p", self.base, "-m", "submitted")
        self.tested = self.git("commit-tree", tree, "-p", self.base, "-p", self.head, "-m", "merge")
        self.git("checkout", "--detach", self.tested)
        self.identity = {
            "event": "pull_request", "tested_sha": self.tested, "pr_head_sha": self.head,
            "pr_base_sha": self.base, "pr_number": 12, "push_before_sha": None,
            "run_id": 321, "run_attempt": 1, "selector_version": predictor.source_version(),
        }
        self.catalog = {
            "schema": 1, "identity": self.identity.copy(), "complete": True,
            "node_ids": [f"{file}::test_fixture[param-private]" for file in self.files]
                        + ["tests/test_elsewhere.py::test_other"],
        }

    def expect(self, status, reason=None):
        report, private = predictor.plan(self.root, self.identity, self.catalog)
        self.assertEqual(report["plan"], status, report)
        if reason is not None:
            self.assertEqual(report["reason"], reason)
        return report, private

    def spacing_merge(self):
        self.put(SKILL, SPACE)
        self.merge()

    def test_spacing_mapping_binds_exact_merge_catalog_and_envelope(self):
        self.spacing_merge()
        report, private = self.expect("select")
        self.assertEqual(report["selected_count"], len(self.files))
        self.assertEqual(report["omitted_count"], 1)
        self.assertNotEqual(report["identity"]["tested_sha"], report["identity"]["pr_head_sha"])
        self.assertNotIn("param-private", json.dumps(report))
        self.assertEqual(private["exclusions"], {"outside-family": 1})
        outcome = {
            "schema": 1, "identity": self.identity, "session_complete": True,
            "pytest_exit": 0, "collected": len(self.catalog["node_ids"]),
            "results": [[node, "passed"] for node in self.catalog["node_ids"]],
        }
        self.assertEqual(predictor.evidence.compare(private, outcome)["status"], "match")

    def test_policy_and_shared_dependencies_default_full(self):
        self.put(SKILL, SPACE)
        self.put("docs/skills.md", "Updated shared documentation\n")
        self.merge()
        self.expect("full", "unmapped-path")

    def test_workflow_change_defaults_full(self):
        self.put(".github/workflows/test.yml", "name: synthetic")
        self.put(SKILL, SPACE)
        self.merge()
        self.expect("full")

    def test_symlink_defaults_full(self):
        path = self.root / SKILL
        path.unlink()
        path.symlink_to("../../docs/skills.md")
        self.merge()
        self.expect("full", "non-regular-modification")

    def test_nonspacing_and_fenced_inline_code_changes_default_full(self):
        for value in (
            BASE.replace("Canonical source", "Other source"),
            BASE.replace("\ngit status --short\n", "\ngit status  --short\n"),
            BASE.replace("`git status --short`", "`git  status --short`"),
            BASE.replace("description: Plain text", "description: Plain  text"),
            BASE.replace("source uses", "source\nuses"),
        ):
            with self.subTest(candidate_length=len(value)), self.assertRaises(
                    predictor.evidence.EvidenceError):
                predictor.spacing_only(BASE, value)

    def test_git_rename_includes_both_sides_but_is_never_eligible(self):
        self.git("mv", SKILL, "skills/vm-and-containers/RENAMED.md")
        self.merge()
        raw = predictor.diff_paths(predictor.verified_diff(self.root, self.identity))
        self.assertEqual(raw[0][0], "R100")
        self.assertEqual(raw[0][1], [SKILL, "skills/vm-and-containers/RENAMED.md"])
        self.expect("full", "non-regular-modification")

    def test_diff_limit_bad_exit_and_truncated_fail_closed(self):
        self.spacing_merge()
        for raw in (MOD + b"partial", MOD + b"\0", MOD + b"bad\nname\0"):
            with self.subTest(raw_length=len(raw)), self.assertRaises(predictor.evidence.EvidenceError):
                predictor.diff_paths(raw)
        with patch.object(predictor, "MAX_DIFF", 16):
            self.expect("full", "git-output-limit")
        with patch.object(predictor, "verified_diff", side_effect=subprocess.CalledProcessError(1, "git")):
            self.expect("full", "unreadable-input-or-git")

    def test_missing_baseline_wrong_context_and_version_fail_closed(self):
        self.spacing_merge()
        old = self.identity.copy()
        self.identity["pr_base_sha"] = "0" * 40
        self.expect("unknown", "missing-comparison-base")
        self.identity = old.copy()
        self.identity["pr_base_sha"] = "3" * 40
        self.expect("full", "unverified-merge-parents")
        self.identity = old.copy()
        self.identity["tested_sha"] = self.head
        self.expect("full", "wrong-checkout")
        self.identity = old.copy()
        self.identity["selector_version"] = "sha256-" + "a" * 64
        self.expect("full", "selector-version-mismatch")

    def test_incomplete_wrong_attempt_and_missing_required_module(self):
        self.spacing_merge()
        self.catalog["complete"] = False
        self.expect("full", "catalog-provenance")
        self.catalog["complete"] = True
        self.catalog["identity"]["run_attempt"] += 1
        self.expect("full", "catalog-provenance")
        self.catalog["identity"] = self.identity.copy()
        del self.catalog["node_ids"][0]
        self.expect("full", "catalog-mapping-incomplete")

    def test_dirty_tracked_tree_is_not_the_tested_tree(self):
        self.spacing_merge()
        self.put("docs/skills.md", "Dirty tracked source")
        self.expect("full", "dirty-checkout")

    def test_push_never_selects_even_with_valid_before(self):
        self.spacing_merge()
        self.identity.update(event="push", pr_head_sha=None, pr_base_sha=None, pr_number=None,
                             push_before_sha=self.base)
        self.expect("full", "pr-only")

    def test_cli_hash_only_public_report_and_private_prediction_mode(self):
        self.spacing_merge()
        identity, catalog, output = [self.root / p for p in ("identity.json", "catalog.json", "plan.json")]
        identity.write_text(json.dumps(self.identity), encoding="utf-8")
        catalog.write_text(json.dumps(self.catalog), encoding="utf-8")
        args = [sys.executable, SCRIPT, "--repo", self.root, "--identity", identity,
                "--catalog", catalog, "--private-prediction", output]
        public = subprocess.check_output(args, text=True)
        self.assertEqual(json.loads(public)["plan"], "select")
        for private in (SKILL, str(self.root), "param-private", "test_fixture"):
            self.assertNotIn(private, public)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        original = output.read_bytes()
        self.assertIn(b"param-private", original)
        self.assertEqual(json.loads(subprocess.check_output(args))["plan"], "unknown")
        self.assertEqual(output.read_bytes(), original)


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def _run_cli(self, *extra_args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *extra_args],
            capture_output=True, text=True, timeout=10,
        )

    def test_read_regular_bytes_rejects_symlink_fifo_dir_and_oversize(self):
        real = self.root / "real.json"
        real.write_text("{}", encoding="utf-8")
        sym = self.root / "link.json"
        sym.symlink_to(real)
        with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
            predictor._read_regular_bytes(sym, 64)
        self.assertEqual(str(ctx.exception), "non-regular-input")

        with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
            predictor._read_regular_bytes(self.root, 64)
        self.assertEqual(str(ctx.exception), "non-regular-input")

        fifo = self.root / "pipe.json"
        os.mkfifo(fifo)
        t0 = time.monotonic()
        with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
            predictor._read_regular_bytes(fifo, 64)
        self.assertLess(time.monotonic() - t0, 1.0)
        self.assertEqual(str(ctx.exception), "non-regular-input")

        big = self.root / "big.json"
        big.write_bytes(b"{" + b" " * 100 + b"}")
        with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
            predictor._read_regular_bytes(big, 32)
        self.assertEqual(str(ctx.exception), "oversized-input")

    def test_json_depth_surrogate_constants_dup_keys_and_int_bounds(self):
        cases = [
            ("depth_list", "[" * 40 + "]" * 40, "json-depth-limit"),
            ("depth_obj", '{"a":' * 40 + "1" + "}" * 40, "json-depth-limit"),
            ("unbalanced", "]", "invalid-json"),
            ("dup_key", '{"schema": 1, "schema": 1}', "duplicate-json-key"),
            ("nan", '{"x": NaN}', "invalid-json"),
            ("inf", '{"x": Infinity}', "invalid-json"),
            ("neg_inf", '{"x": -Infinity}', "invalid-json"),
            ("big_int", '{"x": ' + "9" * 200 + "}", "invalid-json"),
            ("overflow_float", '{"x": 1e309}', "invalid-json"),
            ("surrogate_escape", r'{"x": "\ud800"}', "invalid-json"),
        ]
        for label, payload, expected in cases:
            path = self.root / f"{label}.json"
            path.write_text(payload, encoding="utf-8")
            with self.subTest(label=label), self.assertRaises(predictor.evidence.EvidenceError) as ctx:
                predictor._read_json_input(path)
            self.assertEqual(str(ctx.exception), expected)

        bad_utf8 = self.root / "bad_utf8.json"
        bad_utf8.write_bytes(b"\xff\xfe")
        with self.assertRaises(UnicodeDecodeError):
            predictor._read_json_input(bad_utf8)

        str_brackets = self.root / "str_brackets.json"
        str_brackets.write_text(json.dumps({"note": "[" * 60 + "]" * 60}), encoding="utf-8")
        self.assertIn("note", predictor._read_json_input(str_brackets))

    def test_exclusive_atomic_private_write_blocks_overwrite_and_symlinks(self):
        target = self.root / "plan.json"
        predictor._write_private_json_exclusive(target, {"plan": "full"})
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.glob(".shadow-plan-*.tmp")), [])
        with self.assertRaises(FileExistsError):
            predictor._write_private_json_exclusive(target, {"plan": "select"})
        self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {"plan": "full"})
        self.assertEqual(list(self.root.glob(".shadow-plan-*.tmp")), [])

        victim = self.root / "victim.json"
        victim.write_text('{"keep": true}', encoding="utf-8")
        sym = self.root / "sym.json"
        sym.symlink_to(victim)
        with self.assertRaises(FileExistsError):
            predictor._write_private_json_exclusive(sym, {"plan": "select"})
        self.assertEqual(victim.read_text(encoding="utf-8"), '{"keep": true}')

        dangling = self.root / "dangling.json"
        dangling.symlink_to(self.root / "nonexistent.json")
        with self.assertRaises(FileExistsError):
            predictor._write_private_json_exclusive(dangling, {"plan": "select"})
        self.assertFalse((self.root / "nonexistent.json").exists())
        self.assertEqual(list(self.root.glob(".shadow-plan-*.tmp")), [])

    def test_cli_rejects_symlink_fifo_and_control_char_paths(self):
        real = self.root / "id.json"
        real.write_text("{}", encoding="utf-8")
        sym = self.root / "sym_id.json"
        sym.symlink_to(real)
        proc = self._run_cli("--repo", str(self.root), "--identity", str(sym))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout), {"plan": "unknown", "reason": "non-regular-input"})

        fifo = self.root / "fifo_id.json"
        os.mkfifo(fifo)
        proc = self._run_cli("--repo", str(self.root), "--identity", str(fifo))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout), {"plan": "unknown", "reason": "non-regular-input"})

        with self.assertRaises(predictor.evidence.EvidenceError):
            predictor._validate_cli_path("bad\x00path")
        with self.assertRaises(predictor.evidence.EvidenceError):
            predictor._validate_cli_path("bad\npath")
        with self.assertRaises(predictor.evidence.EvidenceError):
            predictor._validate_cli_path("bad\x85path")

        with patch.object(predictor, "_read_json_input", side_effect=predictor.evidence.EvidenceError("SECRET leak!")):
            with patch.object(sys, "argv", [str(SCRIPT), "--repo", str(self.root), "--identity", str(real)]):
                from io import StringIO
                buf = StringIO()
                with patch.object(sys, "stdout", buf):
                    predictor.main()
        self.assertEqual(json.loads(buf.getvalue()), {"plan": "unknown", "reason": "unreadable-input-or-git"})

    def test_git_arg_sha_validation_timeout_and_sanitized_large_stderr(self):
        for bad_sha in ("0" * 40, "A" * 40, "abc", "--verify", "a" * 39 + "\n", "a" * 40 + "\x00"):
            with self.subTest(bad_sha=repr(bad_sha)), self.assertRaises(predictor.evidence.EvidenceError):
                predictor._validate_sha(bad_sha)
        for bad_args in ([], "status", ["ok", "bad\x00arg"], ["bad\narg"], ["bad\x9barg"], ["bad\ud800"]):
            with self.subTest(bad_args=repr(bad_args)), self.assertRaises(predictor.evidence.EvidenceError):
                predictor._validate_git_args(bad_args)

        with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
            predictor.git(self.root, ["status"], 128, deadline=time.monotonic() - 1)
        self.assertEqual(str(ctx.exception), "git-timeout")

        j = predictor._join
        canary = j("S3cr3t", "Stderr", "99")
        child_err = j("Bea", "rer ", canary, "\n") + ("x" * 70000)
        real_popen = subprocess.Popen
        seen = {}

        def fake_popen(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["kwargs"] = kwargs
            return real_popen(
                [sys.executable, "-c", f"import sys; sys.stderr.write({child_err!r}); sys.exit(1)"],
                stdin=kwargs["stdin"], stdout=kwargs["stdout"], stderr=kwargs["stderr"],
                cwd=kwargs["cwd"], env=kwargs["env"], shell=kwargs["shell"], close_fds=kwargs["close_fds"],
                start_new_session=kwargs["start_new_session"],
            )

        with patch.object(subprocess, "Popen", side_effect=fake_popen):
            with self.assertRaises(predictor.GitCommandError) as ctx:
                predictor.git(self.root, ["status"], 1024)
        self.assertEqual(str(ctx.exception), "git-failed")
        self.assertNotIn(canary, ctx.exception.diagnostic)
        self.assertFalse(seen["kwargs"]["shell"])
        self.assertEqual(seen["kwargs"]["stdin"], subprocess.DEVNULL)
        self.assertTrue(seen["kwargs"]["close_fds"])
        self.assertEqual(seen["kwargs"]["start_new_session"], os.name == "posix")
        self.assertEqual(seen["kwargs"]["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(seen["kwargs"]["env"]["GIT_OPTIONAL_LOCKS"], "0")
        self.assertIn("core.fsmonitor=false", seen["cmd"])

        def slow_popen(_cmd, **kwargs):
            return real_popen(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                stdin=kwargs["stdin"], stdout=kwargs["stdout"], stderr=kwargs["stderr"],
                cwd=kwargs["cwd"], env=kwargs["env"], shell=kwargs["shell"], close_fds=kwargs["close_fds"],
                start_new_session=kwargs["start_new_session"],
            )

        t0 = time.monotonic()
        with patch.object(subprocess, "Popen", side_effect=slow_popen):
            with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
                predictor.git(self.root, ["status"], 1024, deadline=time.monotonic() + 0.15)
        self.assertEqual(str(ctx.exception), "git-timeout")
        self.assertLess(time.monotonic() - t0, 1.5)

    def test_private_write_fsyncs_parent_dir_on_link_and_fallback(self):
        import errno

        dir_fsyncs = []
        real_fsync = os.fsync

        def spy_fsync(fd):
            mode = os.fstat(fd).st_mode
            if (mode & 0o170000) == 0o040000:
                dir_fsyncs.append(fd)
            return real_fsync(fd)

        target_link = self.root / "plan_link.json"
        with patch.object(os, "fsync", side_effect=spy_fsync):
            predictor._write_private_json_exclusive(target_link, {"plan": "full"})
        self.assertEqual(len(dir_fsyncs), 1)
        self.assertEqual(target_link.stat().st_mode & 0o777, 0o600)

        dir_fsyncs.clear()
        target_fallback = self.root / "plan_fallback.json"
        with (
            patch.object(os, "link", side_effect=OSError(errno.ENOSYS, "not supported")),
            patch.object(os, "fsync", side_effect=spy_fsync),
        ):
            predictor._write_private_json_exclusive(target_fallback, {"plan": "select"})
        self.assertEqual(len(dir_fsyncs), 1)
        self.assertEqual(target_fallback.stat().st_mode & 0o777, 0o600)
        self.assertEqual(list(self.root.glob(".shadow-plan-*.tmp")), [])

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_git_timeout_kills_grandchild_process_group(self):
        pid_file = self.root / "grandchild.pid"
        child_code = (
            "import pathlib, subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); "
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8'); "
            "sys.exit(0)"
        )
        real_popen = subprocess.Popen

        def spawning_popen(_cmd, **kwargs):
            return real_popen(
                [sys.executable, "-c", child_code],
                stdin=kwargs["stdin"], stdout=kwargs["stdout"], stderr=kwargs["stderr"],
                cwd=kwargs["cwd"], env=kwargs["env"], shell=kwargs["shell"], close_fds=kwargs["close_fds"],
                start_new_session=kwargs["start_new_session"],
            )

        with patch.object(subprocess, "Popen", side_effect=spawning_popen):
            with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
                predictor.git(self.root, ["status"], 1024, deadline=time.monotonic() + 0.25)
        self.assertEqual(str(ctx.exception), "git-timeout")
        self.assertTrue(pid_file.exists())
        gc_pid = int(pid_file.read_text(encoding="utf-8"))
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.02)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"grandchild pid {gc_pid} survived timeout")

    def test_diff_paths_and_spacing_reject_controls_and_surrogates(self):
        for raw in (MOD + b"-leading\0", MOD + b"\xff\xfe\0", MOD + "a\u202eb".encode("utf-8") + b"\0", "text"):
            with self.subTest(raw=repr(raw)), self.assertRaises(predictor.evidence.EvidenceError):
                predictor.diff_paths(raw)
        with self.assertRaises(predictor.evidence.EvidenceError):
            predictor.spacing_only("---\n---\n\ud800\n", "---\n---\n\ud800\n")
        with self.assertRaises(predictor.evidence.EvidenceError):
            predictor.spacing_only(b"---\n---\n", b"---\n---\n")

    def test_source_version_rejects_symlink(self):
        fake_policy = self.root / "policy.json"
        target = self.root / "target.json"
        target.write_text("{}", encoding="utf-8")
        fake_policy.symlink_to(target)
        with patch.object(predictor, "POLICY", fake_policy):
            with self.assertRaises(predictor.evidence.EvidenceError) as ctx:
                predictor.source_version()
        self.assertEqual(str(ctx.exception), "non-regular-input")

    def test_sanitize_diagnostic_leaks_idempotency_preservation_and_timing(self):
        j = predictor._join
        secret = j("S3cr3t", "Val99", "XyZ")
        red = j("[RED", "ACTED]")
        probes = [
            ("ansi_7bit_split", "Be\x1b[31marer\x1b[0m " + secret, [secret, "\x1b"]),
            ("ansi_c1_csi", "to\x9b31mken=" + secret + "\x9b0m", [secret, "\x9b"]),
            ("osc8_url", "\x1b]8;;" + j("https", "://", "bob:", secret, "@host") + "\x07click\x1b]8;;\x07", [secret, "\x1b", "\x07"]),
            ("osc_c1", "\x9d8;;" + j("https", "://", "bob:", secret, "@host") + "\x9cclick", [secret, "\x9d", "\x9c"]),
            ("dcs_c1", "\x90" + secret + "\x9c ok", [secret, "\x90", "\x9c"]),
            ("zw_split", "to\u200bken=" + secret, [secret, "\u200b"]),
            ("ctrl_c1", "to\x85ken=" + secret, [secret, "\x85"]),
            ("pem_rsa", j("-----", "BEG", "IN RSA ", "PRIV", "ATE ", "KEY", "-----\n", secret, "\n-----", "EN", "D RSA ", "PRIV", "ATE ", "KEY", "-----"), [secret]),
            ("pem_openssh_trunc", j("-----", "BEG", "IN OPENSSH ", "PRIV", "ATE ", "KEY", "-----\n", secret), [secret]),
            ("ppk_full", j("PuTTY-User-", "Key-File-2: ssh-rsa\nEncryption: none\nPrivate-Lines: 1\n", secret, "\nPrivate-MAC: deadbeef\nafter"), [secret, "deadbeef"]),
            ("ppk_trunc", j("PuTTY-User-", "Key-File-3: ssh-ed25519\nPrivate-Lines: 1\n", secret), [secret]),
            ("uri_raw", j("https", "://", "alice:", secret, "@example.com/a"), [secret, "alice:"]),
            ("uri_1x", j("https", "%3A%2F%2F", "alice%3A", secret, "%40example.com%2Fa"), [secret, "alice%3A"]),
            ("uri_2x", j("https", "%253A%252F%252F", "alice%253A", secret, "%2540example.com%252Fa"), [secret, "alice%253A"]),
            ("uri_bare_at_slash", j("https", "://", "alice:", secret, "@/path"), [secret, "alice:"]),
            ("uri_slash_only_pw", j("https", "://", "alice:///", "@host/p"), ["alice:///"]),
            ("uri_slash_only_enc1", j("https", "://", "alice:%2F%2F@host"), ["alice:"]),
            ("uri_slash_only_enc2", j("https", "%3A%2F%2F", "alice%3A%2F%2F%40host"), ["alice%3A"]),
            ("uri_slash_only_enc3", j("https", "%253A%252F%252F", "alice%253A%252F%252F%2540host"), ["alice%253A"]),
            ("uri_num_slash_pw", j("https", "://", "alice:123/", secret, "@host"), [secret, "alice:"]),
            ("uri_pw_with_at", j("https", "://", "alice:p@", secret, "@host/p"), [secret, "alice:"]),
            ("uri_spaced_redacted", j("https", "://", red, " ", secret, "@host/p"), [secret]),
            ("uri_spaced_redacted_enc", j("https", "%3A%2F%2F", "%5BRED", "ACTED%5D%20", secret, "%40host"), [secret]),
            ("uri_proto_rel", j("//", "alice:", secret, "@host/p"), [secret]),
            ("bare_userinfo", j("alice:", secret, "@db.internal"), [secret, "alice:"]),
            ("bare_userinfo_1x", j("alice%3A", secret, "%40db.internal"), [secret, "alice%3A"]),
            ("bare_userinfo_2x", j("alice%253A", secret, "%2540db.internal"), [secret, "alice%253A"]),
            ("query_raw", j("https://example.com/p?", "access_", "token=", secret, "&page=2"), [secret]),
            ("query_1x", j("https%3A%2F%2Fexample.com%2Fp%3F", "to", "ken%3D", secret, "%26page%3D2"), [secret]),
            ("query_2x", j("https%253A%252F%252Fexample.com%252Fp%253F", "to", "ken%253D", secret, "%2526page%253D2"), [secret]),
            ("json_secret", j('{"', "api_", 'key": "', secret, '"}'), [secret]),
            ("digest_hdr", j("Authori", "zation: ", "Dig", 'est username="bob", realm="r", nonce="n123", response="', secret, '"'), [secret, "n123"]),
            ("digest_standalone", j("Dig", 'est username="bob", response="', secret, '"'), [secret, "bob"]),
            ("bearer_raw", j("Bea", "rer ", secret), [secret]),
            ("bearer_enc", j("Authori", "zation%3A%20Bea", "rer%20", secret), [secret]),
            ("bearer_double_redact", j("Bea", "rer [", red, "] ", secret), [secret, "[["]),
            ("bearer_single_redact", j("Bea", "rer ", red, " ", secret, " ok"), [secret]),
            ("bearer_multi_secret", j("Bea", "rer ", red, " ", secret, " SecTwo ok"), [secret, "SecTwo"]),
            ("token_scheme", j("To", "ken ", secret), [secret]),
            ("basic_scheme", j("Ba", "sic YWRtaW46", secret), [secret]),
            ("auth_basic_lc", j("Authori", "zation: ", "Ba", "sic lowercaseonly"), ["lowercaseonly"]),
            ("nocolon_xapikey", j("X-API-", "Key ", secret), [secret]),
            ("nocolon_xauthtok", j("X-Auth-", "Token ", secret), [secret]),
            ("nocolon_xgoog", j("X-Goog-Api-", "Key ", secret), [secret]),
            ("nocolon_auth_bearer", j("Authori", "zation ", "Bea", "rer ", secret), [secret]),
            ("cookie_colon", j("Set-Coo", "kie: sid=", secret, "; HttpOnly"), [secret, "HttpOnly"]),
            ("cli_eq", j("--", "to", "ken=", secret), [secret]),
            ("cli_sp", j("--", "api-", "key ", secret), [secret]),
            ("cli_pw_quoted", j("--", "pass", "word ", '"', secret, ' part2"'), [secret, "part2"]),
            ("smuggle_tok_sp", j("to", "ken= ", red, " ", secret), [secret]),
            ("smuggle_slash_sp", j("// ", red, " ", secret), [secret]),
            ("smuggle_tok_slash", j("to", "ken=//", red, " ", secret), [secret]),
            ("smuggle_tok_enc_sp", j("to", "ken=%20", red, "%20", secret, "%26ok=1"), [secret]),
            ("webhook_slack", j("https://", "hooks.", "slack", ".com/services/T123/B456/", secret), [secret, "T123"]),
            ("webhook_discord", j("https://", "dis", "cord", ".com/api/v10/webhooks/12345/", secret), [secret, "12345"]),
            ("webhook_teams", j("https://acme.", "web", "hook.office.com/webhookb2/abc123/", secret), [secret, "abc123"]),
            ("pfx_ghp", j("gh", "p_", "1234567890abcdef"), ["1234567890"]),
            ("pfx_ghpat", j("github", "_pat_", "1234567890abcdef"), ["1234567890"]),
            ("pfx_skant", j("sk", "-ant-", "api03-abcdef123456"), ["abcdef123456"]),
            ("pfx_akia", j("AK", "IA", "IOSFODNN7EXAMPLE"), ["IOSFODNN7EXAMPLE"]),
            ("pfx_aiza", j("AI", "za", "SyFakeKey1234567890abc"), ["SyFakeKey1234567890abc"]),
            ("pfx_xoxb", j("xo", "xb-", "123456-789012"), ["123456-789012"]),
            ("pfx_glpat", j("gl", "pat-", "abc123def456"), ["abc123def456"]),
            ("pfx_npm", j("np", "m_", "abc123def456"), ["abc123def456"]),
            ("pfx_pypi", j("py", "pi-", "abc123def456"), ["abc123def456"]),
            ("pfx_whsec", j("wh", "sec_", "abc123def456"), ["abc123def456"]),
            ("pfx_hf", j("hf", "_", "abcdefghij12345678"), ["abcdefghij12345678"]),
            ("pfx_jwt", j("ey", "JhbGciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.sig123"), ["sig123"]),
            ("cli_u", j("cu", "rl -u ", "alice:", secret, " https://example.com/"), [secret, "alice:"]),
            ("cli_u_nosp", j("cu", "rl -u", "alice:", secret, " https://example.com/"), [secret, "alice:"]),
            ("cli_u_quoted", j("cu", 'rl -u "alice:', secret, '" https://example.com/'), [secret, "alice:"]),
            ("cli_user_long", j("cu", "rl --", "user ", "alice:", secret, " https://example.com/"), [secret, "alice:"]),
            ("cli_u_smuggle", j("cu", "rl -u alice://", red, " ", secret, " https://example.com/"), [secret, "alice:"]),
            ("env_tok", j("API_", "TOK", "EN=", secret), [secret]),
            ("env_pw", j("DB_", "PASS", "WORD=", secret), [secret]),
            ("env_sec", j("APP_", "SEC", "RET=", secret), [secret]),
            ("yaml_pw", j("pass", "word: ", secret), [secret]),
            ("yaml_pw_quoted", j("pass", 'word: "', secret, '"'), [secret]),
            ("yaml_pw_sq", j("pass", "word: '", secret, "'"), [secret]),
            ("yaml_tok", j("to", "ken: ", secret), [secret]),
            ("yaml_api_key", j("api_", "key: ", secret), [secret]),
            ("yaml_env_pw", j("DB_", "PASS", "WORD: ", secret), [secret]),
            ("json_esc_kv", j('{\\"to', 'ken\\": \\"', secret, '\\"}'), [secret]),
            ("json_esc_kv_2", j('{\\\\"to', 'ken\\\\": \\\\"', secret, '\\\\"}'), [secret]),
            ("json_esc_inner_q", j('{\\"to', 'ken\\": \\"ab\\\\\\"', secret, '\\"}'), [secret]),
            ("json_esc_pw", j('{\\"pass', 'word\\": \\"', secret, '\\"}'), [secret]),
            ("red_smug_at_slash", j("https://", red, "@/", secret, "@example.com/a"), [secret]),
            ("red_smug_slash", j("https://", red, "/", secret, "@example.com/a"), [secret]),
            ("red_smug_pct_slash", j("https://", red, "%2F", secret, "@example.com/a"), [secret]),
            ("red_smug_pct2_slash", j("https://", red, "%252F", secret, "@example.com/a"), [secret]),
            ("eq_dbl_slash_red_red_sp", j("to", "ken=//", red, " ", red, " ", secret), [secret]),
            ("eq_dbl_slash_red_sp_red", j("to", "ken=//", red, " ", red), []),
            ("eq_dbl_bracket_red_red", j("to", "ken=[", red, "] [", red, "] ", secret), [secret]),
            ("eq_dbl_bracket_red_red_nosp", j("to", "ken=[", red, "][", red, "] ", secret), [secret]),
            ("slash_only_pw_bare", j("https:///", secret, "@example.com/a"), [secret]),
            ("slash_only_pw_pct", j("https://%2F", secret, "@example.com/a"), [secret]),
            ("at_slash_bare_uri", j("https://user@/", secret, "@example.com/a"), [secret]),
            ("at_slash_bare_uri_empty", j("https://@/", secret, "@example.com/a"), [secret]),
            ("at_slash_bare_pct_uri", j("https://", red, "@%2F", secret, "@example.com/a"), [secret]),
            ("at_slash_bare_raw", j("user@/", secret, "@example.com/a"), [secret]),
            ("at_slash_bare_raw_empty", j("@/", secret, "@example.com/a"), [secret]),
            ("at_slash_bare_raw_pct", j("user%40%2F", secret, "%40example.com%2Fa"), [secret]),
            ("bare_colon_slash", j("alice:/", secret, "@example.com"), [secret]),
            ("bearer_chain_3", j("Authori", "zation: ", "Bea", "rer ", red, " ", red, " ", red, " ", secret), [secret]),
            ("bearer_chain_3_dbl", j("Authori", "zation: ", "Bea", "rer [", red, "] [", red, "] ", red, " ", secret), [secret]),
            ("cli_bearer_dbl_slash_red", j('--header "Authori', 'zation: ', 'Bea', 'rer // ', red, ' ', secret, '"'), [secret]),
            ("cli_bearer_dbl_slash_red_red", j('--header "Authori', 'zation: ', 'Bea', 'rer //', red, ' ', red, ' ', secret, '"'), [secret]),
            ("cli_bearer_dbl_slash_dbl_brack", j('--header "Authori', 'zation: ', 'Bea', 'rer //[', red, '] [', red, '] ', secret, '"'), [secret]),
            ("digest_quoted_smug", j("Dig", "est [", red, ']"', secret, '"'), [secret]),
            ("esc_charset", "hello\x1b(Bworld", ["\x1b", "(B"]),
            ("esc_charset_alt", "hello\x1b)0world", ["\x1b", ")0"]),
            ("esc_charset_g2", "hello\x1b*Aworld", ["\x1b", "*A"]),
            ("esc_charset_g3", "hello\x1b+Bworld", ["\x1b", "+B"]),
            ("bidi_rlo", "a\u202eb", ["\u202e"]),
        ]
        for name, inp, forbidden in probes:
            out1 = predictor.sanitize_diagnostic(inp, max_len=None)
            out2 = predictor.sanitize_diagnostic(out1, max_len=None)
            with self.subTest(probe=name):
                self.assertEqual(out1, out2)
                self.assertNotIn("]]", out1)
                for bad in forbidden:
                    self.assertNotIn(bad, out1)

        benign = [
            "https://example.com/docs/guide?page=2&sort=asc&ref=main",
            "https://example.com/@alice/post",
            "https://example.com:8080/@alice/post",
            "https%3A%2F%2Fexample.com%2F%40alice",
            "Contact alice@example.com for help",
            "git@github.com:org/repo.git",
            "mailto:alice@example.com",
            "email:alice@example.com",
            "Digest summary: 3 items",
            "Token count exceeded: 100",
            "Basic check passed",
            "X-API-Key header missing",
            "See --token-file docs for details",
            "The keyword monkey=banana is benign",
            "git diff failed on path/to/file.py: line 12",
            "rate limit token is exhausted",
            "the bearer of good news arrived",
            "python -u script.py",
            "git diff -U3 foo:bar",
            "git add -u",
        ]
        for text in benign:
            with self.subTest(benign=text):
                self.assertEqual(predictor.sanitize_diagnostic(text, max_len=None), text)

        for inp, kept in (
            (j("cu", "rl -u alice:", secret, " https://example.com/"), "https://example.com/"),
            (j("cu", "rl --", "to", "ken ", secret, " https://example.com/"), "https://example.com/"),
            (j("cu", "rl --", "user alice:", secret, " https://example.com/"), "https://example.com/"),
        ):
            out1 = predictor.sanitize_diagnostic(inp, max_len=None)
            out2 = predictor.sanitize_diagnostic(out1, max_len=None)
            self.assertNotIn(secret, out1)
            self.assertIn(kept, out1)
            self.assertEqual(out1, out2)

        self.assertEqual(predictor.sanitize_diagnostic(b"bad\xffbytes " + j("Bea", "rer ").encode() + secret.encode()), "bad\ufffdbytes " + j("Bea", "rer ") + red)
        truncated = predictor.sanitize_diagnostic("abcd " + red + " tail", max_len=12)
        self.assertLessEqual(len(truncated), 12)
        self.assertNotIn("[RED...", truncated)

        for name, sample in (
            ("colons", "a:b:" * 50000),
            ("schemes", "https://a:" * 20000),
            ("tokens", "token=" * 30000),
            ("tokens_pct", "token=%20" * 20000),
            ("pct", "%25" * 65000),
            ("pem_spam", j("-----", "BEG", "IN RSA ", "PRIV", "ATE ", "KEY", "-----\n") * 5000),
            ("redacted_spam", (red + " ") * 18000),
            ("slash_spam", "// " * 65000),
            ("digest_spam", "Digest " * 28000),
            ("ansi_spam", "\x1b[" * 90000),
            ("brackets", "[" * 90000),
            ("colon_dbl_open", "token:" + "[[" * 25000),
            ("eq_dbl_open", "token=" + "[[" * 25000),
            ("https_ats_sp", "https://" + "@ " * 4000),
            ("cli_u_spam", "curl -u " + "a:" * 25000),
            ("json_spam", '{"a":"b"},' * 20000),
            ("json_esc_spam", r'{\"to' + r'ken\":\"a\",' * 3000),
        ):
            t0 = time.perf_counter()
            predictor.sanitize_diagnostic(sample, max_len=None)
            self.assertLess(time.perf_counter() - t0, 0.5, name)


if __name__ == "__main__":
    unittest.main()
